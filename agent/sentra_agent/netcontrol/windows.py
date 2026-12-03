"""Control de red con el Firewall de Windows Defender (solo lo ejecuta el helper).

Cada control son una o dos reglas de BLOQUEO propias (`SentraNC-<uuid>-out`/`-in`, grupo
"Sentra Network Control"), con UNA dirección remota y, en un bloqueo de comunicación, un
protocolo y puerto (remoto en salida, local en entrada). No se deshabilita el firewall, no se
cambian perfiles y no se toca ninguna regla ajena: retirar es borrar por nombre exacto, y
solo nombres con el prefijo propio. Una tarea programada de respaldo (SYSTEM) borra las reglas
a la hora de caducidad aunque el helper estuviera parado.

Los scripts se generan solo con valores validados por `RuleSpec` (dirección canónica de
`ipaddress`, entero de puerto, UUID, fecha formateada aquí) y nombres fijos. Nunca se
interpola texto de la petición.

VALIDACIÓN EN WINDOWS REAL PENDIENTE: New-NetFirewallRule, la lectura de vuelta y la tarea de
respaldo solo pueden comprobarse en un Windows físico como administrador.
"""

import json
import re
from collections.abc import Callable
from typing import Any
from uuid import UUID

from sentra_agent.endpoint import CollectorUnavailableError, run_powershell
from sentra_agent.isolation.windows import (
    PROFILES_SCRIPT,
    active_profiles_enabled,
    parse_profiles,
)
from sentra_agent.netcontrol import GROUP, METHOD_WINDOWS, RULE_PREFIX, NetControlError
from sentra_agent.netcontrol.rules import RuleSpec, rule_id_from_name
from sentra_agent.syscmd import CommandOutput, run_bounded

TASK_PATH = "\\Sentra\\"
_SAFE = re.compile(r"^[0-9A-Za-z.:-]{1,80}$")


def _safe(value: str) -> str:
    if not _SAFE.fullmatch(value):
        raise NetControlError("invalid_rule", f"unexpected token {value!r}")
    return value


def _rule_line(spec: RuleSpec, direction: str) -> str:
    name = _safe(spec.name(direction))
    parts = [
        f"New-NetFirewallRule -Name '{name}' -DisplayName '{name}' -Group '{GROUP}'",
        f" -Description 'Sentra network control {spec.rule_id} until {spec.expiry_stamp()}'",
        f" -Direction {'Inbound' if direction == 'inbound' else 'Outbound'}",
        " -Action Block -Profile Any -Enabled True",
        f" -RemoteAddress '{_safe(spec.address)}'",
    ]
    if spec.protocol is not None and spec.port is not None:
        port_flag = "-LocalPort" if direction == "inbound" else "-RemotePort"
        parts.append(f" -Protocol {spec.protocol.upper()} {port_flag} {int(spec.port)}")
    return "".join(parts) + " | Out-Null"


def apply_script(spec: RuleSpec) -> str:
    names = ",".join(f"'{_safe(n)}'" for n in spec.names)
    return "; ".join(
        [
            "$ErrorActionPreference = 'Stop'",
            # Reaplicar el mismo control sustituye sus reglas (idempotente).
            f"Remove-NetFirewallRule -Name {names} -ErrorAction SilentlyContinue",
            *(_rule_line(spec, d) for d in spec.directions),
        ]
    )


def backup_task_script(spec: RuleSpec) -> str:
    """Tarea de respaldo como SYSTEM que solo borra las reglas de este control al caducar."""
    stamp = spec.expiry_stamp()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", stamp):
        raise NetControlError("invalid_rule", "bad expiry timestamp")
    names = ",".join(f"''{_safe(n)}''" for n in spec.names)
    task = _safe(f"{RULE_PREFIX}{spec.rule_id}")
    command = f"Remove-NetFirewallRule -Name {names} -ErrorAction SilentlyContinue"
    return (
        "$ErrorActionPreference = 'Stop'; "
        "$at = [DateTime]::ParseExact("
        f"'{stamp}', 'yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture, "
        "[Globalization.DateTimeStyles]::AdjustToUniversal).ToLocalTime(); "
        "$ps = Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'; "
        "$action = New-ScheduledTaskAction -Execute $ps "
        f"-Argument '-NoProfile -NonInteractive -Command {command}'; "
        "$trigger = New-ScheduledTaskTrigger -Once -At $at; "
        "$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount"
        " -RunLevel Highest; "
        f"Register-ScheduledTask -TaskPath '{TASK_PATH}' -TaskName '{task}'"
        " -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null"
    )


def remove_script(rule_id: UUID) -> str:
    rid = str(UUID(str(rule_id)))
    names = f"'{RULE_PREFIX}{rid}-in','{RULE_PREFIX}{rid}-out'"
    return (
        "$ErrorActionPreference = 'Stop'; "
        f"Remove-NetFirewallRule -Name {names} -ErrorAction SilentlyContinue; "
        f"Unregister-ScheduledTask -TaskPath '{TASK_PATH}' -TaskName '{RULE_PREFIX}{rid}'"
        " -Confirm:$false -ErrorAction SilentlyContinue"
    )


LIST_SCRIPT = (
    f"@(Get-NetFirewallRule -Group '{GROUP}' -ErrorAction SilentlyContinue | ForEach-Object {{ "
    "$p = $_ | Get-NetFirewallPortFilter; "
    "[pscustomobject]@{ name = [string]$_.Name; direction = [string]$_.Direction; "
    "action = [string]$_.Action; enabled = [string]$_.Enabled; "
    "remote = @(($_ | Get-NetFirewallAddressFilter).RemoteAddress); "
    "protocol = [string]$p.Protocol; localport = @($p.LocalPort); "
    "remoteport = @($p.RemotePort) } }) | ConvertTo-Json -Depth 4 -Compress"
)


def parse_rules(text: str) -> list[dict[str, Any]]:
    if not text.strip():
        return []
    data = json.loads(text)
    items = data if isinstance(data, list) else [data]
    return [item for item in items if isinstance(item, dict)]


def _ports(value: object) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return [str(v).lower() for v in items if v is not None]


def rule_matches(item: dict[str, Any], spec: RuleSpec, direction: str) -> bool:
    if str(item.get("direction", "")).lower() != direction:
        return False
    if str(item.get("action", "")).lower() != "block":
        return False
    if str(item.get("enabled", "")).lower() not in ("true", "1"):
        return False
    remote = item.get("remote")
    tokens = [str(t) for t in remote] if isinstance(remote, list) else [str(remote)]
    if [t.split("/")[0] for t in tokens] != [spec.address]:
        return False
    if spec.protocol is None:
        return str(item.get("protocol", "any")).lower() in ("any", "")
    if str(item.get("protocol", "")).lower() != spec.protocol:
        return False
    key = "localport" if direction == "inbound" else "remoteport"
    return _ports(item.get(key)) == [str(spec.port)]


class WindowsNetControlBackend:
    method = METHOD_WINDOWS

    def __init__(self, run: Callable[..., CommandOutput] = run_bounded) -> None:
        self._run = run

    def _ps(self, script: str) -> str:
        try:
            return run_powershell(script, self._run, timeout=120)
        except PermissionError as exc:
            raise NetControlError("permission_denied", str(exc)) from exc
        except CollectorUnavailableError as exc:
            raise NetControlError("firewall_command_failed", str(exc)) from exc

    def precheck(self) -> None:
        try:
            active, profiles = parse_profiles(self._ps(PROFILES_SCRIPT))
        except ValueError as exc:
            raise NetControlError("firewall_state_unknown", str(exc)) from exc
        if not active_profiles_enabled(active, profiles):
            # Con el perfil desactivado la regla no haría nada: mejor fallar que mentir.
            raise NetControlError("firewall_disabled", "an active firewall profile is disabled")

    def apply(self, spec: RuleSpec) -> list[str]:
        self._ps(apply_script(spec))
        try:
            self._ps(backup_task_script(spec))
        except NetControlError as exc:
            # Sin respaldo de caducidad no se deja la regla: la reversión local que no
            # depende del helper es parte de la garantía.
            self.remove(spec)
            raise NetControlError("backup_task_failed", str(exc)) from exc
        return spec.names

    def _listing(self) -> list[dict[str, Any]] | None:
        try:
            return parse_rules(self._ps(LIST_SCRIPT))
        except (NetControlError, ValueError):
            return None

    def verify(self, spec: RuleSpec) -> bool:
        found = self._listing()
        if found is None:
            return False
        by_name = {str(item.get("name")): item for item in found}
        return all(
            name in by_name and rule_matches(by_name[name], spec, direction)
            for name, direction in zip(spec.names, spec.directions, strict=True)
        )

    def present(self, spec: RuleSpec) -> bool | None:
        """True/False si se pudo leer; None si el firewall no respondió (duda)."""
        found = self._listing()
        if found is None:
            return None
        names = {str(item.get("name")) for item in found}
        return any(name in names for name in spec.names)

    def owned(self) -> set[UUID] | None:
        found = self._listing()
        if found is None:
            return None
        ids = {rule_id_from_name(str(item.get("name"))) for item in found}
        return {i for i in ids if i is not None}

    def remove(self, spec: RuleSpec, keep: frozenset[str] = frozenset()) -> None:
        # En Windows cada control tiene reglas propias por nombre: nunca se comparten, así
        # que `keep` no aplica.
        self._ps(remove_script(spec.rule_id))
