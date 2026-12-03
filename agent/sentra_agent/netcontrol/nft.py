"""Control de red con nftables en Linux (solo lo ejecuta el helper).

Tabla PROPIA `inet sentra_netcontrol` con conjuntos con caducidad (`flags timeout`): cada
bloqueo es un ELEMENTO con su `timeout`, así que el propio núcleo lo retira al caducar aunque
el helper esté parado. Cadenas base `input`/`output` con prioridad `filter - 4` y política
`accept` que solo descartan lo que está en los conjuntos: no se toca ninguna tabla de
firewalld, ufw ni de nadie, y la tabla no se guarda en /etc/nftables.conf (un reinicio la
elimina; el helper lo informa como regla perdida, no la vuelve a aplicar sola).

Conjuntos: `out4/out6/in4/in6` (dirección) y `out4f/out6f/in4f/in6f` (dirección . protocolo
. puerto; puerto remoto en salida, local en entrada). Cada elemento lleva el comentario
`SentraNC-<uuid>` para leerlo de vuelta.

Si el equipo no tiene el binario `nft` (solo iptables-legacy), no se ofrece: nunca se
improvisa con iptables.
"""

import json
import os
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from sentra_agent.netcontrol import METHOD_NFTABLES, NFT_TABLE, RULE_PREFIX, NetControlError
from sentra_agent.netcontrol.rules import RuleSpec
from sentra_agent.syscmd import CommandOutput, first_existing, run_bounded

NFT_CANDIDATES = ("/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft")
_SETS = ("out4", "out6", "in4", "in6", "out4f", "out6f", "in4f", "in6f")


def table_script() -> str:
    """Declaración idempotente de la tabla (añade lo que falte; no borra elementos)."""
    sets = []
    for name in _SETS:
        family = "ipv4_addr" if "4" in name else "ipv6_addr"
        kind = f"{family} . inet_proto . inet_service" if name.endswith("f") else family
        sets.append(f"  set {name} {{ type {kind}; flags timeout; }}")
    chains = []
    for chain, addr, prefix in (("output", "daddr", "out"), ("input", "saddr", "in")):
        chains.append(
            "\n".join(
                [
                    f"  chain {chain} {{",
                    f"    type filter hook {chain} priority filter - 4; policy accept;",
                    f"    ip {addr} @{prefix}4 drop",
                    f"    ip6 {addr} @{prefix}6 drop",
                    f"    ip {addr} . meta l4proto . th dport @{prefix}4f drop",
                    f"    ip6 {addr} . meta l4proto . th dport @{prefix}6f drop",
                    "  }",
                ]
            )
        )
    return "\n".join([f"table inet {NFT_TABLE} {{", *sets, *chains, "}", ""])


def set_name(spec: RuleSpec, direction: str) -> str:
    prefix = "in" if direction == "inbound" else "out"
    return f"{prefix}{spec.version}{'f' if spec.protocol else ''}"


def element_key(spec: RuleSpec) -> str:
    """Valor del elemento tal como se escribe en un script nft."""
    if spec.protocol is not None and spec.port is not None:
        return f"{spec.address} . {spec.protocol} . {int(spec.port)}"
    return spec.address


def _seconds_left(spec: RuleSpec, now: datetime) -> int:
    return max(1, int((spec.expires_at - now).total_seconds()))


def add_script(spec: RuleSpec, now: datetime) -> str:
    comment = f"{RULE_PREFIX}{UUID(str(spec.rule_id))}"
    lines = [table_script()]
    for direction in spec.directions:
        lines.append(
            f"add element inet {NFT_TABLE} {set_name(spec, direction)}"
            f' {{ {element_key(spec)} timeout {_seconds_left(spec, now)}s comment "{comment}" }}'
        )
    return "\n".join(lines) + "\n"


def delete_script(spec: RuleSpec, directions: tuple[str, ...]) -> str:
    lines = [
        f"delete element inet {NFT_TABLE} {set_name(spec, d)} {{ {element_key(spec)} }}"
        for d in directions
    ]
    return "\n".join(lines) + "\n"


def _value(elem: Any) -> tuple[str, ...] | None:
    """Valor de un elemento del JSON de `nft -j` como tupla de textos."""
    if isinstance(elem, dict) and "elem" in elem:
        return _value(elem["elem"].get("val"))
    if isinstance(elem, str | int):
        return (str(elem),)
    if isinstance(elem, dict) and "concat" in elem:
        parts = elem["concat"]
        if isinstance(parts, list):
            return tuple(str(p) for p in parts)
    return None


_PROTO = {"6": "tcp", "17": "udp"}


def expected_value(spec: RuleSpec) -> tuple[str, ...]:
    if spec.protocol is not None and spec.port is not None:
        return (spec.address, spec.protocol, str(int(spec.port)))
    return (spec.address,)


def normalize_value(value: tuple[str, ...]) -> tuple[str, ...]:
    if len(value) == 3:
        return (value[0], _PROTO.get(value[1], value[1]), value[2])
    return value


def parse_set(text: str) -> list[tuple[str, ...]]:
    data = json.loads(text)
    found: list[tuple[str, ...]] = []
    for item in data.get("nftables", []):
        if not isinstance(item, dict) or "set" not in item:
            continue
        entry = item["set"]
        if entry.get("table") != NFT_TABLE:
            continue
        for elem in entry.get("elem", []) or []:
            value = _value(elem)
            if value is not None:
                found.append(normalize_value(value))
    return found


class NftablesNetControlBackend:
    method = METHOD_NFTABLES

    def __init__(
        self,
        work_dir: Path,
        run: Callable[..., CommandOutput] = run_bounded,
        nft: str | None = None,
        wall: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._work_dir = work_dir
        self._run = run
        self._nft = nft
        self._wall = wall

    def _binary(self) -> str:
        nft = self._nft or first_existing(NFT_CANDIDATES)
        if nft is None:
            raise NetControlError("nftables_unavailable", "nft binary not found")
        return nft

    def _call(self, *args: str) -> CommandOutput:
        try:
            return self._run([self._binary(), *args], timeout=30, max_bytes=4 * 1024 * 1024)
        except OSError as exc:
            raise NetControlError("firewall_command_failed", str(exc)) from exc

    def _script(self, text: str) -> None:
        self._work_dir.mkdir(parents=True, exist_ok=True)
        fd, path = tempfile.mkstemp(dir=self._work_dir, prefix="nc-", suffix=".nft")
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(text)
            result = self._call("-f", path)
        finally:
            Path(path).unlink(missing_ok=True)
        if result.returncode != 0:
            raise NetControlError("firewall_command_failed", result.stderr.strip()[:200])

    def precheck(self) -> None:
        result = self._call("list", "tables")
        if result.returncode != 0:
            raise NetControlError("firewall_command_failed", result.stderr.strip()[:200])

    def apply(self, spec: RuleSpec) -> list[str]:
        self._script(add_script(spec, self._wall()))
        return [f"{NFT_TABLE} {set_name(spec, d)}" for d in spec.directions]

    def _elements(self, name: str) -> list[tuple[str, ...]] | None:
        result = self._call("-j", "list", "set", "inet", NFT_TABLE, name)
        if result.returncode != 0:
            return None
        try:
            return parse_set(result.text())
        except (ValueError, AttributeError, KeyError, TypeError):
            return None

    def _found(self, spec: RuleSpec) -> list[bool] | None:
        out: list[bool] = []
        for direction in spec.directions:
            elements = self._elements(set_name(spec, direction))
            if elements is None:
                return None
            out.append(expected_value(spec) in elements)
        return out

    def verify(self, spec: RuleSpec) -> bool:
        found = self._found(spec)
        return found is not None and all(found)

    def present(self, spec: RuleSpec) -> bool | None:
        if not self._table_exists():
            return False
        found = self._found(spec)
        return None if found is None else any(found)

    def _table_exists(self) -> bool:
        result = self._call("list", "tables")
        return result.returncode == 0 and f"inet {NFT_TABLE}" in result.text()

    def owned(self) -> set[UUID] | None:
        # Los elementos no se enumeran por regla: el helper usa su estado privado.
        return None

    def remove(self, spec: RuleSpec, keep: frozenset[str] = frozenset()) -> None:
        """Quita los elementos de este control. Las direcciones de `keep` las usa otro control
        vivo con el mismo elemento: borrarlas levantaría también el otro bloqueo."""
        if not self._table_exists():
            return
        found = self._found(spec)
        if found is None:
            raise NetControlError("firewall_command_failed", "cannot read the netcontrol sets")
        present = tuple(
            d for d, here in zip(spec.directions, found, strict=True) if here and d not in keep
        )
        if present:
            self._script(delete_script(spec, present))
