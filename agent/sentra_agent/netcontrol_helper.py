"""Helper de control de red de Sentra (Fase 7G.3): `python -m sentra_agent.netcontrol_helper`.

Servicio OPCIONAL y separado del agente y del helper de aislamiento (servicio Windows
"SentraNetControl" como LocalSystem / unidad systemd `sentra-netcontrol` como root). No habla
con la red: solo con el agente, por ficheros en su propio directorio de intercambio.

Garantías que no dependen del servidor ni del agente:
- política local propia (netcontrol.toml), desactivada por defecto;
- solo acepta sobres firmados con la clave de ESTE equipo (fichero que el agente no puede
  leer), vigentes y no repetidos (caché de nonces en su estado privado);
- calcula él mismo lo que nunca se bloquea: servidor Sentra (de la api_url del agent.toml
  local), DNS, DHCP, gateways, loopback, link-local, multicast y la lista `protected`;
- duración máxima local; caducidad aplicada por el propio helper y además por el sistema
  (elemento nft con timeout / tarea programada de respaldo en Windows);
- solo gestiona reglas propias (grupo/tabla y nombres con prefijo de Sentra) y nunca borra
  una regla que no pueda demostrar suya;
- verifica leyendo de vuelta; si no puede verificar, retira lo aplicado y lo dice;
- al arrancar retira lo que quedó a medias, lo caducado o todo si la política se desactivó.

Todo lo que toca el sistema (firewall, resolución DNS, reloj) es inyectable: los tests usan
dobles y nunca ejecutan nft, netsh ni PowerShell reales.
"""

import argparse
import ipaddress
import json
import logging
import os
import socket
import sys
import threading
import time
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

from sentra_agent.identity import write_atomic
from sentra_agent.isolation import IsolationError
from sentra_agent.isolation.exchange import STATUS_FILE, ExchangeDir, read_json
from sentra_agent.netcontrol import (
    HELPER_DISABLED,
    HELPER_ERROR,
    HELPER_READY,
    RULE_ACTIVE,
    RULE_APPLYING,
    RULE_EXPIRED,
    RULE_FAILED,
    RULE_REMOVED_EXTERNALLY,
    RULE_REMOVING,
    NetControlError,
)
from sentra_agent.netcontrol.envelope import Order, load_keys, parse_order, parse_time
from sentra_agent.netcontrol.policy import NetControlPolicy, PolicyError, load_policy
from sentra_agent.netcontrol.protected import protected_networks, protection_reason
from sentra_agent.netcontrol.rules import RuleSpec

logger = logging.getLogger("sentra_agent.netcontrol")

SERVICE_NAME = "SentraNetControl"
DISPLAY_NAME = "Sentra Network Control Helper"
PRIVATE_STATE = "netcontrol_state.json"
REQUEST_KEYS = frozenset({"envelope", "signature", "requested_at"})
STEP_SECONDS = 2.0
STATUS_REFRESH_SECONDS = 30.0
PRESENCE_CHECK_SECONDS = 60.0
MAX_RESULTS = 32
MAX_NONCES = 1024
# Reglas ya caducadas o perdidas que se siguen informando (el servidor concilia con ellas).
KEEP_CLOSED = timedelta(hours=24)
# Margen sobre max_minutes: el servidor calcula la caducidad al despachar, no al aplicar.
DURATION_SLACK = timedelta(minutes=2)


class Backend(Protocol):
    method: str

    def precheck(self) -> None: ...

    def apply(self, spec: RuleSpec) -> list[str]: ...

    def verify(self, spec: RuleSpec) -> bool: ...

    def present(self, spec: RuleSpec) -> bool | None: ...

    def remove(self, spec: RuleSpec, keep: frozenset[str] = frozenset()) -> None: ...


def default_paths(platform: str | None = None) -> dict[str, Path]:
    platform = platform or sys.platform
    if platform == "win32":
        base = Path(os.environ.get("PROGRAMDATA") or r"C:\ProgramData") / "Sentra"
        return {
            "policy": base / "NetControl" / "netcontrol.toml",
            "state_dir": base / "NetControl" / "state",
            "log_dir": base / "NetControl" / "logs",
            "exchange_dir": base / "Agent" / "netcontrol",
        }
    return {
        "policy": Path("/etc/sentra-agent/netcontrol.toml"),
        "state_dir": Path("/var/lib/sentra-netcontrol"),
        "log_dir": Path("/var/log/sentra-netcontrol"),
        "exchange_dir": Path("/var/lib/sentra-agent/netcontrol"),
    }


def default_backend(platform: str, state_dir: Path) -> Backend | None:
    if platform == "win32":
        from sentra_agent.netcontrol.windows import WindowsNetControlBackend

        return WindowsNetControlBackend()
    if platform.startswith("linux"):
        from sentra_agent.netcontrol.nft import NftablesNetControlBackend

        return NftablesNetControlBackend(state_dir)
    return None  # macOS: solo plan manual en 7G


def resolve_host(host: str, port: int) -> list[str]:
    try:
        return [str(ipaddress.ip_address(host.strip("[]")))]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError:
        return []
    return sorted({str(info[4][0]).split("%", 1)[0] for info in infos})


def default_network() -> dict[str, list[str]]:
    from sentra_agent.inventory import collect_network

    data = collect_network() or {}
    return {
        "gateways": [str(g) for g in data.get("gateways", [])],
        "dns_servers": [str(d) for d in data.get("dns_servers", [])],
    }


def _default_dhcp() -> str | None:
    from sentra_agent.isolation_helper import default_dhcp_server

    return default_dhcp_server()


class NetControlHelper:
    def __init__(
        self,
        policy_path: Path,
        exchange: ExchangeDir,
        state_dir: Path,
        backend: Backend | None,
        *,
        resolve: Callable[[str, int], list[str]] = resolve_host,
        network: Callable[[], dict[str, list[str]]] = default_network,
        dhcp_server: Callable[[], str | None] = _default_dhcp,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self.policy_path = policy_path
        self.exchange = exchange
        self.state_dir = state_dir
        self.backend = backend
        self._resolve = resolve
        self._network = network
        self._dhcp = dhcp_server
        self._wall = wall
        self.policy: NetControlPolicy | None = None
        self.policy_error: str | None = None
        self.rules: dict[str, dict[str, Any]] = {}
        self.nonces: dict[str, dict[str, Any]] = {}
        self.results: list[dict[str, Any]] = []
        self._status_written_at = -1e18
        self._checked_at = -1e18
        self._dirty = True
        self._helper_written: str | None = None

    # --- Utilidades ----------------------------------------------------------------------

    def _now(self) -> datetime:
        return datetime.fromtimestamp(self._wall(), UTC)

    def _load_policy(self) -> None:
        try:
            self.policy = load_policy(self.policy_path)
            self.policy_error = None
        except PolicyError as exc:
            # Política ilegible = desactivado: nunca se bloquea con una política dudosa.
            self.policy = None
            self.policy_error = "policy_invalid"
            logger.error("netcontrol policy invalid", extra={"error": str(exc)})

    def helper_status(self) -> str:
        if self.policy_error or self.backend is None:
            return HELPER_ERROR
        if self.policy is None or not self.policy.enabled:
            return HELPER_DISABLED
        return HELPER_READY

    def _save(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        data = {"rules": self.rules, "nonces": self.nonces, "results": self.results}
        write_atomic(self.state_dir / PRIVATE_STATE, _json(data), private=True)
        self._dirty = True

    def _load_state(self) -> None:
        data = read_json(self.state_dir / PRIVATE_STATE, limit=4 * 1024 * 1024) or {}
        rules, nonces, results = data.get("rules"), data.get("nonces"), data.get("results")
        self.rules = rules if isinstance(rules, dict) else {}
        self.nonces = nonces if isinstance(nonces, dict) else {}
        self.results = results if isinstance(results, list) else []

    def write_status(self, force: bool = False) -> None:
        now = self._wall()
        helper = self.helper_status()
        changed = helper != self._helper_written
        if not (
            force
            or changed
            or self._dirty
            or now - self._status_written_at >= STATUS_REFRESH_SECONDS
        ):
            return
        status = {
            "helper": helper,
            "method": self.backend.method if self.backend is not None else None,
            "error_code": self.policy_error,
            "updated_at": self._now().isoformat(),
            "rules": [
                {
                    "rule_id": rid,
                    "state": rule.get("state"),
                    "verified": rule.get("verified") is True,
                    "expires_at": (rule.get("spec") or {}).get("expires_at"),
                }
                for rid, rule in sorted(self.rules.items())
            ],
            "results": self.results[-MAX_RESULTS:],
        }
        try:
            self.exchange.write(STATUS_FILE, status)
        except (OSError, IsolationError) as exc:
            logger.error("cannot write netcontrol status", extra={"error": str(exc)})
            return
        self._status_written_at = now
        self._helper_written = helper
        self._dirty = False

    def _spec(self, rule: dict[str, Any]) -> RuleSpec | None:
        try:
            return RuleSpec.from_dict(rule.get("spec") or {})
        except (KeyError, ValueError, TypeError, NetControlError):
            return None

    def _keep(self, spec: RuleSpec) -> frozenset[str]:
        """Direcciones del mismo elemento que otro control vivo sigue necesitando."""
        keep: set[str] = set()
        for rid, rule in self.rules.items():
            if rid == str(spec.rule_id) or rule.get("state") not in (RULE_ACTIVE, RULE_APPLYING):
                continue
            other = self._spec(rule)
            if other is None or (other.address, other.protocol, other.port) != (
                spec.address,
                spec.protocol,
                spec.port,
            ):
                continue
            keep |= set(other.directions) & set(spec.directions)
        return frozenset(keep)

    def _remove_quietly(self, spec: RuleSpec) -> bool:
        """Retira las reglas propias de este control. True si consta que ya no están."""
        if self.backend is None:
            return False
        keep = self._keep(spec)
        try:
            self.backend.remove(spec, keep)
        except NetControlError as exc:
            logger.error("netcontrol remove failed", extra={"error": exc.code})
            return False
        if keep:
            return True
        return self.backend.present(spec) is False

    # --- Ciclo de vida -------------------------------------------------------------------

    def startup(self) -> None:
        self._load_policy()
        try:
            self.exchange.prepare()
        except (OSError, IsolationError) as exc:
            logger.error("netcontrol exchange directory unusable", extra={"error": str(exc)})
        self._load_state()
        self.recover()
        self.write_status(force=True)

    def recover(self) -> None:
        """Al arrancar: nunca deja una regla a medias, caducada o sin política."""
        disabled = self.policy is None or not self.policy.enabled
        now = self._now()
        for rid, rule in list(self.rules.items()):
            spec = self._spec(rule)
            state = rule.get("state")
            if spec is None:
                self.rules.pop(rid, None)
                continue
            if state in (RULE_APPLYING, RULE_REMOVING) or (
                state == RULE_ACTIVE and (disabled or spec.expires_at <= now)
            ):
                ok = self._remove_quietly(spec)
                # Retirada al arrancar: caducada, a medias o con la política desactivada.
                rule["state"] = RULE_EXPIRED if ok else RULE_FAILED
                rule["verified"] = False
                rule["closed_at"] = now.isoformat()
                if not ok:
                    rule["error_code"] = "remove_failed"
                elif spec.expires_at > now:
                    rule["error_code"] = "policy_disabled" if disabled else "incomplete_on_start"
                else:
                    rule["error_code"] = None
            elif (
                state == RULE_ACTIVE
                and self.backend is not None
                and self.backend.present(spec) is False
            ):
                # Linux: la tabla nft no sobrevive a un reinicio. No se vuelve a aplicar.
                rule["state"] = RULE_REMOVED_EXTERNALLY
                rule["verified"] = False
                rule["closed_at"] = now.isoformat()
        self._save()

    def step(self) -> None:
        self._load_policy()
        self._handle_request()
        self._check_expiry()
        self._check_presence()
        self._forget_old()
        self.write_status()

    def _check_expiry(self) -> None:
        now = self._now()
        disabled = self.policy is None or not self.policy.enabled
        changed = False
        for rule in self.rules.values():
            if rule.get("state") != RULE_ACTIVE:
                continue
            spec = self._spec(rule)
            if spec is None:
                continue
            if spec.expires_at <= now or disabled:
                ok = self._remove_quietly(spec)
                rule["state"] = RULE_EXPIRED if ok else RULE_FAILED
                rule["verified"] = False
                rule["closed_at"] = now.isoformat()
                rule["error_code"] = (
                    ("policy_disabled" if disabled and spec.expires_at > now else None)
                    if ok
                    else "remove_failed"
                )
                changed = True
        if changed:
            self._save()

    def _check_presence(self) -> None:
        now = self._wall()
        if now - self._checked_at < PRESENCE_CHECK_SECONDS or self.backend is None:
            return
        self._checked_at = now
        changed = False
        for rule in self.rules.values():
            if rule.get("state") != RULE_ACTIVE:
                continue
            spec = self._spec(rule)
            if spec is not None and self.backend.present(spec) is False:
                logger.warning("netcontrol rule disappeared (removed outside Sentra)")
                rule["state"] = RULE_REMOVED_EXTERNALLY
                rule["verified"] = False
                rule["closed_at"] = self._now().isoformat()
                changed = True
        if changed:
            self._save()

    def _forget_old(self) -> None:
        now = self._now()
        before = (len(self.rules), len(self.nonces))
        for rid, rule in list(self.rules.items()):
            closed = rule.get("closed_at")
            if rule.get("state") in (RULE_ACTIVE, RULE_APPLYING, RULE_REMOVING) or not closed:
                continue
            try:
                if now - parse_time(closed) > KEEP_CLOSED:
                    self.rules.pop(rid, None)
            except ValueError:
                self.rules.pop(rid, None)
        for nonce, entry in list(self.nonces.items()):
            try:
                if parse_time(entry.get("not_after")) < now:
                    self.nonces.pop(nonce, None)
            except ValueError:
                self.nonces.pop(nonce, None)
        if (len(self.rules), len(self.nonces)) != before:
            self._save()

    # --- Peticiones ----------------------------------------------------------------------

    def _handle_request(self) -> None:
        try:
            raw = self.exchange.take_request(self._wall())
        except IsolationError as exc:
            logger.warning("netcontrol request rejected", extra={"error": exc.code})
            return
        except OSError as exc:
            logger.error("cannot read netcontrol request", extra={"error": str(exc)})
            return
        if raw is None:
            return
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            logger.warning("netcontrol request is not JSON")
            return
        if not isinstance(data, dict) or set(data) != REQUEST_KEYS:
            logger.warning("netcontrol request keys are not the contract ones")
            return
        envelope = data["envelope"]
        result = self.process(envelope, data["signature"])
        if result is not None:
            self._publish(result)

    def process(self, envelope: object, signature: object) -> dict[str, Any] | None:
        """Valida y ejecuta un sobre. Devuelve el resultado que se publica (o None)."""
        now = self._now()
        nonce = envelope.get("nonce") if isinstance(envelope, dict) else None
        rule_id = envelope.get("rule_id") if isinstance(envelope, dict) else None
        op = envelope.get("op") if isinstance(envelope, dict) else None
        policy = self.policy
        if self.backend is None:
            return self._failure(nonce, rule_id, op, "not_supported")
        if policy is None or not policy.enabled:
            return self._failure(nonce, rule_id, op, "helper_disabled")
        if policy.key_file is None:
            return self._failure(nonce, rule_id, op, "key_file_missing")
        try:
            keys = load_keys(policy.key_file)
            order = parse_order(envelope, signature, keys, now)
        except NetControlError as exc:
            logger.warning("netcontrol envelope rejected", extra={"error": exc.code})
            return self._failure(nonce, rule_id, op, exc.code)
        cached = self.nonces.get(order.nonce)
        if cached is not None:
            # Reentrega del mismo sobre: se repite el resultado, nunca la acción.
            previous = cached.get("result")
            return dict(previous) if isinstance(previous, dict) else None
        if policy.agent_id is not None and order.agent_id != policy.agent_id:
            return self._remember(order, self._failure(order.nonce, rule_id, op, "agent_mismatch"))
        try:
            result = self._block(order, policy) if order.op == "block" else self._unblock(order)
        except NetControlError as exc:
            result = self._result(order, "failed", error_code=exc.code)
        return self._remember(order, result)

    def _remember(self, order: Order, result: dict[str, Any]) -> dict[str, Any]:
        self.nonces[order.nonce] = {"not_after": order.not_after.isoformat(), "result": result}
        if len(self.nonces) > MAX_NONCES:
            # Se olvidan los que caducan antes; un sobre caducado ya no pasaría la validación.
            oldest = sorted(self.nonces.items(), key=lambda kv: str(kv[1].get("not_after")))
            for key, _ in oldest[: len(self.nonces) - MAX_NONCES]:
                self.nonces.pop(key, None)
        self._save()
        return result

    def _publish(self, result: dict[str, Any]) -> None:
        self.results.append(result)
        self.results = self.results[-MAX_RESULTS:]
        self._save()
        self.write_status(force=True)

    def _failure(self, nonce: object, rule_id: object, op: object, code: str) -> dict[str, Any]:
        return {
            "nonce": nonce if isinstance(nonce, str) and len(nonce) <= 64 else None,
            "rule_id": str(rule_id)[:64] if rule_id is not None else None,
            "op": op if op in ("block", "unblock") else None,
            "outcome": "failed",
            "verified": False,
            "method": self.backend.method if self.backend is not None else None,
            "rules": [],
            "expires_at": None,
            "error_code": code,
            "residual_possible": False,
            "at": self._now().isoformat(),
        }

    def _result(
        self,
        order: Order,
        outcome: str,
        *,
        verified: bool = False,
        names: list[str] | None = None,
        error_code: str | None = None,
        residual: bool = False,
    ) -> dict[str, Any]:
        return {
            "nonce": order.nonce,
            "rule_id": str(order.rule_id),
            "op": order.op,
            "outcome": outcome,
            "verified": verified,
            "method": self.backend.method if self.backend is not None else None,
            "rules": names or [],
            "expires_at": order.expires_at.isoformat() if order.expires_at else None,
            "error_code": error_code,
            "residual_possible": residual,
            "at": self._now().isoformat(),
        }

    def _protected(self, policy: NetControlPolicy) -> list[tuple[Any, str]]:
        """Lo que nunca se bloquea, calculado SOLO con datos locales."""
        if policy.agent_config is None:
            raise NetControlError("agent_config_missing", "netcontrol.toml has no agent_config")
        try:
            config = tomllib.loads(policy.agent_config.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise NetControlError("agent_config_unreadable", str(exc)) from exc
        api_url = config.get("api_url")
        parsed = urlparse(api_url if isinstance(api_url, str) else "")
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise NetControlError("agent_config_unreadable", "api_url missing or invalid")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        servers = self._resolve(parsed.hostname, port)
        if not servers:
            # Sin saber la IP del servidor no se puede garantizar no cortarlo: no se bloquea.
            raise NetControlError("server_unresolvable", "cannot resolve the Sentra server")
        network = self._network()
        return protected_networks(
            servers,
            dns_servers=network.get("dns_servers", []),
            dhcp_server=self._dhcp(),
            gateways=network.get("gateways", []),
            extra=policy.protected,
        )

    def _block(self, order: Order, policy: NetControlPolicy) -> dict[str, Any]:
        assert self.backend is not None  # noqa: S101 (process lo comprueba)
        now = self._now()
        expires = order.expires_at
        if expires is None or expires <= now:
            return self._result(order, "failed", error_code="envelope_expired")
        if expires - now > timedelta(minutes=policy.max_minutes) + DURATION_SLACK:
            return self._result(order, "failed", error_code="duration_exceeds_policy")
        if order.direction in ("inbound", "both") and not policy.allow_inbound:
            return self._result(order, "failed", error_code="inbound_not_allowed")
        reason = protection_reason(order.address, self._protected(policy))
        if reason is not None:
            logger.warning("netcontrol refused a protected address", extra={"reason": reason})
            return self._result(order, "failed", error_code="protected_address")
        spec = RuleSpec(
            rule_id=order.rule_id,
            address=order.address,
            protocol=order.protocol,
            port=order.port,
            direction=order.direction,
            expires_at=expires,
        )
        rid = str(order.rule_id)
        existing = self.rules.get(rid)
        if existing is not None and existing.get("state") == RULE_ACTIVE:
            # Mismo control aplicado otra vez (otro sobre): se comprueba, no se duplica.
            ok = self.backend.verify(spec)
            return self._result(order, "applied" if ok else "failed", verified=ok,
                                names=existing.get("names") or [],
                                error_code=None if ok else "verification_failed",
                                residual=not ok)  # fmt: skip
        active = sum(1 for r in self.rules.values() if r.get("state") == RULE_ACTIVE)
        if active >= policy.max_rules:
            return self._result(order, "failed", error_code="too_many_rules")
        self.backend.precheck()
        if order.dry_run:
            # Todo validado (firma, política, protección, firewall activo) y nada cambiado.
            return self._result(order, "simulated")
        self.rules[rid] = {
            "spec": spec.as_dict(),
            "state": RULE_APPLYING,
            "verified": False,
            "names": [],
            "applied_at": None,
            "closed_at": None,
            "error_code": None,
        }
        # Guardado ANTES de tocar el firewall: si el helper muere a medias, al arrancar se
        # retira en lugar de quedar una regla sin dueño.
        self._save()
        rule = self.rules[rid]
        try:
            names = self.backend.apply(spec)
            verified = self.backend.verify(spec)
        except NetControlError as exc:
            removed = self._remove_quietly(spec)
            rule.update(state=RULE_FAILED, error_code=exc.code, closed_at=now.isoformat())
            return self._result(order, "failed", error_code=exc.code, residual=not removed)
        if not verified:
            removed = self._remove_quietly(spec)
            rule.update(
                state=RULE_FAILED, error_code="verification_failed", closed_at=now.isoformat()
            )
            return self._result(order, "failed", error_code="verification_failed",
                                residual=not removed)  # fmt: skip
        rule.update(state=RULE_ACTIVE, verified=True, names=names, applied_at=now.isoformat())
        self._checked_at = self._wall()
        return self._result(order, "applied", verified=True, names=names)

    def _unblock(self, order: Order) -> dict[str, Any]:
        assert self.backend is not None  # noqa: S101
        rid = str(order.rule_id)
        rule = self.rules.get(rid)
        spec = self._spec(rule) if rule is not None else None
        if spec is None:
            # No es una regla que este helper aplicara (o ya se olvidó). Nunca se borra algo
            # que no se pueda demostrar propio: en Windows el nombre con el UUID lo demuestra;
            # en nftables un elemento igual puede ser de otro control.
            probe = RuleSpec(
                rule_id=order.rule_id,
                address=order.address,
                protocol=order.protocol,
                port=order.port,
                direction=order.direction,
                expires_at=order.expires_at or self._now() + timedelta(minutes=1),
            )
            present = self.backend.present(probe)
            if present is False:
                return self._result(order, "absent", verified=True)
            if present is None:
                return self._result(order, "failed", error_code="firewall_state_unknown")
            if self.backend.method == "windows_firewall":
                self.backend.remove(probe)
                gone = self.backend.present(probe) is False
                return self._result(order, "removed" if gone else "failed", verified=gone,
                                    error_code=None if gone else "remove_failed")  # fmt: skip
            return self._result(order, "failed", error_code="not_owned")
        if rule is not None and rule.get("state") not in (RULE_ACTIVE, RULE_APPLYING):
            present = self.backend.present(spec)
            if present is False or self._keep(spec):
                return self._result(order, "absent", verified=True)
        assert rule is not None  # noqa: S101
        rule["state"] = RULE_REMOVING
        self._save()
        ok = self._remove_quietly(spec)
        now = self._now()
        rule.update(
            state=RULE_EXPIRED if ok else RULE_FAILED,
            verified=False,
            closed_at=now.isoformat(),
            error_code=None if ok else "remove_failed",
        )
        if not ok:
            return self._result(order, "failed", error_code="remove_failed", residual=True)
        return self._result(order, "removed", verified=True)

    def run(self, stop: threading.Event) -> None:
        self.startup()
        while not stop.is_set():
            try:
                self.step()
            except Exception:
                logger.exception("netcontrol helper step failed")
            stop.wait(STEP_SECONDS)

    def revert_all(self) -> bool:
        """Desinstalación o emergencia: retira todas las reglas propias registradas."""
        self._load_policy()
        self._load_state()
        ok = True
        now = self._now()
        for rule in self.rules.values():
            spec = self._spec(rule)
            if spec is None or rule.get("state") not in (RULE_ACTIVE, RULE_APPLYING, RULE_REMOVING):
                continue
            removed = self._remove_quietly(spec)
            ok = ok and removed
            rule.update(
                state=RULE_EXPIRED if removed else RULE_FAILED,
                verified=False,
                closed_at=now.isoformat(),
                error_code="manual_revert" if removed else "remove_failed",
            )
        self._save()
        self.write_status(force=True)
        return ok


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True)


def build_helper(args: argparse.Namespace) -> NetControlHelper:
    paths = default_paths()
    state_dir = args.state_dir or paths["state_dir"]
    return NetControlHelper(
        args.policy or paths["policy"],
        ExchangeDir(args.exchange_dir or paths["exchange_dir"]),
        state_dir,
        default_backend(sys.platform, state_dir),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentra_agent.netcontrol_helper")
    parser.add_argument("command", nargs="?", default="run", choices=["run", "revert", "status"])
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--exchange-dir", type=Path)
    parser.add_argument("--state-dir", type=Path)
    parser.add_argument("--log-dir", type=Path)
    parser.add_argument("--service", action="store_true", help="Windows SCM mode")
    args = parser.parse_args(argv)

    from sentra_agent.logs import configure_logging

    paths = default_paths()
    state_dir = args.state_dir or paths["state_dir"]
    configure_logging(
        state_dir,
        "INFO",
        args.log_dir or paths["log_dir"],
        console=not args.service,
        file_name="netcontrol-helper.log",
    )
    helper = build_helper(args)
    if args.command == "revert":
        return 0 if helper.revert_all() else 1
    if args.command == "status":
        helper.startup()
        print(_json({"helper": helper.helper_status(), "rules": helper.rules}))
        return 0
    if args.service:
        from sentra_agent.winservice import NotRunningAsServiceError, dispatch

        try:
            return dispatch(helper.run, SERVICE_NAME)
        except NotRunningAsServiceError:
            logger.error("--service is only for the Windows Service Control Manager")
            return 2
    stop = threading.Event()
    import signal

    for name in ("SIGTERM", "SIGINT"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stop.set())
    helper.run(stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
