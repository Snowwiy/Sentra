"""Lado del agente del control de red (Fase 7G.3).

El agente no tiene privilegios, no toca el firewall y no tiene la clave de firma. Solo:
- lee `status.json` del helper para el heartbeat y para decidir si anuncia
  `netcontrol_apply`/`netcontrol_revert` (helper instalado, habilitado y sano, reciente);
- comprueba la forma del sobre (sin interpretarlo: la firma la valida el helper);
- escribe `request.json` y espera, con tope, el resultado con el mismo `nonce`.
"""

import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from sentra_agent.config import NetControlSettings
from sentra_agent.isolation import IsolationError
from sentra_agent.isolation.exchange import STATUS_FILE, create_request, parse_iso, read_json
from sentra_agent.netcontrol import HELPER_ABSENT, HELPER_DISABLED, HELPER_ERROR, HELPER_READY

_HELPER_VALUES = {HELPER_ABSENT, HELPER_DISABLED, HELPER_READY, HELPER_ERROR}
_RULE_STATES = {"active", "applying", "removing", "expired", "removed_externally", "failed"}
_METHODS = {"windows_firewall", "nftables"}
_OUTCOMES = {"applied", "simulated", "removed", "absent", "failed"}
_NONCE = re.compile(r"^[0-9a-f]{32}$")
MAX_RULES_REPORTED = 256


def _absent() -> dict[str, Any]:
    return {"helper": HELPER_ABSENT, "method": None, "rules": [], "error_code": None}


def _uuid(value: object) -> str | None:
    try:
        return str(UUID(str(value)))
    except ValueError:
        return None


class NetControlClient:
    def __init__(
        self,
        settings: NetControlSettings,
        wall: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = settings
        self._wall = wall
        self._sleep = sleep

    @property
    def directory(self) -> Path | None:
        return self.settings.exchange_dir

    def _raw_status(self) -> dict[str, Any] | None:
        if self.directory is None:
            return None
        return read_json(self.directory / STATUS_FILE, limit=1024 * 1024)

    def _fresh(self, raw: dict[str, Any]) -> bool:
        try:
            updated = parse_iso(raw.get("updated_at"))
        except ValueError:
            return False
        age = self._wall() - updated.timestamp()
        return -60 <= age <= self.settings.status_max_age_seconds

    def status(self) -> dict[str, Any]:
        """heartbeat.netcontrol: solo los campos del contrato, saneados."""
        raw = self._raw_status()
        if raw is None:
            return _absent()
        result = _absent()
        helper = raw.get("helper")
        result["helper"] = helper if helper in _HELPER_VALUES else HELPER_ERROR
        result["method"] = raw.get("method") if raw.get("method") in _METHODS else None
        code = raw.get("error_code")
        result["error_code"] = str(code)[:64] if code else None
        rules = []
        for item in raw.get("rules") or []:
            if not isinstance(item, dict):
                continue
            rule_id = _uuid(item.get("rule_id"))
            state = item.get("state")
            if rule_id is None or state not in _RULE_STATES:
                continue
            try:
                expires = parse_iso(item.get("expires_at")).isoformat()
            except ValueError:
                expires = None
            rules.append(
                {
                    "rule_id": rule_id,
                    "state": state,
                    "verified": item.get("verified") is True,
                    "expires_at": expires,
                }
            )
        result["rules"] = rules[:MAX_RULES_REPORTED]
        if not self._fresh(raw):
            # Helper parado: su último estado ya no es fiable.
            result["helper"] = HELPER_ERROR
            result["error_code"] = result["error_code"] or "helper_stale"
        return result

    def ready(self) -> bool:
        return bool(self.status()["helper"] == HELPER_READY)

    def request(
        self, envelope: dict[str, Any], signature: str
    ) -> tuple[str, str, dict[str, Any], str | None]:
        """(status, summary, data, error_code) del resultado del comando."""
        nonce = envelope.get("nonce")
        base = {
            "rule_id": _uuid(envelope.get("rule_id")),
            "nonce": nonce if isinstance(nonce, str) and _NONCE.fullmatch(nonce) else None,
            "op": envelope.get("op") if envelope.get("op") in ("block", "unblock") else None,
        }
        current = self.status()
        if current["helper"] != HELPER_READY:
            code = {
                HELPER_ABSENT: "helper_absent",
                HELPER_DISABLED: "helper_disabled",
            }.get(current["helper"], current.get("error_code") or "helper_error")
            return "failed", "Network control helper not available", self._data(base), code
        if base["nonce"] is None or base["rule_id"] is None or base["op"] is None:
            return "rejected", "Malformed envelope", self._data(base), "invalid_params"
        assert self.directory is not None  # noqa: S101 (ready() implica directorio)
        now = datetime.fromtimestamp(self._wall(), UTC)
        payload = {"envelope": envelope, "signature": signature, "requested_at": now.isoformat()}
        try:
            create_request(self.directory, payload)
        except IsolationError as exc:
            return "failed", "Could not hand the order to the helper", self._data(base), exc.code
        deadline = self._wall() + self.settings.wait_seconds
        while self._wall() < deadline:
            self._sleep(1.0)
            raw = self._raw_status() or {}
            for item in reversed(raw.get("results") or []):
                if isinstance(item, dict) and item.get("nonce") == base["nonce"]:
                    return self._outcome(base, item)
        # Sin respuesta no se sabe si el helper llegó a aplicarla: el servidor lo trata
        # como resultado dudoso (unknown), nunca como fallo limpio.
        return (
            "failed",
            "The network control helper did not answer in time",
            self._data(base, residual=True),
            "helper_timeout",
        )

    def _outcome(
        self, base: dict[str, Any], item: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any], str | None]:
        raw_outcome = item.get("outcome")
        outcome = str(raw_outcome) if raw_outcome in _OUTCOMES else "failed"
        verified = item.get("verified") is True
        code = item.get("error_code")
        code = str(code)[:64] if code else None
        rules = item.get("rules")
        data = {
            "netcontrol": {
                **base,
                "outcome": outcome,
                "verified": verified,
                "method": item.get("method") if item.get("method") in _METHODS else None,
                "rules": [str(r)[:96] for r in rules[:8]] if isinstance(rules, list) else [],
                "expires_at": item.get("expires_at")
                if isinstance(item.get("expires_at"), str)
                else None,
                "error_code": code,
                "residual_possible": item.get("residual_possible") is True,
            }
        }
        if outcome == "failed":
            return "failed", "Network control failed on the host", data, code or "helper_failed"
        summaries = {
            "applied": "Network control applied and verified",
            "simulated": "Network control simulated (nothing changed)",
            "removed": "Network control removed",
            "absent": "Network control already absent",
        }
        return "succeeded", summaries[outcome], data, None

    @staticmethod
    def _data(base: dict[str, Any], residual: bool = False) -> dict[str, Any]:
        return {
            "netcontrol": {
                **base,
                "outcome": "failed",
                "verified": False,
                "method": None,
                "rules": [],
                "expires_at": None,
                "error_code": None,
                "residual_possible": residual,
            }
        }
