"""Sobre firmado de una orden de control de red (contrato 7G.3, lado del helper).

El helper solo actúa sobre un sobre que:
- tiene EXACTAMENTE las claves del contrato y tipos estrictos;
- está firmado con una clave de ESTE equipo (fichero local que solo leen SYSTEM/root; el
  agente no puede leerlo, así que un agente comprometido no puede fabricar órdenes);
- no ha caducado (`not_after`), no viene del futuro (`issued_at`, margen de reloj) y no se ha
  visto antes (`nonce`, caché de repetición en el estado privado del helper);
- va dirigido al `agent_id` de este equipo si la política local lo fija.

La firma es HMAC-SHA256 en base64 sobre el JSON canónico (claves ordenadas, sin espacios,
UTF-8), idéntico al del servidor (backend/app/netresponse/signing.py).
"""

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from sentra_agent.netcontrol import NetControlError

VERSION = 1
KEYS = frozenset(
    {
        "v",
        "op",
        "rule_id",
        "agent_id",
        "asset_id",
        "control_type",
        "address",
        "protocol",
        "port",
        "direction",
        "expires_at",
        "issued_at",
        "not_after",
        "nonce",
        "dry_run",
        "kid",
    }
)
OPERATIONS = frozenset({"block", "unblock"})
CONTROL_TYPES = frozenset({"endpoint_block_ip", "endpoint_block_flow"})
DIRECTIONS = frozenset({"inbound", "outbound", "both"})
PROTOCOLS = frozenset({"tcp", "udp"})
MAX_BYTES = 4096
# Tolerancia de reloj entre servidor y equipo.
CLOCK_SKEW = timedelta(minutes=5)
# Un sobre no puede ser válido durante más que esto (aunque el servidor lo pidiera).
MAX_VALIDITY = timedelta(hours=2)
_NONCE = re.compile(r"^[0-9a-f]{32}$")
_KID = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def canonical(envelope: dict[str, Any]) -> bytes:
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(envelope: dict[str, Any], key: bytes) -> str:
    """Solo para tests y herramientas: el helper verifica, nunca firma."""
    return base64.b64encode(hmac.new(key, canonical(envelope), hashlib.sha256).digest()).decode()


def load_keys(path: Path) -> dict[str, bytes]:
    """Fichero `kid:base64` (líneas) generado por `python -m app.cli netcontrol-agent-key`."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise NetControlError("key_file_unreadable", f"{path}: {exc}") from exc
    keys: dict[str, bytes] = {}
    for line in text.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        kid, _, value = entry.partition(":")
        if not _KID.fullmatch(kid):
            raise NetControlError("key_file_invalid", "bad key id")
        try:
            key = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise NetControlError("key_file_invalid", "bad key encoding") from exc
        if len(key) != 32:
            raise NetControlError("key_file_invalid", "keys must be 32 bytes")
        keys[kid] = key
    if not keys:
        raise NetControlError("key_file_invalid", "no keys")
    return keys


def parse_time(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("timestamp must be an ISO 8601 string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class Order:
    op: str
    rule_id: UUID
    agent_id: UUID
    control_type: str
    address: str
    version: int
    protocol: str | None
    port: int | None
    direction: str
    expires_at: datetime | None
    not_after: datetime
    nonce: str
    dry_run: bool


def _address(value: object) -> tuple[str, int]:
    if not isinstance(value, str) or len(value) > 45:
        raise NetControlError("invalid_envelope", "address must be a string")
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as exc:
        raise NetControlError("invalid_envelope", "address is not an IP") from exc
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return str(parsed), parsed.version


def parse_order(
    envelope: object, signature: object, keys: dict[str, bytes], now: datetime
) -> Order:
    """Valida forma, firma y vigencia. Lanza NetControlError con código estable."""
    if not isinstance(envelope, dict) or set(envelope) != KEYS:
        raise NetControlError("invalid_envelope", "envelope keys must be exactly the contract")
    if not isinstance(signature, str) or len(signature) > 64:
        raise NetControlError("invalid_envelope", "signature must be a short string")
    kid = envelope["kid"]
    if not isinstance(kid, str) or kid not in keys:
        raise NetControlError("unknown_key", "signing key id not installed on this host")
    try:
        given = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise NetControlError("bad_signature", "signature is not base64") from exc
    expected = hmac.new(keys[kid], canonical(envelope), hashlib.sha256).digest()
    if not hmac.compare_digest(expected, given):
        # Primero la firma: nada de lo que sigue se interpreta si no viene del servidor.
        raise NetControlError("bad_signature", "signature does not match")
    if envelope["v"] != VERSION:
        raise NetControlError("invalid_envelope", "unsupported envelope version")
    op, control_type = envelope["op"], envelope["control_type"]
    direction, protocol, port = envelope["direction"], envelope["protocol"], envelope["port"]
    if op not in OPERATIONS or control_type not in CONTROL_TYPES or direction not in DIRECTIONS:
        raise NetControlError("invalid_envelope", "unknown operation, type or direction")
    if not isinstance(envelope["dry_run"], bool):
        raise NetControlError("invalid_envelope", "dry_run must be a boolean")
    address, version = _address(envelope["address"])
    if control_type == "endpoint_block_flow":
        if protocol not in PROTOCOLS or isinstance(port, bool) or not isinstance(port, int):
            raise NetControlError("invalid_envelope", "flow needs protocol and port")
        if not 1 <= port <= 65535:
            raise NetControlError("invalid_envelope", "port out of range")
    elif protocol is not None or port is not None:
        raise NetControlError("invalid_envelope", "an IP block has no protocol or port")
    nonce = envelope["nonce"]
    if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
        raise NetControlError("invalid_envelope", "bad nonce")
    try:
        rule_id = UUID(str(envelope["rule_id"]))
        agent_id = UUID(str(envelope["agent_id"]))
        UUID(str(envelope["asset_id"]))
        issued_at = parse_time(envelope["issued_at"])
        not_after = parse_time(envelope["not_after"])
        raw_expiry = envelope["expires_at"]
        expires_at = parse_time(raw_expiry) if raw_expiry is not None else None
    except ValueError as exc:
        raise NetControlError("invalid_envelope", str(exc)) from exc
    if issued_at > now + CLOCK_SKEW or not_after - issued_at > MAX_VALIDITY:
        raise NetControlError("envelope_expired", "envelope issued in the future or too long")
    if now > not_after:
        raise NetControlError("envelope_expired", "envelope is no longer valid")
    if op == "block" and expires_at is None:
        raise NetControlError("invalid_envelope", "block needs expires_at")
    return Order(
        op=op,
        rule_id=rule_id,
        agent_id=agent_id,
        control_type=control_type,
        address=address,
        version=version,
        protocol=protocol if control_type == "endpoint_block_flow" else None,
        port=port if control_type == "endpoint_block_flow" else None,
        direction=direction,
        expires_at=expires_at,
        not_after=not_after,
        nonce=nonce,
        dry_run=envelope["dry_run"],
    )
