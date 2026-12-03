"""Sobres firmados para el helper de control de red del equipo (Fase 7G.3).

Por qué una firma además del canal autenticado del agente: el agente NO tiene privilegios y
solo pasa la orden al helper `sentra-netcontrol`, que es quien toca el firewall. Si el
agente (o su cuenta de servicio) estuviera comprometido, podría escribir peticiones al helper.
Con la firma, el helper solo acepta órdenes emitidas por el servidor para ESE equipo:

- clave maestra en un fichero fuera de la base de datos (`NETWORK_RESPONSE_SIGNING_KEY_FILE`,
  mismo formato y mismas comprobaciones de permisos que el de credenciales SNMP: una clave
  por línea `kid:base64`, la primera es la activa);
- clave por agente = HMAC-SHA256(maestra, "sentra-netcontrol-v1:" + agent_id). La instala un
  administrador en el equipo (`python -m app.cli netcontrol-agent-key`), en un fichero que la
  cuenta del agente no puede leer. Una clave robada de un equipo no firma para otro;
- HMAC-SHA256 sobre el JSON canónico del sobre (claves ordenadas, sin espacios, UTF-8);
- anti-replay: `nonce` aleatorio de 128 bits, `issued_at` y `not_after` cortos. El helper
  guarda los nonces vistos hasta su `not_after` y responde lo mismo a una reentrega.

El sobre solo lleva valores del catálogo cerrado ya normalizados: nunca texto libre, rutas,
comandos ni nombres de regla; el helper construye las reglas con sus propias plantillas.
"""

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from app.core.config import Settings
from app.core.secret_box import Keyring, SecretStoreError, load_keyring

ENVELOPE_VERSION = 1
DERIVE_CONTEXT = "sentra-netcontrol-v1:"
OPERATIONS = ("block", "unblock")
KEY_FILE_HEADER = (
    "# Sentra: claves maestras de firma de controles de red (7G.3). La primera es la activa.\n"
)
AGENT_KEY_HEADER = (
    "# Sentra: claves de firma de ESTE equipo para el helper sentra-netcontrol (7G.3).\n"
    "# Solo lectura para SYSTEM/root. La cuenta del agente no debe poder leerlo.\n"
)


class SigningUnavailableError(Exception):
    """Sin clave de firma utilizable: no se envía nada al equipo (fallo cerrado)."""


def canonical(envelope: dict[str, Any]) -> bytes:
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def derive(master: bytes, agent_id: UUID | str) -> bytes:
    return hmac.new(master, (DERIVE_CONTEXT + str(UUID(str(agent_id)))).encode(), "sha256").digest()


def sign(envelope: dict[str, Any], key: bytes) -> str:
    return base64.b64encode(hmac.new(key, canonical(envelope), hashlib.sha256).digest()).decode()


def verify(envelope: dict[str, Any], signature: str, key: bytes) -> bool:
    try:
        expected = base64.b64decode(signature, validate=True)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(
        hmac.new(key, canonical(envelope), hashlib.sha256).digest(), expected
    )


def load_signing_keyring(settings: Settings) -> Keyring:
    path = settings.network_response_signing_key_file
    if not path:
        raise SigningUnavailableError("NETWORK_RESPONSE_SIGNING_KEY_FILE is not set")
    try:
        return load_keyring(Path(path), settings.snmp_key_readers)
    except (OSError, SecretStoreError) as exc:
        raise SigningUnavailableError(f"signing key file unusable: {exc}") from exc


def agent_key_lines(keyring: Keyring, agent_id: UUID | str) -> list[str]:
    """Líneas `kid:base64` de las claves derivadas del equipo (activa primero).

    Se instalan todas para que una rotación de la maestra no corte los sobres ya en vuelo.
    """
    order = [keyring.active_kid, *(k for k in keyring.keys if k != keyring.active_kid)]
    return [
        f"{kid}:{base64.b64encode(derive(keyring.keys[kid], agent_id)).decode()}" for kid in order
    ]


@dataclass(frozen=True)
class SignedEnvelope:
    envelope: dict[str, Any]
    signature: str

    @property
    def nonce(self) -> str:
        return str(self.envelope["nonce"])

    def as_params(self) -> dict[str, Any]:
        return {"envelope": self.envelope, "signature": self.signature}


def build_envelope(
    *,
    op: str,
    rule_id: UUID,
    agent_id: UUID,
    asset_id: UUID,
    control_type: str,
    target: dict[str, Any],
    direction: str | None,
    expires_at: datetime | None,
    dry_run: bool,
    now: datetime,
    ttl_seconds: int,
    kid: str,
) -> dict[str, Any]:
    if op not in OPERATIONS:
        raise ValueError("unknown operation")
    port = target.get("port")
    return {
        "v": ENVELOPE_VERSION,
        "op": op,
        "rule_id": str(rule_id),
        "agent_id": str(agent_id),
        "asset_id": str(asset_id),
        "control_type": control_type,
        "address": str(target["address"]),
        "protocol": target.get("protocol"),
        "port": int(port) if port is not None else None,
        "direction": direction or "outbound",
        "expires_at": expires_at.astimezone(UTC).isoformat() if expires_at else None,
        "issued_at": now.astimezone(UTC).isoformat(),
        "not_after": (now + timedelta(seconds=ttl_seconds)).astimezone(UTC).isoformat(),
        "nonce": secrets.token_hex(16),
        "dry_run": dry_run,
        "kid": kid,
    }


def sign_for_agent(keyring: Keyring, envelope: dict[str, Any]) -> SignedEnvelope:
    kid = str(envelope["kid"])
    master = keyring.keys.get(kid)
    if master is None:
        raise SigningUnavailableError("unknown signing key id")
    return SignedEnvelope(envelope, sign(envelope, derive(master, envelope["agent_id"])))
