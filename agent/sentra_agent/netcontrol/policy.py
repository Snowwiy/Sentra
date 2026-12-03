"""Política local del helper de control de red (netcontrol.toml).

La escribe un administrador del equipo, no el servidor, y es la última palabra: aunque el
servidor firme una orden válida, el helper no aplica nada fuera de esta política.
Desactivada por defecto. Sin fichero o con un fichero ilegible: desactivada.
"""

import ipaddress
import tomllib
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from sentra_agent.isolation.addresses import Network

MAX_MINUTES_LIMIT = 1440
DEFAULT_MAX_MINUTES = 240
DEFAULT_MAX_RULES = 32
_KEYS = {
    "enabled",
    "max_minutes",
    "max_rules",
    "allow_inbound",
    "protected",
    "agent_config",
    "key_file",
    "agent_id",
}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class NetControlPolicy:
    enabled: bool = False
    max_minutes: int = DEFAULT_MAX_MINUTES
    max_rules: int = DEFAULT_MAX_RULES
    allow_inbound: bool = True
    protected: tuple[Network, ...] = ()
    agent_config: Path | None = None
    key_file: Path | None = None
    agent_id: UUID | None = None


def _bool(data: dict[str, object], key: str, default: bool) -> bool:
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise PolicyError(f"{key} must be true or false")
    return value


def _int(data: dict[str, object], key: str, default: int, low: int, high: int) -> int:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise PolicyError(f"{key} must be an integer between {low} and {high}")
    return value


def _path(data: dict[str, object], key: str) -> Path | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise PolicyError(f"{key} must be a path")
    return Path(value)


def parse_policy(text: str) -> NetControlPolicy:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"netcontrol.toml is not valid TOML: {exc}") from exc
    unknown = set(data) - _KEYS
    if unknown:
        raise PolicyError(f"unknown keys in netcontrol.toml: {sorted(unknown)}")
    raw_protected = data.get("protected", [])
    if not isinstance(raw_protected, list):
        raise PolicyError("protected must be a list")
    protected: list[Network] = []
    for entry in raw_protected:
        if not isinstance(entry, str):
            raise PolicyError("protected entries must be strings")
        try:
            protected.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError as exc:
            raise PolicyError(f"invalid protected entry: {entry}") from exc
    agent_id = data.get("agent_id")
    if agent_id is not None:
        try:
            agent_id = UUID(str(agent_id))
        except ValueError as exc:
            raise PolicyError("agent_id must be a UUID") from exc
    return NetControlPolicy(
        enabled=_bool(data, "enabled", False),
        max_minutes=_int(data, "max_minutes", DEFAULT_MAX_MINUTES, 1, MAX_MINUTES_LIMIT),
        max_rules=_int(data, "max_rules", DEFAULT_MAX_RULES, 1, 256),
        allow_inbound=_bool(data, "allow_inbound", True),
        protected=tuple(protected),
        agent_config=_path(data, "agent_config"),
        key_file=_path(data, "key_file"),
        agent_id=agent_id,
    )


def load_policy(path: Path) -> NetControlPolicy:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return NetControlPolicy()
    except OSError as exc:
        raise PolicyError(f"cannot read {path}: {exc}") from exc
    return parse_policy(text)


def render_default_policy(agent_config: str, key_file: str) -> str:
    """netcontrol.toml inicial (desactivado). Rutas como cadenas literales TOML."""
    for value in (agent_config, key_file):
        if "'" in value or "\n" in value:
            raise PolicyError("paths must not contain quotes or newlines")
    return (
        "# Sentra: política local del helper de control de red (Fase 7G.3).\n"
        "# Desactivado por defecto. Solo un administrador de ESTE equipo puede activarlo.\n"
        "# Tras cambiarlo, reinicia el helper (sentra-netcontrol / SentraNetControl).\n"
        "enabled = false\n"
        "# Duración máxima de un bloqueo en minutos (1-1440). El helper lo retira solo.\n"
        "max_minutes = 240\n"
        "# Reglas propias de Sentra vivas a la vez como máximo.\n"
        "max_rules = 32\n"
        "# Permitir bloqueos de entrada (pueden cortar la administración remota).\n"
        "allow_inbound = true\n"
        "# Direcciones o redes que nunca se bloquean, además de las que el helper calcula\n"
        "# (servidor Sentra, DNS, DHCP, gateway, loopback).\n"
        "protected = []\n"
        "# agent.toml del agente: de su api_url sale el servidor Sentra (siempre protegido).\n"
        f"agent_config = '{agent_config}'\n"
        "# Claves de firma de ESTE equipo (servidor: app.cli netcontrol-agent-key).\n"
        f"key_file = '{key_file}'\n"
        "# Opcional: solo se aceptan órdenes para este agent_id.\n"
        "# agent_id = '00000000-0000-0000-0000-000000000000'\n"
    )
