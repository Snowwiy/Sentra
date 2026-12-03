"""Catálogo cerrado de controles defensivos de red (Fase 7G.1, contrato v2).

Una capacidad existe solo si está aquí, con su forma de objetivo exacta y la lista de
ejecutores que podrían aplicarla. Nada se registra desde la API ni desde un playbook: no hay
operaciones genéricas de firewall ni campos donde quepa un comando, una regla en texto libre o
una dirección de un servidor externo.

Qué ejecuta cada capacidad (y qué NO garantiza, para que la UI no exagere el efecto):
- `endpoint_block_ip` / `endpoint_block_flow`: regla propia en el firewall del equipo
  (Windows Defender Firewall o nftables) mediante el helper `sentra-netcontrol` del agente.
  Solo cubre el tráfico de ESE equipo.
- `perimeter_block_ip`: alta de una dirección en una tabla/alias de un firewall perimetral
  mediante un adaptador aprobado. Solo afecta al tráfico que pasa por ese firewall.
- `dns_block_domain`: sin adaptador verificable en 7G (unsupported); solo plan manual. Un
  bloqueo DNS no impide conectar por IP ni con DNS cifrado.
- `vlan_quarantine`: solicitud de cuarentena en el switch; solo plan manual (no hay
  integración de switches con escritura).
- `manual_containment`: registro de una contención hecha a mano (cable, puerto, Wi-Fi).

Que una capacidad esté en el catálogo no la hace disponible: `availability()` en el servicio
comprueba en cada petición si hay un ejecutor compatible, sano y habilitado.
"""

import ipaddress
from dataclasses import dataclass
from typing import Any, Literal

from app.incidents.network_controls import ControlTargetError, _domain

CONTRACT_VERSION = 2
ExecutionMode = Literal["manual", "dry_run", "managed"]
ExecutorKind = Literal["endpoint_agent", "perimeter_adapter", "dns_adapter", "manual"]
RiskLevel = Literal["low", "medium", "high", "critical"]
EXECUTION_MODES: tuple[ExecutionMode, ...] = ("manual", "dry_run", "managed")
MANUAL_METHODS = (
    "cable_disconnected",
    "switch_port_disabled",
    "vlan_moved",
    "wifi_blocked",
    "router_rule",
    "other",
)


@dataclass(frozen=True)
class Capability:
    id: str
    name: str
    description: str
    # Qué hace exactamente y qué no garantiza (se muestra tal cual en el asistente).
    effect: str
    limitations: tuple[str, ...]
    risk_level: RiskLevel
    # Ejecutores capaces en principio. "manual" siempre significa instrucciones al operador.
    executors: tuple[ExecutorKind, ...]
    modes: tuple[ExecutionMode, ...]
    target_keys: frozenset[str]
    requires_asset: bool
    requires_site: bool
    directional: bool
    # Operaciones del ejecutor que puede usar (contrato v2).
    operations: tuple[str, ...] = ("preview", "apply", "verify", "revert", "status")
    # Motivo documentado cuando ningún ejecutor real existe (p. ej. sin API oficial verificada).
    unsupported_reason: str | None = None

    @property
    def managed(self) -> bool:
        return "managed" in self.modes


CAPABILITIES: dict[str, Capability] = {
    cap.id: cap
    for cap in (
        Capability(
            id="endpoint_block_ip",
            name="Bloquear una IP en el equipo",
            description="Regla propia de Sentra en el firewall del equipo que bloquea el"
            " tráfico con UNA dirección remota (entrada, salida o ambas), con caducidad.",
            effect="El helper sentra-netcontrol del equipo añade una regla con identidad de"
            " Sentra, la lee de vuelta y la retira al caducar o al revertir.",
            limitations=(
                "Solo afecta al tráfico de este equipo, no al resto de la red.",
                "Una regla creada no demuestra por sí sola que el tráfico esté bloqueado: la"
                " verificación lee la regla de vuelta; el efecto sobre el tráfico se comprueba"
                " en QA física.",
                "Si la dirección es compartida (CDN, NAT) se bloquea a todos sus servicios.",
            ),
            risk_level="high",
            executors=("endpoint_agent", "manual"),
            modes=("manual", "dry_run", "managed"),
            target_keys=frozenset({"address"}),
            requires_asset=True,
            requires_site=False,
            directional=True,
        ),
        Capability(
            id="endpoint_block_flow",
            name="Bloquear una comunicación concreta en el equipo",
            description="Como bloquear una IP, pero limitado a un protocolo (TCP o UDP) y un"
            " puerto: puerto remoto en salida, puerto local en entrada.",
            effect="Regla propia de Sentra en el firewall del equipo limitada a dirección,"
            " protocolo y puerto, con caducidad y verificación por lectura.",
            limitations=(
                "Solo afecta al tráfico de este equipo.",
                "Otro puerto o protocolo hacia la misma dirección sigue permitido.",
            ),
            risk_level="high",
            executors=("endpoint_agent", "manual"),
            modes=("manual", "dry_run", "managed"),
            target_keys=frozenset({"address", "protocol", "port"}),
            requires_asset=True,
            requires_site=False,
            directional=True,
        ),
        Capability(
            id="perimeter_block_ip",
            name="Bloquear una IP en el firewall perimetral",
            description="Añade UNA dirección a la tabla de bloqueo que un administrador"
            " preparó en un firewall perimetral con adaptador aprobado.",
            effect="El adaptador añade la dirección a la tabla/alias propio de Sentra, lo lee"
            " de vuelta y la quita al caducar o al revertir. Nunca crea ni modifica reglas.",
            limitations=(
                "Solo bloquea el tráfico que atraviesa ese firewall: el tráfico interno de la"
                " misma red no pasa por él.",
                "El efecto depende de la regla que el administrador creó con esa tabla.",
                "Conexiones ya establecidas pueden seguir hasta que caduque su estado.",
            ),
            risk_level="critical",
            executors=("perimeter_adapter", "manual"),
            modes=("manual", "dry_run", "managed"),
            target_keys=frozenset({"address"}),
            requires_asset=False,
            requires_site=True,
            directional=False,
        ),
        Capability(
            id="dns_block_domain",
            name="Bloquear un dominio en DNS",
            description="Solicitud de bloqueo de un dominio en el resolvedor DNS de la red.",
            effect="Plan manual: Sentra no integra ningún resolvedor DNS con escritura.",
            limitations=(
                "Un bloqueo DNS no impide conectar por IP ni con DNS cifrado (DoH/DoT).",
                "No es equivalente a bloquear una IP.",
            ),
            risk_level="medium",
            executors=("manual",),
            modes=("manual",),
            target_keys=frozenset({"domain"}),
            requires_asset=False,
            requires_site=True,
            directional=False,
            operations=("preview",),
            unsupported_reason="Sin adaptador DNS con contrato oficial verificado en 7G.",
        ),
        Capability(
            id="vlan_quarantine",
            name="Solicitar cuarentena de VLAN",
            description="Solicitud de mover el puerto del equipo a una VLAN de cuarentena.",
            effect="Plan manual para el equipo de red: Sentra no escribe en switches.",
            limitations=(
                "La cuarentena la aplica una persona en el switch o el controlador.",
                "No es equivalente a bloquear tráfico en el equipo o en el perímetro.",
            ),
            risk_level="critical",
            executors=("manual",),
            modes=("manual",),
            target_keys=frozenset({"quarantine_vlan"}),
            requires_asset=True,
            requires_site=False,
            directional=False,
            operations=("preview",),
            unsupported_reason="Sin integración de switches con escritura (decisión 6B).",
        ),
        Capability(
            id="manual_containment",
            name="Registrar una contención manual",
            description="Deja constancia de una contención hecha fuera de Sentra (cable,"
            " puerto del switch, Wi-Fi, regla en el router) con quién y cuándo.",
            effect="Solo registro. Sentra no verifica el efecto y lo muestra así.",
            limitations=("Sentra no puede verificar una medida que no aplicó.",),
            risk_level="medium",
            executors=("manual",),
            modes=("manual",),
            target_keys=frozenset({"method"}),
            requires_asset=True,
            requires_site=False,
            directional=False,
            operations=("preview",),
        ),
    )
}

# Ejecutor -> capacidades que puede aplicar de forma gestionada.
EXECUTOR_CAPABILITIES: dict[str, frozenset[str]] = {
    "endpoint_agent": frozenset({"endpoint_block_ip", "endpoint_block_flow"}),
    "perimeter_adapter": frozenset({"perimeter_block_ip"}),
    "dns_adapter": frozenset(),
}


def get_capability(control_type: str) -> Capability:
    capability = CAPABILITIES.get(control_type)
    if capability is None:
        raise ControlTargetError("unknown control type")
    return capability


def normalize_address(value: Any) -> str:
    """UNA dirección IP de host, normalizada. Sin rangos en 7G (un /24 no es un control).

    Se rechazan las direcciones que nunca son un objetivo legítimo: loopback, link-local,
    multicast, no especificada, reservada y broadcast. Las protegidas por política se
    comprueban aparte (protection.py) porque dependen del site y de la configuración.
    """
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise ControlTargetError("address is required")
    text = value.strip()
    if "/" in text:
        prefix = text.split("/", 1)[1]
        # "/32" o "/128" son una sola dirección escrita en CIDR: se aceptan y se normalizan.
        if prefix not in ("32", "128"):
            raise ControlTargetError("address must be a single host, not a network")
        text = text.split("/", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ControlTargetError("address is not a valid IP address") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
        or str(address) == "255.255.255.255"
    ):
        raise ControlTargetError(
            "address cannot be loopback, link-local, multicast, unspecified or reserved"
        )
    return str(address)


def _port(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ControlTargetError("port must be an integer between 1 and 65535")
    return value


def normalize_target(control_type: str, target: dict[str, Any]) -> dict[str, Any]:
    """Objetivo validado con las claves EXACTAS del tipo (nada extra llega a la base)."""
    capability = get_capability(control_type)
    if not isinstance(target, dict):
        raise ControlTargetError("target must be an object")
    keys = set(target)
    optional = {"quarantine_vlan"} if control_type == "vlan_quarantine" else set()
    if keys - capability.target_keys:
        raise ControlTargetError(
            "unexpected target keys: " + ", ".join(sorted(keys - capability.target_keys))
        )
    missing = capability.target_keys - keys - optional
    if missing:
        raise ControlTargetError("missing target keys: " + ", ".join(sorted(missing)))
    if control_type in ("endpoint_block_ip", "perimeter_block_ip"):
        return {"address": normalize_address(target["address"])}
    if control_type == "endpoint_block_flow":
        protocol = target["protocol"]
        if protocol not in ("tcp", "udp"):
            raise ControlTargetError("protocol must be tcp or udp")
        return {
            "address": normalize_address(target["address"]),
            "protocol": protocol,
            "port": _port(target["port"]),
        }
    if control_type == "dns_block_domain":
        return {"domain": _domain(target["domain"], wildcard=False)}
    if control_type == "vlan_quarantine":
        vlan = target.get("quarantine_vlan")
        if vlan is not None and (
            isinstance(vlan, bool) or not isinstance(vlan, int) or not 1 <= vlan <= 4094
        ):
            raise ControlTargetError("quarantine_vlan must be a VLAN id between 1 and 4094")
        return {"quarantine_vlan": vlan}
    method = target["method"]
    if method not in MANUAL_METHODS:
        raise ControlTargetError("method must be one of: " + ", ".join(MANUAL_METHODS))
    return {"method": method}


def check_direction(control_type: str, direction: str | None) -> str | None:
    capability = get_capability(control_type)
    if capability.directional:
        if direction not in ("inbound", "outbound", "both"):
            raise ControlTargetError("direction must be inbound, outbound or both")
        return direction
    if direction is not None:
        raise ControlTargetError("this control has no direction")
    return None


def check_mode(control_type: str, mode: str) -> None:
    capability = get_capability(control_type)
    if mode not in capability.modes:
        raise ControlTargetError(f"{control_type} supports only: " + ", ".join(capability.modes))


def executor_for(control_type: str, mode: str) -> ExecutorKind:
    """Ejecutor que corresponde al modo: manual siempre es "manual" (nunca se registra como
    gestionada una medida aplicada a mano)."""
    capability = get_capability(control_type)
    if mode == "manual":
        return "manual"
    for executor in capability.executors:
        if executor != "manual":
            return executor
    raise ControlTargetError("no managed executor exists for this control")


def describe_target(control_type: str, target: dict[str, Any], direction: str | None) -> str:
    """Frase corta para el timeline y la UI (sin la justificación, que es texto libre)."""
    arrow = {"inbound": " (entrada)", "outbound": " (salida)", "both": " (entrada y salida)"}
    suffix = arrow.get(direction or "", "")
    if control_type == "endpoint_block_ip":
        return f"bloquear {target.get('address')} en el equipo{suffix}"
    if control_type == "endpoint_block_flow":
        return (
            f"bloquear {target.get('protocol')}/{target.get('port')} con"
            f" {target.get('address')} en el equipo{suffix}"
        )
    if control_type == "perimeter_block_ip":
        return f"bloquear {target.get('address')} en el firewall perimetral"
    if control_type == "dns_block_domain":
        return f"bloquear el dominio {target.get('domain')} en DNS (manual)"
    if control_type == "vlan_quarantine":
        vlan = target.get("quarantine_vlan")
        return "cuarentena de VLAN" + (f" {vlan}" if vlan else "") + " (manual)"
    return f"contención manual ({target.get('method')})"
