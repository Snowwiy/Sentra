"""Direcciones que ningún control de red puede bloquear (Fase 7G.1).

Bloquear el gateway, el DNS, el DHCP, el servidor Sentra o la red de gestión no contiene una
amenaza: deja sin red (o sin gestión) al equipo o al site entero, y puede impedir la propia
reversión. Por eso la protección se evalúa en DOS sitios independientes:

1. Aquí, en el servidor, al crear, al aprobar y otra vez justo antes de enviar, con lo que el
   servidor sabe: redes protegidas declaradas por un admin (por site o globales), las de la
   configuración (NETWORK_RESPONSE_PROTECTED_CIDRS), las direcciones del servidor Sentra, los
   gateways que NDR vio anunciados por DHCP, las direcciones del propio activo y las de
   gestión de los adaptadores perimetrales.
2. En el ejecutor (helper sentra-netcontrol o adaptador), con lo que solo él sabe: su DNS,
   su DHCP, su gateway y el servidor Sentra resuelto desde su propia configuración. El
   servidor no puede desactivar esa segunda comprobación.

Este módulo es puro: recibe la lista ya reunida y decide.
"""

import ipaddress
from dataclasses import dataclass
from typing import Any

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class ProtectedEntry:
    network: Network
    kind: str
    label: str
    # De dónde sale: "admin", "settings", "server", "ndr_gateway", "asset", "adapter".
    source: str

    def as_dict(self) -> dict[str, str]:
        return {
            "cidr": str(self.network),
            "kind": self.kind,
            "label": self.label[:200],
            "source": self.source,
        }


def entry(value: str, kind: str, label: str, source: str) -> ProtectedEntry | None:
    """Entrada protegida o None si el valor no es una dirección/red válida (se ignora)."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except (ValueError, AttributeError):
        return None
    return ProtectedEntry(network, kind, label, source)


def matches(address: str, protected: list[ProtectedEntry]) -> list[ProtectedEntry]:
    """Entradas protegidas que contienen la dirección (vacío = se puede bloquear)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return []
    return [p for p in protected if p.network.version == ip.version and ip in p.network]


def evaluate(address: str | None, protected: list[ProtectedEntry]) -> dict[str, Any]:
    """Resultado guardado con la solicitud: si está bloqueada y por qué entradas."""
    if address is None:
        return {"checked": False, "blocked": False, "matches": [], "checked_entries": 0}
    found = matches(address, protected)
    return {
        "checked": True,
        "blocked": bool(found),
        "matches": [p.as_dict() for p in found],
        "checked_entries": len(protected),
    }
