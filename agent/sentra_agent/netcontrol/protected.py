"""Direcciones que el helper de control de red nunca bloquea (calculadas en el equipo).

El servidor ya rechaza estas direcciones, pero el helper no se fía: un servidor comprometido
o mal configurado no debe poder cortar al equipo de su gestión, su DNS, su DHCP o su gateway.
"""

import ipaddress
from collections.abc import Iterable

from sentra_agent.isolation.addresses import LOOPBACK, Network

# Siempre protegidas: loopback, link-local, multicast, sin especificar y difusión.
FIXED: tuple[Network, ...] = (
    *LOOPBACK,
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("255.255.255.255/32"),
)


def _hosts(values: Iterable[str]) -> list[Network]:
    found: list[Network] = []
    for value in values:
        try:
            found.append(ipaddress.ip_network(str(value).split("%", 1)[0].strip()))
        except ValueError:
            continue
    return found


def protected_networks(
    server_addresses: Iterable[str],
    dns_servers: Iterable[str] = (),
    dhcp_server: str | None = None,
    gateways: Iterable[str] = (),
    extra: Iterable[Network] = (),
) -> list[tuple[Network, str]]:
    """(red, motivo) de todo lo que no se puede bloquear en este equipo."""
    entries: list[tuple[Network, str]] = [(net, "reserved") for net in FIXED]
    entries.extend((net, "sentra_server") for net in _hosts(server_addresses))
    entries.extend((net, "dns") for net in _hosts(dns_servers))
    if dhcp_server:
        entries.extend((net, "dhcp") for net in _hosts([dhcp_server]))
    entries.extend((net, "gateway") for net in _hosts(gateways))
    entries.extend((net, "policy") for net in extra)
    return entries


def protection_reason(address: str, entries: list[tuple[Network, str]]) -> str | None:
    parsed = ipaddress.ip_address(address)
    for network, reason in entries:
        if parsed.version == network.version and parsed in network:
            return reason
    return None
