"""Regla propia de Sentra que el helper de control de red aplica (modelo común)."""

import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from sentra_agent.netcontrol import RULE_PREFIX, NetControlError


@dataclass(frozen=True)
class RuleSpec:
    rule_id: UUID
    address: str
    protocol: str | None
    port: int | None
    direction: str  # inbound | outbound | both
    expires_at: datetime

    def __post_init__(self) -> None:
        # Defensa en profundidad: los backends interpolan estos valores en plantillas fijas.
        parsed = ipaddress.ip_address(self.address)
        if str(parsed) != self.address:
            raise NetControlError("invalid_rule", "address is not canonical")
        if self.protocol not in (None, "tcp", "udp"):
            raise NetControlError("invalid_rule", "bad protocol")
        if self.port is not None and (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise NetControlError("invalid_rule", "bad port")
        if (self.protocol is None) != (self.port is None):
            raise NetControlError("invalid_rule", "protocol and port go together")
        if self.direction not in ("inbound", "outbound", "both"):
            raise NetControlError("invalid_rule", "bad direction")
        if self.expires_at.tzinfo is None:
            raise NetControlError("invalid_rule", "expiry needs a timezone")

    @property
    def version(self) -> int:
        return ipaddress.ip_address(self.address).version

    @property
    def directions(self) -> tuple[str, ...]:
        return ("inbound", "outbound") if self.direction == "both" else (self.direction,)

    def name(self, direction: str) -> str:
        return f"{RULE_PREFIX}{UUID(str(self.rule_id))}-{'in' if direction == 'inbound' else 'out'}"

    @property
    def names(self) -> list[str]:
        return [self.name(d) for d in self.directions]

    def expiry_stamp(self) -> str:
        return self.expires_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def as_dict(self) -> dict[str, object]:
        return {
            "rule_id": str(self.rule_id),
            "address": self.address,
            "protocol": self.protocol,
            "port": self.port,
            "direction": self.direction,
            "expires_at": self.expires_at.astimezone(UTC).isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "RuleSpec":
        port = data.get("port")
        protocol = data.get("protocol")
        expires = datetime.fromisoformat(str(data["expires_at"]))
        return cls(
            rule_id=UUID(str(data["rule_id"])),
            address=str(data["address"]),
            protocol=str(protocol) if protocol is not None else None,
            port=port if isinstance(port, int) and not isinstance(port, bool) else None,
            direction=str(data["direction"]),
            expires_at=expires if expires.tzinfo else expires.replace(tzinfo=UTC),
        )


def rule_id_from_name(name: str) -> UUID | None:
    """`SentraNC-<uuid>-in|out` -> uuid; cualquier otro nombre no es nuestro."""
    if not name.startswith(RULE_PREFIX):
        return None
    body = name[len(RULE_PREFIX) :]
    for suffix in ("-in", "-out"):
        if body.endswith(suffix):
            try:
                return UUID(body[: -len(suffix)])
            except ValueError:
                return None
    return None
