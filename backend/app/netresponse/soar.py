"""SOAR de contención de red (Fase 7G.5): propuestas a partir de la evidencia de un caso.

Las propuestas salen SOLO de evidencia ya enlazada al incidente y con reglas fijas por
escenario; no hay inferencias, texto libre ni IA. Una propuesta nunca aplica nada: como mucho
se convierte en un BORRADOR de control (acción `prepare_network_containment` o el asistente
de la consola), que después sigue el flujo normal (envío, aprobación dual, revalidación).

Escenarios:

- `ioc_ip`: coincidencias de TI con IP remota de conexión y NDR-TI-001 -> bloqueo saliente
  en el equipo y en el perímetro.
- `persistent_comms`: NDR-BEH-003 (conexiones periódicas) -> bloqueo saliente del destino.
- `endpoint_compromise`: equipos del caso -> contención manual (aislamiento 6E o puerto) más
  las IPs externas que el caso ya identifica.
- `dns_anomaly`: NDR-DNS-002 (túnel) y NDR-DNS-003 (resolvedor externo) -> bloqueo DNS
  (plan manual) o del resolvedor.
- `siem_high_priority`: eventos SIEM high/critical añadidos al caso -> bloqueo del extremo
  externo.
- `ndr_correlated`: anomalías NDR confirmadas de los equipos del caso -> bloqueo de las IPs
  remotas que identifican.
- `unauthorized_access`: TI con IP de origen de autenticación y eventos SIEM de
  autenticación -> bloqueo entrante en el equipo.

Solo se proponen direcciones externas (nunca redes internas, loopback ni reservadas); el
servidor vuelve a comprobar las redes protegidas al crear el borrador.
"""

from dataclasses import dataclass, field
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.incident import Incident, IncidentAsset, IncidentThreatMatch
from app.models.ndr import NdrAnomaly
from app.models.siem import IncidentSiemEvent
from app.models.threat_intel import ThreatIntelMatch
from app.ndr.addresses import is_external

Scenario = Literal[
    "ioc_ip",
    "persistent_comms",
    "endpoint_compromise",
    "dns_anomaly",
    "siem_high_priority",
    "ndr_correlated",
    "unauthorized_access",
]
SCENARIOS: tuple[str, ...] = (
    "ioc_ip",
    "persistent_comms",
    "endpoint_compromise",
    "dns_anomaly",
    "siem_high_priority",
    "ndr_correlated",
    "unauthorized_access",
)
SCENARIO_NAMES = {
    "ioc_ip": "IP maliciosa (indicador de compromiso)",
    "persistent_comms": "Comunicación persistente sospechosa",
    "endpoint_compromise": "Equipo comprometido",
    "dns_anomaly": "Anomalía DNS",
    "siem_high_priority": "Evento SIEM de prioridad alta",
    "ndr_correlated": "Anomalías NDR correlacionadas",
    "unauthorized_access": "Acceso no autorizado",
}
MAX_PROPOSALS = 20
_BAD_MATCH = ("dismissed",)
_HIGH = ("high", "critical")


@dataclass
class Proposal:
    proposal_id: str
    scenario: str
    title: str
    rationale: str
    control_type: str
    target: dict[str, Any]
    direction: str | None
    asset: Asset | None
    site_id: int | None
    source_type: str | None
    source_id: str | None
    # Lo que la consola debe explicar: qué hace y qué no hace este control.
    caveats: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "scenario": self.scenario,
            "title": self.title,
            "rationale": self.rationale,
            "control_type": self.control_type,
            "target": self.target,
            "direction": self.direction,
            "asset_id": str(self.asset.public_id) if self.asset else None,
            "source": (
                {"type": self.source_type, "id": self.source_id} if self.source_type else None
            ),
            "caveats": self.caveats,
        }


def _assets(session: Session, incident: Incident) -> list[Asset]:
    return list(
        session.scalars(
            select(Asset)
            .join(IncidentAsset, IncidentAsset.asset_id == Asset.id)
            .where(IncidentAsset.incident_id == incident.id)
            .order_by(Asset.id)
            .limit(50)
        )
    )


def _ip(value: Any) -> str | None:
    text = str(value or "").strip()
    return text if text and is_external(text) else None


class _Builder:
    def __init__(self, scenario: str) -> None:
        self.scenario = scenario
        self.items: list[Proposal] = []
        self._seen: set[tuple[str, str, str | None, int | None]] = set()

    def block_ip(
        self,
        asset: Asset,
        address: str,
        direction: str,
        why: str,
        source_type: str | None,
        source_id: str | None,
        *,
        perimeter: bool = True,
    ) -> None:
        self._add(
            Proposal(
                proposal_id=f"endpoint:{asset.public_id}:{direction}:{address}",
                scenario=self.scenario,
                title=f"Bloquear {address} ({'salida' if direction == 'outbound' else 'entrada'})"
                f" en {asset.display_name}",
                rationale=why,
                control_type="endpoint_block_ip",
                target={"address": address},
                direction=direction,
                asset=asset,
                site_id=asset.site_id,
                source_type=source_type,
                source_id=source_id,
                caveats=["Solo cubre el tráfico de ese equipo."],
            )
        )
        if perimeter and direction == "outbound" and asset.site_id is not None:
            self._add(
                Proposal(
                    proposal_id=f"perimeter:{asset.site_id}:{address}",
                    scenario=self.scenario,
                    title=f"Bloquear {address} en el firewall perimetral del site",
                    rationale=why,
                    control_type="perimeter_block_ip",
                    target={"address": address},
                    direction=None,
                    asset=None,
                    site_id=asset.site_id,
                    source_type=source_type,
                    source_id=source_id,
                    caveats=[
                        "Solo afecta al tráfico que atraviesa ese firewall.",
                        "Depende de la regla que el administrador creó con la tabla de Sentra.",
                    ],
                )
            )

    def manual(self, asset: Asset, title: str, why: str, method: str, caveats: list[str]) -> None:
        self._add(
            Proposal(
                proposal_id=f"manual:{asset.public_id}:{method}",
                scenario=self.scenario,
                title=title,
                rationale=why,
                control_type="manual_containment",
                target={"method": method},
                direction=None,
                asset=asset,
                site_id=asset.site_id,
                source_type=None,
                source_id=None,
                caveats=caveats,
            )
        )

    def dns(self, asset: Asset, domain: str, why: str, source_id: str) -> None:
        self._add(
            Proposal(
                proposal_id=f"dns:{asset.site_id}:{domain}",
                scenario=self.scenario,
                title=f"Bloquear la resolución de {domain}",
                rationale=why,
                control_type="dns_block_domain",
                target={"domain": domain},
                direction=None,
                asset=asset,
                site_id=asset.site_id,
                source_type="ndr_anomaly",
                source_id=source_id,
                caveats=[
                    "Sin adaptador DNS verificable: es un plan manual.",
                    "Un bloqueo DNS no impide conectar por IP ni con DNS cifrado.",
                ],
            )
        )

    def _add(self, proposal: Proposal) -> None:
        key = (
            proposal.control_type,
            str(sorted(proposal.target.items())),
            proposal.direction,
            proposal.asset.id if proposal.asset else proposal.site_id,
        )
        if key in self._seen or len(self.items) >= MAX_PROPOSALS:
            return
        self._seen.add(key)
        self.items.append(proposal)


def _threat_matches(
    session: Session, incident: Incident, assets: list[Asset], observation: str
) -> list[tuple[str, Asset, str | None]]:
    """(valor observado, equipo, id del match vivo) de las coincidencias de TI del caso.

    Se usa la copia guardada en el caso (sobrevive a la retención). Un match descartado como
    falso positivo no propone nada; sin match vivo el equipo solo se deduce si el caso tiene
    uno solo, y la propuesta va sin referencia de origen.
    """
    rows = session.execute(
        select(IncidentThreatMatch, ThreatIntelMatch)
        .outerjoin(ThreatIntelMatch, ThreatIntelMatch.id == IncidentThreatMatch.match_id)
        .where(
            IncidentThreatMatch.incident_id == incident.id,
            IncidentThreatMatch.observation_type == observation,
            IncidentThreatMatch.classification == "malicious",
        )
        .order_by(IncidentThreatMatch.id)
        .limit(50)
    ).all()
    out: list[tuple[str, Asset, str | None]] = []
    for copy, live in rows:
        if live is not None and live.status in _BAD_MATCH:
            continue
        owner = (
            next((a for a in assets if a.id == live.asset_id), None)
            if live is not None
            else (assets[0] if len(assets) == 1 else None)
        )
        if owner is not None:
            out.append(
                (copy.observed_value, owner, str(live.public_id) if live is not None else None)
            )
    return out


def _anomalies(session: Session, assets: list[Asset], rules: tuple[str, ...]) -> list[NdrAnomaly]:
    if not assets:
        return []
    return list(
        session.scalars(
            select(NdrAnomaly)
            .where(
                NdrAnomaly.asset_id.in_([a.id for a in assets]),
                NdrAnomaly.rule_id.in_(rules),
                NdrAnomaly.verdict != "observed",
                NdrAnomaly.status != "dismissed",
            )
            .order_by(NdrAnomaly.id.desc())
            .limit(50)
        )
    )


def _siem(session: Session, incident: Incident) -> list[IncidentSiemEvent]:
    return list(
        session.scalars(
            select(IncidentSiemEvent)
            .where(IncidentSiemEvent.incident_id == incident.id)
            .order_by(IncidentSiemEvent.id)
            .limit(100)
        )
    )


def _asset_for(assets: list[Asset], ip: str | None) -> Asset | None:
    """Equipo del caso al que se refiere un evento: el de esa IP o, si solo hay uno, ese."""
    if ip:
        for asset in assets:
            if asset.primary_ip == ip:
                return asset
    return assets[0] if len(assets) == 1 else None


def propose(session: Session, incident: Incident, scenario: str) -> list[Proposal]:
    """Propuestas del escenario a partir de la evidencia del caso (sin efectos)."""
    if scenario not in SCENARIOS:
        raise ValueError("unknown scenario")
    assets = _assets(session, incident)
    out = _Builder(scenario)
    if scenario in ("ioc_ip", "endpoint_compromise"):
        for value, holder, match_id in _threat_matches(
            session, incident, assets, "connection_remote_ip"
        ):
            ip = _ip(value)
            if ip:
                out.block_ip(
                    holder,
                    ip,
                    "outbound",
                    f"El equipo conectó con {ip}, clasificada como maliciosa por la"
                    " inteligencia de amenazas.",
                    "threat_match" if match_id else None,
                    match_id,
                )
    if scenario in ("unauthorized_access", "endpoint_compromise"):
        for value, holder, match_id in _threat_matches(session, incident, assets, "auth_source_ip"):
            ip = _ip(value)
            if ip:
                out.block_ip(
                    holder,
                    ip,
                    "inbound",
                    f"Inicio de sesión desde {ip}, clasificada como maliciosa.",
                    "threat_match" if match_id else None,
                    match_id,
                    perimeter=False,
                )
    if scenario in ("persistent_comms", "ndr_correlated", "endpoint_compromise"):
        for row in _anomalies(session, assets, ("NDR-BEH-003",)):
            owner = next((a for a in assets if a.id == row.asset_id), None)
            ip = _ip((row.evidence or {}).get("dst_ip"))
            if owner and ip:
                out.block_ip(
                    owner,
                    ip,
                    "outbound",
                    f"Conexiones periódicas muy regulares hacia {ip} (posible C2).",
                    "ndr_anomaly",
                    str(row.public_id),
                )
    if scenario in ("ndr_correlated", "ioc_ip"):
        for row in _anomalies(session, assets, ("NDR-TI-001",)):
            owner = next((a for a in assets if a.id == row.asset_id), None)
            evidence = row.evidence or {}
            ip = (
                _ip(evidence.get("indicator_value"))
                if evidence.get("indicator_type") in ("ipv4", "ipv6")
                else None
            )
            if owner and ip:
                out.block_ip(
                    owner,
                    ip,
                    "outbound",
                    f"Tráfico observado hacia {ip}, presente en la inteligencia de amenazas.",
                    "ndr_anomaly",
                    str(row.public_id),
                )
    if scenario in ("dns_anomaly", "ndr_correlated"):
        for row in _anomalies(session, assets, ("NDR-DNS-002", "NDR-DNS-003")):
            owner = next((a for a in assets if a.id == row.asset_id), None)
            if owner is None:
                continue
            evidence = row.evidence or {}
            if row.rule_id == "NDR-DNS-002" and evidence.get("parent"):
                out.dns(
                    owner,
                    str(evidence["parent"])[:253],
                    "Nombres codificados bajo este dominio: posible túnel DNS.",
                    str(row.public_id),
                )
            ip = _ip(evidence.get("resolver_ip")) if row.rule_id == "NDR-DNS-003" else None
            if ip:
                out.block_ip(
                    owner,
                    ip,
                    "outbound",
                    "El equipo usa un resolvedor DNS externo en lugar de los corporativos.",
                    "ndr_anomaly",
                    str(row.public_id),
                    perimeter=False,
                )
    if scenario in ("siem_high_priority", "unauthorized_access", "endpoint_compromise"):
        for item in _siem(session, incident):
            snap = item.snapshot or {}
            severity = str(snap.get("severity") or "").lower()
            category = str(snap.get("category") or "").lower()
            if scenario in ("siem_high_priority", "endpoint_compromise") and severity not in _HIGH:
                continue
            if scenario == "unauthorized_access" and category != "authentication":
                continue
            src, dst = _ip(snap.get("src_ip")), _ip(snap.get("dst_ip"))
            local = str(snap.get("dst_ip") or "") if src else str(snap.get("src_ip") or "")
            target_asset = _asset_for(assets, local or None)
            if target_asset is None:
                continue
            why = f"Evento SIEM {item.event_type} ({severity or 'sin severidad'})."
            if src:
                out.block_ip(
                    target_asset, src, "inbound", why, "siem_event", str(item.event_public_id),
                    perimeter=False,
                )  # fmt: skip
            if dst and scenario != "unauthorized_access":
                out.block_ip(
                    target_asset, dst, "outbound", why, "siem_event", str(item.event_public_id)
                )
    if scenario == "endpoint_compromise":
        for asset in assets:
            out.manual(
                asset,
                f"Contener {asset.display_name} (aislamiento o puerto del switch)",
                "Un equipo comprometido se contiene entero: usa el flujo de Aislamiento (con"
                " doble confirmación) o deshabilita su puerto, y registra aquí lo hecho.",
                "switch_port_disabled",
                [
                    "Sentra no aísla desde este flujo: el aislamiento tiene su propio proceso.",
                    "Un bloqueo de IPs concretas no basta si el equipo está comprometido.",
                ],
            )
    return out.items
