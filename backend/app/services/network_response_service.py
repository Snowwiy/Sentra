"""Respuesta de red controlada (Fase 7G, docs/fase-7g-architecture.md).

Extiende las solicitudes de control de red de 7A.6 (misma tabla, mismo incidente, misma
auditoría) con el contrato v2: catálogo cerrado, modos de ejecución, ejecutores, protección de
direcciones, huella material, máquina de estados e historial verificable. No es un segundo
motor de respuesta: lo que toca un equipo o un firewall se ejecuta como acción del Response
Engine (app/response/catalog.py) con su política, su cola de comandos y su auditoría.

Reglas que este servicio garantiza (y comprueba otra vez en cada paso, nunca de memoria):
1. Todo control cuelga de un incidente; su activo debe formar parte del caso.
2. El objetivo tiene las claves exactas del tipo; nada de rangos, comodines ni texto libre.
3. Ninguna dirección protegida (gateway, DNS, DHCP, servidor Sentra, gestión, redes críticas,
   el propio activo) puede ser objetivo. El ejecutor repite la comprobación con sus datos.
4. `manual` nunca se convierte en `managed`: aplicar a mano se registra como manual.
5. Con NETWORK_RESPONSE_ENABLED=false (por defecto) solo existen solicitudes manuales.
6. Las detecciones, la IA y los playbooks pueden PROPONER (borrador o pendiente de aprobación);
   nunca aprobar ni ejecutar.
"""

import hashlib
import json
import logging
import socket
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, parse_name_list
from app.core.exceptions import (
    ConflictError,
    IncidentRelationError,
    NetworkControlConflictError,
    NetworkControlStateError,
    NotFoundError,
    PermissionDeniedError,
    SentraError,
)
from app.core.permissions import Permission
from app.incidents import workflow
from app.incidents.network_controls import ControlTargetError
from app.incidents.workflow import incident_key
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.case_operations import (
    ACTIVE_CONTROL_STATES,
    NetworkControlRequest,
)
from app.models.detection import Detection
from app.models.incident import Incident, IncidentActivity, IncidentAsset
from app.models.ndr import NdrAnomaly, NdrIpMacBinding
from app.models.network_response import (
    NetworkAdapter,
    NetworkControlApproval,
    NetworkControlEvent,
    NetworkProtectedRange,
)
from app.models.response import ResponseExecution
from app.models.siem import SiemEvent
from app.models.site import Site
from app.models.threat_intel import ThreatIntelMatch
from app.models.user import User
from app.netresponse import (
    approvals,
    catalog,
    dispatch,
    endpoint,
    executors,
    perimeter,
    protection,
    soar,
)
from app.netresponse.material import material, material_hash
from app.netresponse.states import (
    DECISION_STATES,
    REVERTIBLE_STATES,
    TERMINAL_STATES,
    check_transition,
    legacy_status,
)
from app.response.results import clean_text
from app.schemas.network_response import (
    ApprovalRead,
    CapabilityCatalog,
    CapabilityRead,
    ControlAction,
    ControlCreate,
    ControlDecision,
    ControlDetail,
    ControlEventRead,
    ControlList,
    ControlPreview,
    ControlRead,
    ControlRefRead,
    ControlReject,
    ControlRevert,
    ControlSpec,
    ControlUpdate,
    DraftOutcome,
    DraftsRequest,
    DraftsResult,
    ExecutorAvailability,
    ManualReport,
    ProposalList,
    ProposalRead,
    ProtectedRangeCreate,
    ProtectedRangeList,
    ProtectedRangeRead,
    ProtectionRead,
)
from app.services import audit_service
from app.services.audit_service import Actor

logger = logging.getLogger(__name__)

# 7G.3: el ejecutor del equipo (sobre firmado por el Response Engine). 7G.4 añade el perimetral.
endpoint.register()
perimeter.register()
SYSTEM = Actor("system")


class NetworkResponseDisabledError(ConflictError):
    code = "network_response_disabled"


class ControlValidationError(SentraError):
    status_code = 422
    code = "network_control_invalid"


class ControlProtectedError(SentraError):
    status_code = 422
    code = "network_control_protected_address"


class ControlLimitError(ConflictError):
    code = "network_control_limit"


class ControlDuplicateError(ConflictError):
    code = "network_control_duplicate"


class ExecutorUnavailableError(ConflictError):
    code = "network_control_executor_unavailable"


class SelfApprovalError(PermissionDeniedError):
    # Nadie aprueba ni rechaza su propia solicitud (en ningún modo ni rol).
    code = "network_control_self_approval"


class ApprovalsInvalidError(ConflictError):
    # Al despachar, alguna aprobación dejó de valer (cuenta desactivada, rol cambiado...):
    # el control vuelve a pending_approval y necesita aprobaciones nuevas.
    code = "network_control_approvals_invalid"


class MaterialMismatchError(ConflictError):
    # El aprobador vio otro contenido material distinto del actual.
    code = "network_control_material_mismatch"


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class NetOperator:
    user: User
    actor: Actor
    permissions: frozenset[Permission]

    @classmethod
    def from_context(
        cls, user: User, client_ip: str | None, permissions: Iterable[Permission]
    ) -> "NetOperator":
        return cls(user, Actor.for_user(user, client_ip), frozenset(permissions))

    def has(self, permission: Permission) -> bool:
        return permission in self.permissions


# --- Historial (timeline verificable) ----------------------------------------------------------


def record_event(
    session: Session,
    control: NetworkControlRequest,
    kind: str,
    summary: str,
    *,
    actor: Actor,
    from_state: str | None = None,
    to_state: str | None = None,
    details: dict[str, Any] | None = None,
    execution_id: int | None = None,
    now: datetime | None = None,
    audit_result: str = audit_service.SUCCESS,
) -> NetworkControlEvent:
    """Una entrada append-only del control, su reflejo en el caso y en la auditoría.

    Las tres se escriben en la misma transacción que el cambio de estado: si el commit falla,
    no queda un estado sin su evidencia ni una evidencia de algo que no pasó.
    """
    now = now or _now()
    text = clean_text(summary, 300)
    clean = dict(details or {})
    event = NetworkControlEvent(
        control_id=control.id,
        control_public_id=control.public_id,
        incident_id=control.incident_id,
        occurred_at=now,
        kind=kind[:32],
        from_state=from_state,
        to_state=to_state,
        actor=actor.name[:64],
        actor_user_id=actor.user_id,
        summary=text,
        details=clean,
        execution_id=execution_id,
    )
    session.add(event)
    session.add(
        IncidentActivity(
            incident_id=control.incident_id,
            occurred_at=now,
            action=f"netcontrol_{kind}"[:32],
            actor_user_id=actor.user_id,
            actor=actor.name[:64],
            entity_type="network_control",
            entity_id=str(control.public_id),
            summary=text,
            details={"state": to_state or control.state, "kind": kind},
        )
    )
    incident = session.get(Incident, control.incident_id)
    if incident is not None:
        incident.last_activity_at = now
    audit_service.record(
        session,
        actor,
        f"network_control_{kind}"[:64],
        audit_result,
        target_type="network_control",
        target_id=control.public_id,
        details={
            "control_type": control.control_type,
            "mode": control.execution_mode,
            "executor": control.executor_kind,
            "from": from_state,
            "to": to_state,
            "material": control.material_hash,
            **{k: v for k, v in clean.items() if isinstance(v, str | int | bool | None)},
        },
        commit=False,
    )
    return event


def move(
    session: Session,
    control: NetworkControlRequest,
    target: str,
    kind: str,
    summary: str,
    *,
    actor: Actor,
    details: dict[str, Any] | None = None,
    execution_id: int | None = None,
    now: datetime | None = None,
    audit_result: str = audit_service.SUCCESS,
) -> None:
    """Transición validada por la máquina de estados, con su evento. Sin commit."""
    now = now or _now()
    current = control.state
    if target != current:
        check_transition(current, target)
    control.state = target
    control.status = legacy_status(target)
    control.updated_at = now
    control.version += 1
    record_event(
        session,
        control,
        kind,
        summary,
        actor=actor,
        from_state=current,
        to_state=target,
        details=details,
        execution_id=execution_id,
        now=now,
        audit_result=audit_result,
    )


def expire_control(session: Session, control: NetworkControlRequest, now: datetime) -> None:
    """Plazo vencido sin decisión (pending) o sin despachar (approved). Sin commit."""
    was = control.state
    approvals.void(approvals.live_approvals(session, control), now, "expired")
    move(
        session,
        control,
        "expired",
        "expired",
        "Solicitud caducada sin decisión"
        if was == "pending_approval"
        else "Aprobación caducada sin aplicarse: hay que pedir el control de nuevo",
        actor=SYSTEM,
        now=now,
    )


def expire_due(session: Session, now: datetime | None = None, batch: int = 200) -> int:
    """Barrido periódico: caduca los controles 7G pendientes o aprobados con plazo vencido.

    SKIP LOCKED: si un usuario está decidiendo ese control en este momento, su transacción
    gana y el barrido lo vuelve a mirar en la siguiente vuelta.
    """
    now = now or _now()
    rows = session.scalars(
        select(NetworkControlRequest)
        .where(
            NetworkControlRequest.contract_version == catalog.CONTRACT_VERSION,
            NetworkControlRequest.state.in_(("pending_approval", "approved")),
            NetworkControlRequest.expires_at.is_not(None),
            NetworkControlRequest.expires_at <= now,
        )
        .order_by(NetworkControlRequest.expires_at)
        .limit(batch)
        .with_for_update(skip_locked=True)
    ).all()
    for control in rows:
        expire_control(session, control, now)
    session.commit()
    return len(rows)


# --- Protección de direcciones -----------------------------------------------------------------


@lru_cache(maxsize=1)
def _own_addresses(hostname: str) -> tuple[str, ...]:
    """Direcciones que resuelve el nombre de host del servidor (cache por proceso)."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError:
        return ()
    return tuple(sorted({str(info[4][0]).split("%", 1)[0] for info in infos}))


def server_addresses(settings: Settings) -> list[str]:
    configured = parse_name_list(settings.network_response_server_addresses)
    return configured + [a for a in _own_addresses(socket.gethostname()) if a not in configured]


def protected_entries(
    session: Session,
    settings: Settings,
    site: Site | None,
    asset: Asset | None,
    extra: Sequence[protection.ProtectedEntry] = (),
) -> list[protection.ProtectedEntry]:
    """Todo lo que el servidor sabe que no se puede bloquear en este alcance."""
    found: list[protection.ProtectedEntry | None] = []
    for value in parse_name_list(settings.network_response_protected_cidrs):
        found.append(
            protection.entry(value, "critical", "NETWORK_RESPONSE_PROTECTED_CIDRS", "settings")
        )
    for value in server_addresses(settings):
        found.append(protection.entry(value, "sentra_server", "Servidor Sentra", "server"))
    query = select(NetworkProtectedRange)
    if site is not None:
        query = query.where(
            (NetworkProtectedRange.site_id.is_(None)) | (NetworkProtectedRange.site_id == site.id)
        )
    else:
        query = query.where(NetworkProtectedRange.site_id.is_(None))
    for row in session.scalars(query):
        found.append(protection.entry(row.cidr, row.kind, row.label, "admin"))
    if site is not None:
        # Gateways que NDR vio anunciados por un servidor DHCP (opción 3) en este site.
        gateways = session.scalars(
            select(NdrIpMacBinding.ip)
            .where(NdrIpMacBinding.site_id == site.id, NdrIpMacBinding.gateway.is_(True))
            .distinct()
            .limit(64)
        )
        for ip in gateways:
            found.append(protection.entry(ip, "gateway", "Gateway visto por NDR", "ndr_gateway"))
    if asset is not None and asset.primary_ip:
        # Bloquear la propia dirección del equipo no contiene nada y puede cortar al agente.
        found.append(
            protection.entry(asset.primary_ip, "agent_link", "Dirección del propio activo", "asset")
        )
    found.extend(extra)
    return [item for item in found if item is not None]


def required_approvals(risk_level: str | None, settings: Settings) -> int:
    """Aprobaciones de personas DISTINTAS del solicitante (7G.2, approvals.py)."""
    return approvals.required_approvals(risk_level, settings.network_response_high_risk_approvals)


# --- Servicio ----------------------------------------------------------------------------------


Issue = dict[str, str]


@dataclass
class _Scope:
    incident: Incident | None
    asset: Asset | None
    site: Site | None
    label: str


class NetworkResponseService:
    def __init__(self, session: Session, settings: Settings, op: NetOperator | None) -> None:
        self._session = session
        self._settings = settings
        self._op = op

    @property
    def op(self) -> NetOperator:
        assert self._op is not None  # noqa: S101 (solo los métodos de sistema van sin operador)
        return self._op

    # --- Utilidades ----------------------------------------------------------------------

    def _deny(self, what: str, missing: Permission, target: object) -> None:
        audit_service.record(
            self._session,
            self.op.actor,
            "permission_denied",
            audit_service.DENIED,
            target_type="network_control",
            target_id=target,
            details={"action": what, "permission": [missing.value]},
        )
        raise PermissionDeniedError(f"Your role does not allow this action ({what})")

    def _require(self, permission: Permission, what: str, target: object = None) -> None:
        if not self.op.has(permission):
            self._deny(what, permission, target)

    def _incident(self, public_id: UUID, lock: bool = False) -> Incident:
        query = select(Incident).where(Incident.public_id == public_id)
        if lock:
            query = query.with_for_update()
        incident = self._session.scalar(query)
        if incident is None:
            raise NotFoundError("Incident not found")
        return incident

    def _scope(self, incident: Incident, spec: ControlSpec) -> _Scope:
        asset: Asset | None = None
        site: Site | None = None
        if spec.asset_id is not None:
            row = self._session.execute(
                select(IncidentAsset.asset_id).where(
                    IncidentAsset.incident_id == incident.id,
                    IncidentAsset.asset_public_id == spec.asset_id,
                )
            ).first()
            if row is None or row[0] is None:
                raise IncidentRelationError("The asset is not part of this incident")
            asset = self._session.get(Asset, row[0])
            if asset is None:  # pragma: no cover - FK SET NULL ya lo cubre
                raise IncidentRelationError("The asset is not part of this incident")
        if spec.site_id is not None:
            site = self._session.scalar(select(Site).where(Site.public_id == spec.site_id))
            if site is None:
                raise IncidentRelationError("Site does not exist")
            if asset is not None and asset.site_id != site.id:
                # Un control no puede mezclar el activo de un site con el firewall de otro.
                raise IncidentRelationError("The asset belongs to another site")
        elif asset is not None:
            site = self._session.get(Site, asset.site_id)
        if asset is not None:
            label = f"Activo {asset.display_name}"
        elif site is not None:
            label = f"Site {site.name}"
        else:  # pragma: no cover - el esquema exige activo o site
            label = "Sin alcance"
        return _Scope(incident, asset, site, label[:255])

    def _source(self, spec: ControlSpec) -> tuple[str | None, UUID | None, str | None]:
        if spec.source is None:
            return None, None, None
        kind, public_id = spec.source.type, spec.source.id
        label: str | None = None
        if kind == "detection":
            det = self._session.scalar(select(Detection).where(Detection.public_id == public_id))
            label = f"Detección {det.rule_id}: {det.title}" if det else None
        elif kind == "alert":
            alert = self._session.scalar(select(Alert).where(Alert.public_id == public_id))
            label = f"Alerta: {alert.message}" if alert else None
        elif kind == "ndr_anomaly":
            anomaly = self._session.scalar(
                select(NdrAnomaly).where(NdrAnomaly.public_id == public_id)
            )
            label = f"Anomalía NDR {anomaly.rule_id}: {anomaly.title}" if anomaly else None
        elif kind == "siem_event":
            event = self._session.scalar(select(SiemEvent).where(SiemEvent.event_id == public_id))
            label = f"Evento SIEM {event.event_type}" if event else None
        else:
            match = self._session.scalar(
                select(ThreatIntelMatch).where(ThreatIntelMatch.public_id == public_id)
            )
            label = "Coincidencia de inteligencia de amenazas" if match else None
        if label is None:
            raise IncidentRelationError(f"The referenced {kind} does not exist")
        return kind, public_id, clean_text(label, 255)

    def _availability(self, executor: str, scope: _Scope, now: datetime) -> executors.Availability:
        return executors.availability(
            self._session,
            self._settings,
            executor,
            asset=scope.asset,
            site=scope.site,
            now=now,
        )

    def _adapter(self, executor: str, scope: _Scope) -> NetworkAdapter | None:
        if executor != "perimeter_adapter":
            return None
        return perimeter.site_adapter(self._session, scope.site)

    def _adapter_public_id(self, executor: str, scope: _Scope) -> str | None:
        # 7G.4: el adaptador forma parte de lo aprobado. Si el site cambia de adaptador entre
        # la aprobación y el despacho, la huella cambia y hay que volver a aprobar.
        adapter = self._adapter(executor, scope)
        return str(adapter.public_id) if adapter is not None else None

    def _material(
        self, spec: ControlSpec, executor: str, scope: _Scope
    ) -> tuple[dict[str, Any], str]:
        data = material(
            control_type=spec.control_type,
            target=spec.target,
            direction=spec.direction,
            execution_mode=spec.execution_mode,
            executor_kind=executor,
            asset_public_id=str(scope.asset.public_id) if scope.asset else None,
            site_public_id=str(scope.site.public_id) if scope.site else None,
            executor_agent_id=(
                str(scope.asset.agent_id)
                if scope.asset is not None
                and scope.asset.agent_id is not None
                and executor == "endpoint_agent"
                else None
            ),
            adapter_public_id=self._adapter_public_id(executor, scope),
            duration_minutes=spec.duration_minutes,
        )
        return data, material_hash(data)

    def _evaluate(
        self, spec: ControlSpec, scope: _Scope, now: datetime
    ) -> tuple[str, executors.Availability, dict[str, Any], list[Issue], list[Issue]]:
        """Política común de preview y creación. Devuelve bloqueos y avisos, sin efectos."""
        blockers: list[dict[str, str]] = []
        warnings: list[dict[str, str]] = []
        capability = catalog.get_capability(spec.control_type)
        executor = catalog.executor_for(spec.control_type, spec.execution_mode)
        if spec.execution_mode != "manual" and not self._settings.network_response_enabled:
            blockers.append(
                {
                    "code": "network_response_disabled",
                    "message": "Managed and dry_run controls are disabled on this server",
                }
            )
        if spec.duration_minutes > self._settings.network_response_max_duration_minutes:
            blockers.append(
                {
                    "code": "duration_exceeds_policy",
                    "message": "duration_minutes exceeds NETWORK_RESPONSE_MAX_DURATION_MINUTES",
                }
            )
        availability = self._availability(executor, scope, now)
        if not availability.available:
            blockers.append(
                {
                    "code": availability.reason or "executor_unavailable",
                    "message": availability.detail,
                }
            )
        address = spec.target.get("address")
        evaluation = protection.evaluate(
            address,
            protected_entries(self._session, self._settings, scope.site, scope.asset),
        )
        if evaluation["blocked"]:
            blockers.append(
                {
                    "code": "protected_address",
                    "message": "The address is protected: "
                    + ", ".join(m["kind"] for m in evaluation["matches"]),
                }
            )
        if scope.incident is not None and workflow.is_frozen(scope.incident.status):
            blockers.append(
                {"code": "incident_frozen", "message": "The incident is closed or merged"}
            )
        if capability.unsupported_reason and spec.execution_mode == "manual":
            warnings.append({"code": "manual_only", "message": capability.unsupported_reason})
        if spec.execution_mode == "manual":
            warnings.append(
                {
                    "code": "not_verified_by_sentra",
                    "message": "A manual control is applied outside Sentra and is never shown"
                    " as verified",
                }
            )
        if scope.asset is not None and spec.direction in ("inbound", "both"):
            warnings.append(
                {
                    "code": "inbound_block",
                    "message": "Blocking inbound traffic can cut remote administration from"
                    " that address",
                }
            )
        return executor, availability, evaluation, blockers, warnings

    # --- Catálogo ------------------------------------------------------------------------

    def capability_catalog(
        self, asset_public_id: UUID | None = None, site_public_id: UUID | None = None
    ) -> CapabilityCatalog:
        now = _now()
        asset = (
            self._session.scalar(select(Asset).where(Asset.public_id == asset_public_id))
            if asset_public_id
            else None
        )
        if asset_public_id is not None and asset is None:
            raise NotFoundError("Asset not found")
        site = (
            self._session.scalar(select(Site).where(Site.public_id == site_public_id))
            if site_public_id
            else (self._session.get(Site, asset.site_id) if asset is not None else None)
        )
        scope = _Scope(None, asset, site, "")
        items = []
        for capability in catalog.CAPABILITIES.values():
            availability = [
                ExecutorAvailability.model_validate(
                    self._availability(executor, scope, now).as_dict()
                )
                for executor in capability.executors
            ]
            items.append(
                CapabilityRead(
                    id=capability.id,
                    name=capability.name,
                    description=capability.description,
                    effect=capability.effect,
                    limitations=list(capability.limitations),
                    risk_level=capability.risk_level,
                    executors=list(capability.executors),
                    modes=list(capability.modes),
                    operations=list(capability.operations),
                    requires_asset=capability.requires_asset,
                    requires_site=capability.requires_site,
                    directional=capability.directional,
                    unsupported_reason=capability.unsupported_reason,
                    availability=availability,
                )
            )
        return CapabilityCatalog(
            contract_version=catalog.CONTRACT_VERSION,
            enabled=self._settings.network_response_enabled,
            max_duration_minutes=self._settings.network_response_max_duration_minutes,
            capabilities=items,
        )

    # --- Vista previa (sin efectos) --------------------------------------------------------

    def preview(self, incident_public_id: UUID, spec: ControlSpec) -> ControlPreview:
        self._require(Permission.NETWORK_CONTROLS_REQUEST, "preview", incident_public_id)
        incident = self._incident(incident_public_id)
        scope = self._scope(incident, spec)
        now = _now()
        executor, availability, evaluation, blockers, warnings = self._evaluate(spec, scope, now)
        capability = catalog.get_capability(spec.control_type)
        _, digest = self._material(spec, executor, scope)
        return ControlPreview(
            control_type=spec.control_type,
            execution_mode=spec.execution_mode,
            executor=executor,
            summary=catalog.describe_target(spec.control_type, spec.target, spec.direction),
            risk_level=capability.risk_level,
            allowed=not blockers,
            blockers=blockers,
            warnings=warnings,
            protection=ProtectionRead.model_validate(evaluation),
            executor_availability=ExecutorAvailability.model_validate(availability.as_dict()),
            effect=capability.effect,
            limitations=list(capability.limitations),
            material_hash=digest,
            required_approvals=required_approvals(capability.risk_level, self._settings)
            if spec.execution_mode != "dry_run"
            else 0,
        )

    # --- Crear, editar, enviar y cancelar --------------------------------------------------

    def _active_key(self, spec: ControlSpec, executor: str, scope: _Scope) -> str | None:
        if spec.execution_mode != "managed":
            return None
        where = (
            f"asset:{scope.asset.public_id}"
            if scope.asset is not None
            else f"site:{scope.site.public_id if scope.site else '-'}"
        )
        body = json.dumps(
            {"target": spec.target, "direction": spec.direction}, sort_keys=True
        ).encode()
        return f"{spec.control_type}:{executor}:{where}:{hashlib.sha256(body).hexdigest()[:40]}"

    def _evidence_before(
        self, scope: _Scope, availability: executors.Availability, now: datetime
    ) -> dict[str, Any]:
        """Instantánea de lo que se sabía al pedirlo: sirve para comparar después."""
        asset = scope.asset
        incident = scope.incident
        assert incident is not None  # noqa: S101 (solo se llama al crear, con caso)
        return {
            "captured_at": now.isoformat(),
            "incident": {
                "key": incident_key(incident.number),
                "status": str(getattr(incident.status, "value", incident.status)),
                "severity": str(getattr(incident.severity, "value", incident.severity)),
            },
            "asset": (
                {
                    "id": str(asset.public_id),
                    "name": asset.display_name,
                    "primary_ip": asset.primary_ip,
                    "status": str(getattr(asset.status, "value", asset.status)),
                    "last_seen_at": asset.last_seen_at.isoformat() if asset.last_seen_at else None,
                    "agent_version": asset.agent_version,
                    "os_name": asset.os_name,
                }
                if asset is not None
                else None
            ),
            "executor": availability.as_dict(),
        }

    def _check_limit(self, asset: Asset | None) -> None:
        if asset is None:
            return
        live = int(
            self._session.scalar(
                select(func.count())
                .select_from(NetworkControlRequest)
                .where(
                    NetworkControlRequest.asset_id == asset.id,
                    NetworkControlRequest.contract_version == 2,
                    NetworkControlRequest.state.in_((*ACTIVE_CONTROL_STATES, *DECISION_STATES)),
                )
            )
            or 0
        )
        if live >= self._settings.network_response_max_active_per_asset:
            raise ControlLimitError(
                "Too many open network controls for this asset",
                details=[{"limit": str(self._settings.network_response_max_active_per_asset)}],
            )

    def create(self, incident_public_id: UUID, body: ControlCreate) -> NetworkControlRequest:
        self._require(Permission.NETWORK_CONTROLS_REQUEST, "request", incident_public_id)
        if body.idempotency_key is not None:
            existing = self._session.scalar(
                select(NetworkControlRequest).where(
                    NetworkControlRequest.requested_by_user_id == self.op.user.id,
                    NetworkControlRequest.idempotency_key == body.idempotency_key,
                )
            )
            if existing is not None:
                return existing
        incident = self._incident(incident_public_id, lock=True)
        scope = self._scope(incident, body)
        now = _now()
        executor, availability, evaluation, blockers, _ = self._evaluate(body, scope, now)
        if blockers:
            # Una solicitud que nunca podría ejecutarse no entra en la bandeja: se explica
            # por qué (422 si es el objetivo, 409 si es el estado del servidor o del ejecutor).
            codes = {b["code"] for b in blockers}
            if "protected_address" in codes:
                raise ControlProtectedError(
                    "The address is protected and cannot be blocked",
                    details=[{"code": b["code"], "message": b["message"]} for b in blockers],
                )
            if "network_response_disabled" in codes:
                raise NetworkResponseDisabledError(
                    "Managed network response is disabled on this server"
                )
            if "incident_frozen" in codes:
                raise IncidentRelationError("The incident is closed or merged")
            if "duration_exceeds_policy" in codes:
                raise ControlValidationError(
                    "duration_minutes exceeds the server policy",
                    details=[{"code": "duration_exceeds_policy", "message": "max"}],
                )
            raise ExecutorUnavailableError(
                "No compatible executor is available for this control",
                details=[{"code": b["code"], "message": b["message"]} for b in blockers],
            )
        self._check_limit(scope.asset)
        capability = catalog.get_capability(body.control_type)
        _, digest = self._material(body, executor, scope)
        active_key = self._active_key(body, executor, scope)
        if active_key is not None:
            duplicate = self._session.scalar(
                select(NetworkControlRequest).where(
                    NetworkControlRequest.active_key == active_key,
                    NetworkControlRequest.state.not_in(tuple(TERMINAL_STATES)),
                )
            )
            if duplicate is not None:
                raise ControlDuplicateError(
                    "An identical control is already open for this executor",
                    details=[{"control_id": str(duplicate.public_id), "state": duplicate.state}],
                )
        source_type, source_id, source_label = self._source(body)
        # Un dry_run no cambia nada en el ejecutor: no pasa por la bandeja de aprobación, se
        # queda en borrador hasta que alguien lo simula (draft -> queued -> simulated).
        state = "pending_approval" if body.submit and body.execution_mode != "dry_run" else "draft"
        control = NetworkControlRequest(
            incident_id=incident.id,
            control_type=body.control_type,
            target=body.target,
            direction=body.direction,
            asset_id=scope.asset.id if scope.asset else None,
            site_id=scope.site.id if scope.site else None,
            scope_label=scope.label,
            justification=body.justification,
            status=legacy_status(state),
            enforcement_status="not_evaluated",
            requested_by_user_id=self.op.user.id,
            requested_by=self.op.actor.name[:64],
            created_at=now,
            updated_at=now,
            version=1,
            contract_version=catalog.CONTRACT_VERSION,
            execution_mode=body.execution_mode,
            state=state,
            executor_kind=executor,
            risk_level=capability.risk_level,
            duration_minutes=body.duration_minutes,
            material_hash=digest,
            material_version=1,
            source_type=source_type,
            source_public_id=source_id,
            source_label=source_label,
            executor_agent_id=(
                scope.asset.agent_id
                if scope.asset is not None and executor == "endpoint_agent"
                else None
            ),
            target_identity=(
                {
                    "asset_id": str(scope.asset.public_id),
                    "agent_id": str(scope.asset.agent_id) if scope.asset.agent_id else None,
                    "hostname": scope.asset.hostname,
                    "primary_ip": scope.asset.primary_ip,
                    "site_id": str(scope.site.public_id) if scope.site else None,
                }
                if scope.asset is not None
                else {"site_id": str(scope.site.public_id) if scope.site else None}
            ),
            protection=evaluation,
            evidence_before=self._evidence_before(scope, availability, now),
            attempts=0,
            idempotency_key=body.idempotency_key,
            active_key=active_key,
            required_approvals=required_approvals(capability.risk_level, self._settings),
            adapter_id=(adapter.id if (adapter := self._adapter(executor, scope)) else None),
            expires_at=self._request_deadline(now) if state == "pending_approval" else None,
        )
        try:
            with self._session.begin_nested():
                self._session.add(control)
                self._session.flush()
        except IntegrityError:
            # Misma clave de idempotencia en una petición simultánea: se devuelve la ganadora.
            other = self._session.scalar(
                select(NetworkControlRequest).where(
                    NetworkControlRequest.requested_by_user_id == self.op.user.id,
                    NetworkControlRequest.idempotency_key == body.idempotency_key,
                )
            )
            if other is None:
                raise NetworkControlConflictError(
                    "A concurrent identical request is in progress"
                ) from None
            return other
        describe = catalog.describe_target(body.control_type, body.target, body.direction)
        record_event(
            self._session,
            control,
            "requested" if state == "pending_approval" else "drafted",
            f"Control {'solicitado' if state == 'pending_approval' else 'en borrador'}: {describe}"
            f" ({scope.label}, modo {body.execution_mode})",
            actor=self.op.actor,
            to_state=state,
            details={"scope": scope.label, "source": source_label},
            now=now,
        )
        self._session.commit()
        return control

    def _control(
        self, public_id: UUID, version: int | None = None
    ) -> tuple[NetworkControlRequest, Incident]:
        """Control 7G bloqueado junto con su caso (primero el caso, como en 7A.6)."""
        incident_id = self._session.scalar(
            select(NetworkControlRequest.incident_id).where(
                NetworkControlRequest.public_id == public_id
            )
        )
        if incident_id is None:
            raise NotFoundError("Network control not found")
        incident = self._session.scalar(
            select(Incident).where(Incident.id == incident_id).with_for_update()
        )
        control = self._session.scalar(
            select(NetworkControlRequest)
            .where(NetworkControlRequest.public_id == public_id)
            .with_for_update()
        )
        if control is None or incident is None or control.incident_id != incident.id:
            raise NetworkControlConflictError("The control moved to another incident; reload it")
        if control.contract_version != catalog.CONTRACT_VERSION:
            raise NetworkControlStateError(
                "This is a Fase 7A.6 request; use the incident network controls API"
            )
        if version is not None and control.version != version:
            raise NetworkControlConflictError(
                "The control was changed by someone else; reload it and try again",
                details=[
                    {"control_id": str(control.public_id), "current_version": control.version}
                ],
            )
        return control, incident

    def submit(self, public_id: UUID, body: ControlAction) -> NetworkControlRequest:
        self._require(Permission.NETWORK_CONTROLS_REQUEST, "submit", public_id)
        control, incident = self._control(public_id, body.version)
        if control.requested_by_user_id != self.op.user.id and not self.op.has(
            Permission.NETWORK_CONTROLS_APPROVE
        ):
            raise PermissionDeniedError("Only the requester can submit a draft")
        if workflow.is_frozen(incident.status):
            raise IncidentRelationError("The incident is closed or merged")
        if control.state != "draft":
            raise NetworkControlStateError("Only drafts can be submitted")
        if control.execution_mode == "dry_run":
            raise NetworkControlStateError("A dry_run needs no approval; simulate it instead")
        now = _now()
        control.expires_at = self._request_deadline(now)
        move(
            self._session,
            control,
            "pending_approval",
            "submitted",
            "Control enviado a aprobación",
            actor=self.op.actor,
            now=now,
        )
        self._session.commit()
        return control

    def update(self, public_id: UUID, body: ControlUpdate) -> NetworkControlRequest:
        """Cambio material antes de aprobar: nueva huella y aprobaciones anteriores anuladas."""
        self._require(Permission.NETWORK_CONTROLS_REQUEST, "update", public_id)
        control, incident = self._control(public_id, body.version)
        if control.requested_by_user_id != self.op.user.id:
            raise PermissionDeniedError("Only the requester can change a control")
        if control.state not in DECISION_STATES:
            # Tras aprobar, el alcance es inmutable: un cambio exige una solicitud nueva.
            raise NetworkControlStateError(
                "Approved controls cannot change; cancel it and request a new one"
            )
        spec = self._spec_of(
            control,
            target=body.target if body.target is not None else control.target,
            direction=body.direction if body.direction is not None else control.direction,
            duration_minutes=body.duration_minutes or control.duration_minutes,
        )
        scope = self._scope(incident, spec)
        now = _now()
        executor, _, evaluation, blockers, _ = self._evaluate(spec, scope, now)
        if any(b["code"] == "protected_address" for b in blockers):
            raise ControlProtectedError("The address is protected and cannot be blocked")
        _, digest = self._material(spec, executor, scope)
        changed = digest != control.material_hash
        if body.justification is not None:
            control.justification = body.justification
        if changed:
            control.target = spec.target
            control.direction = spec.direction
            control.duration_minutes = spec.duration_minutes
            control.material_hash = digest
            control.material_version += 1
            control.protection = evaluation
            control.active_key = self._active_key(spec, executor, scope)
            self._on_material_change(control)
        move(
            self._session,
            control,
            control.state,
            "material_changed" if changed else "edited",
            "Alcance del control cambiado: las aprobaciones anteriores se anulan"
            if changed
            else "Justificación del control editada",
            actor=self.op.actor,
            details={"material_version": control.material_version},
            now=now,
        )
        self._session.commit()
        return control

    def _on_material_change(self, control: NetworkControlRequest) -> None:
        """Anula las aprobaciones ligadas a la huella anterior (ya no describen lo que se pide)."""
        approvals.void(approvals.live_approvals(self._session, control), _now(), "material_changed")

    def _spec_of(self, control: NetworkControlRequest, **overrides: Any) -> ControlSpec:
        """Reconstruye la especificación validada de un control guardado."""
        data: dict[str, Any] = {
            "control_type": control.control_type,
            "execution_mode": control.execution_mode,
            "target": control.target,
            "direction": control.direction,
            "asset_id": self._asset_public(control.asset_id),
            "site_id": self._site_public(control.site_id),
            "duration_minutes": control.duration_minutes,
        }
        data.update(overrides)
        try:
            return ControlSpec.model_validate(data)
        except ValueError as exc:
            raise ControlValidationError("Invalid control change") from exc

    def _request_deadline(self, now: datetime) -> datetime:
        return now + timedelta(minutes=self._settings.network_response_request_ttl_minutes)

    def _expire_if_due(self, control: NetworkControlRequest, now: datetime) -> bool:
        """Caduca en el momento (sin esperar al barrido) un control con el plazo vencido."""
        if control.expires_at is None or control.expires_at > now:
            return False
        if control.state not in ("pending_approval", "approved"):
            return False
        expire_control(self._session, control, now)
        self._session.commit()
        return True

    def _recheck(
        self, control: NetworkControlRequest, incident: Incident, now: datetime
    ) -> tuple[_Scope, executors.Availability]:
        """Vuelve a validar todo con el estado ACTUAL antes de aprobar o despachar.

        Entre la petición y la decisión pueden cambiar las redes protegidas, el agente o el
        ajuste del servidor. Lo que valió al pedir no se da por bueno al aplicar.
        """
        spec = self._spec_of(control)
        scope = self._scope(incident, spec)
        executor, availability, _, blockers, _ = self._evaluate(spec, scope, now)
        _, digest = self._material(spec, executor, scope)
        if digest != control.material_hash or executor != control.executor_kind:
            # El activo cambió de agente o de site, o alguien tocó la fila: lo aprobado ya no
            # es lo que se aplicaría.
            raise MaterialMismatchError(
                "The control no longer matches what was approved; request it again"
            )
        codes = {b["code"] for b in blockers}
        if "protected_address" in codes:
            raise ControlProtectedError(
                "The address is now protected and cannot be blocked",
                details=[{"code": b["code"], "message": b["message"]} for b in blockers],
            )
        if "incident_frozen" in codes:
            raise IncidentRelationError("The incident is closed or merged")
        return scope, availability

    # --- Decisiones (7G.2) -------------------------------------------------------------------

    def approve(self, public_id: UUID, body: ControlDecision) -> NetworkControlRequest:
        self._require(Permission.NETWORK_CONTROLS_APPROVE, "approve", public_id)
        control, incident = self._control(public_id, body.version)
        if control.requested_by_user_id == self.op.user.id:
            raise SelfApprovalError("The requester cannot approve their own control")
        now = _now()
        if self._expire_if_due(control, now):
            raise NetworkControlStateError("The request expired before a decision")
        if control.state != "pending_approval":
            raise NetworkControlStateError("Only pending controls can be approved")
        if body.material_hash != control.material_hash:
            raise MaterialMismatchError("You approved a different version of this control")
        self._recheck(control, incident, now)
        row = NetworkControlApproval(
            control_id=control.id,
            approver_user_id=self.op.user.id,
            approver=self.op.actor.name[:64],
            decision="approve",
            material_hash=control.material_hash or "",
            material_version=control.material_version,
            note=clean_text(body.note, 1000) if body.note else None,
            created_at=now,
        )
        try:
            with self._session.begin_nested():
                self._session.add(row)
                self._session.flush()
        except IntegrityError:
            raise NetworkControlConflictError("You already approved this control") from None
        check = approvals.check(self._session, control)
        approvals.void(check.invalid, now)
        needed = control.required_approvals or required_approvals(
            control.risk_level, self._settings
        )
        details = {"approvals": len(check.valid), "required": needed}
        if len(check.valid) >= needed:
            control.decided_by_user_id = self.op.user.id
            control.decided_by = self.op.actor.name[:64]
            control.decided_at = now
            control.decision_note = row.note
            control.expires_at = now + timedelta(
                minutes=self._settings.network_response_approval_ttl_minutes
            )
            move(
                self._session,
                control,
                "approved",
                "approved",
                f"Control aprobado ({len(check.valid)} de {needed} aprobaciones)",
                actor=self.op.actor,
                details=details,
                now=now,
            )
        else:
            move(
                self._session,
                control,
                control.state,
                "approval_recorded",
                f"Aprobación registrada ({len(check.valid)} de {needed}): falta otra persona",
                actor=self.op.actor,
                details=details,
                now=now,
            )
        self._session.commit()
        return control

    def reject(self, public_id: UUID, body: ControlReject) -> NetworkControlRequest:
        self._require(Permission.NETWORK_CONTROLS_APPROVE, "reject", public_id)
        control, _ = self._control(public_id, body.version)
        if control.requested_by_user_id == self.op.user.id:
            raise SelfApprovalError("The requester cannot reject their own control; cancel it")
        now = _now()
        if self._expire_if_due(control, now):
            raise NetworkControlStateError("The request expired before a decision")
        if control.state != "pending_approval":
            raise NetworkControlStateError("Only pending controls can be rejected")
        note = clean_text(body.note, 1000)
        self._session.add(
            NetworkControlApproval(
                control_id=control.id,
                approver_user_id=self.op.user.id,
                approver=self.op.actor.name[:64],
                decision="reject",
                material_hash=control.material_hash or "",
                material_version=control.material_version,
                note=note,
                created_at=now,
            )
        )
        approvals.void(approvals.live_approvals(self._session, control), now, "rejected")
        control.decided_by_user_id = self.op.user.id
        control.decided_by = self.op.actor.name[:64]
        control.decided_at = now
        control.decision_note = note
        move(
            self._session,
            control,
            "rejected",
            "rejected",
            f"Control rechazado: {clean_text(note, 200)}",
            actor=self.op.actor,
            now=now,
        )
        self._session.commit()
        return control

    def dispatch(self, public_id: UUID, body: ControlAction) -> NetworkControlRequest:
        """Envía al ejecutor un control gestionado y aprobado, tras validarlo todo otra vez."""
        self._require(Permission.NETWORK_CONTROLS_EXECUTE, "dispatch", public_id)
        control, incident = self._control(public_id, body.version)
        now = _now()
        if self._expire_if_due(control, now):
            raise NetworkControlStateError("The approval expired; request the control again")
        if control.execution_mode != "managed":
            raise NetworkControlStateError(
                "Only managed controls are dispatched (manual: report; dry_run: simulate)"
            )
        if control.state != "approved":
            raise NetworkControlStateError("Only approved controls can be dispatched")
        check = approvals.check(self._session, control)
        needed = control.required_approvals or required_approvals(
            control.risk_level, self._settings
        )
        if check.invalid or len(check.valid) < needed:
            # Fallo cerrado: se anulan las que ya no valen y se vuelve a pedir decisión.
            approvals.void(check.invalid, now)
            control.expires_at = self._request_deadline(now)
            move(
                self._session,
                control,
                "pending_approval",
                "approvals_invalidated",
                "Aprobaciones anuladas antes de aplicar: "
                + ", ".join(sorted({why for _, why in check.invalid}) or {"insufficient"}),
                actor=SYSTEM,
                details={"approvals": len(check.valid), "required": needed},
                now=now,
            )
            self._session.commit()
            raise ApprovalsInvalidError(
                "Some approvals are no longer valid; the control needs new approvals",
                details=[{"reason": why} for _, why in check.invalid],
            )
        _, availability = self._recheck(control, incident, now)
        if not self._settings.network_response_enabled:
            raise NetworkResponseDisabledError("Managed network response is disabled")
        if not availability.available:
            raise ExecutorUnavailableError(
                "The executor is not available now",
                details=[{"code": availability.reason or "", "message": availability.detail}],
            )
        self._send(control, now, simulate=False)
        self._session.commit()
        return control

    def simulate(self, public_id: UUID, body: ControlAction) -> NetworkControlRequest:
        """dry_run: el ejecutor valida todo y responde sin cambiar nada (estado simulated).

        Exige `network_controls:execute`: aunque no cambie nada, la orden firmada llega al
        helper privilegiado del equipo, y eso solo lo decide quien puede despachar.
        """
        self._require(Permission.NETWORK_CONTROLS_EXECUTE, "simulate", public_id)
        control, incident = self._control(public_id, body.version)
        if control.execution_mode != "dry_run":
            raise NetworkControlStateError("Only dry_run controls can be simulated")
        if control.state != "draft":
            raise NetworkControlStateError("This simulation was already sent")
        now = _now()
        _, availability = self._recheck(control, incident, now)
        if not self._settings.network_response_enabled:
            raise NetworkResponseDisabledError("Managed network response is disabled")
        if not availability.available:
            raise ExecutorUnavailableError(
                "The executor is not available now",
                details=[{"code": availability.reason or "", "message": availability.detail}],
            )
        self._send(control, now, simulate=True)
        self._session.commit()
        return control

    def _send(self, control: NetworkControlRequest, now: datetime, *, simulate: bool) -> None:
        handler = dispatch.handler_for(control.executor_kind)
        if handler is None:
            raise ExecutorUnavailableError("No executor implementation for this control")
        control.queued_at = now
        control.attempts += 1
        move(
            self._session,
            control,
            "queued",
            "queued",
            "Simulación enviada al ejecutor" if simulate else "Control enviado al ejecutor",
            actor=self.op.actor,
            details={"executor": control.executor_kind, "attempt": control.attempts},
            now=now,
        )
        handler.send(self._session, self._settings, control, self.op.actor, now)

    def revert(self, public_id: UUID, body: ControlRevert) -> NetworkControlRequest:
        """Retirada manual (antes de caducar) de un control gestionado aplicado o en duda.

        No exige nueva aprobación: retirar un bloqueo devuelve el equipo a su estado previo y
        es la salida segura. Sí exige `network_controls:execute` y un motivo.
        """
        self._require(Permission.NETWORK_CONTROLS_EXECUTE, "revert", public_id)
        control, _ = self._control(public_id, body.version)
        if control.execution_mode != "managed":
            raise NetworkControlStateError("Only managed controls are reverted by Sentra")
        if control.state not in REVERTIBLE_STATES:
            raise NetworkControlStateError("This control has nothing applied to revert")
        handler = dispatch.handler_for(control.executor_kind)
        if handler is None:
            raise ExecutorUnavailableError("No executor implementation for this control")
        now = _now()
        control.revert_requested_at = now
        control.reverted_by = self.op.actor.name[:64]
        control.reverted_by_user_id = self.op.user.id
        control.revert_reason = clean_text(body.note, 500)
        move(
            self._session,
            control,
            "reverting",
            "revert_requested",
            f"Reversión pedida: {clean_text(body.note, 150)}",
            actor=self.op.actor,
            now=now,
        )
        handler.revert(self._session, self._settings, control, self.op.actor, now)
        self._session.commit()
        return control

    def manual_report(self, public_id: UUID, body: ManualReport) -> NetworkControlRequest:
        """Una persona informa de que aplicó o retiró fuera de Sentra un control manual.

        Sentra no puede verificar una medida que no aplicó: el control queda `unknown` (con
        `enforcement_status = applied_manually`), nunca `applied`. Al retirarlo pasa a
        `reverted` con quién y cuándo.
        """
        self._require(Permission.NETWORK_CONTROLS_EXECUTE, "manual_report", public_id)
        control, _ = self._control(public_id, body.version)
        if control.execution_mode != "manual" and body.outcome == "applied":
            raise NetworkControlStateError("Only manual controls are reported by hand")
        now = _now()
        note = clean_text(body.note, 1000)
        if body.outcome == "applied":
            if self._expire_if_due(control, now):
                raise NetworkControlStateError("The approval expired; request it again")
            if control.state != "approved":
                raise NetworkControlStateError("Only approved manual controls can be reported")
            control.enforcement_status = "applied_manually"
            control.applied_by_user_id = self.op.user.id
            control.applied_by = self.op.actor.name[:64]
            control.applied_at = now
            control.applied_note = note
            control.expires_at = None
            if control.duration_minutes:
                control.active_until = now + timedelta(minutes=control.duration_minutes)
            control.result = {"outcome": "applied_manually", "verified_by_sentra": False}
            # approved -> unknown no existe como transición directa: el informe manual
            # equivale a "enviado y sin verificación posible" (queued -> unknown).
            move(
                self._session,
                control,
                "queued",
                "manual_dispatch",
                "Aplicación manual informada",
                actor=self.op.actor,
                now=now,
            )
            move(
                self._session,
                control,
                "unknown",
                "manual_applied",
                f"Aplicado manualmente fuera de Sentra (sin verificar): {clean_text(note, 150)}",
                actor=self.op.actor,
                now=now,
            )
        else:
            # 7G.4: un control perimetral cuya reversión Sentra no puede verificar (el
            # adaptador no lee la tabla) lo cierra una persona tras comprobarlo en el firewall.
            perimeter_unverified = (
                control.execution_mode == "managed"
                and control.executor_kind == "perimeter_adapter"
                and control.state == "unknown"
                and control.revert_requested_at is not None
            )
            manual_applied = (
                control.execution_mode == "manual"
                and control.state == "unknown"
                and control.enforcement_status == "applied_manually"
            )
            if not (perimeter_unverified or manual_applied):
                raise NetworkControlStateError("Only manually applied controls can be reported")
            control.reverted_at = now
            control.reverted_by = self.op.actor.name[:64]
            control.reverted_by_user_id = self.op.user.id
            control.revert_reason = clean_text(note, 500)
            control.result = {"outcome": "removed_manually", "verified_by_sentra": False}
            move(
                self._session,
                control,
                "reverted",
                "manual_removed",
                f"Retirado manualmente fuera de Sentra: {clean_text(note, 150)}",
                actor=self.op.actor,
                now=now,
            )
        self._session.commit()
        return control

    # --- Propuestas SOAR (7G.5) ----------------------------------------------------------------

    def _proposal_read(self, proposal: "soar.Proposal") -> ProposalRead:
        site = self._session.get(Site, proposal.site_id) if proposal.site_id else None
        data = proposal.as_dict()
        source = data["source"]
        return ProposalRead(
            proposal_id=proposal.proposal_id,
            scenario=proposal.scenario,
            title=proposal.title,
            rationale=proposal.rationale,
            control_type=proposal.control_type,
            target=proposal.target,
            direction=proposal.direction,
            asset_id=proposal.asset.public_id if proposal.asset else None,
            site_id=site.public_id if site else None,
            source=ControlRefRead(type=source["type"], id=UUID(source["id"]), label=None)
            if source
            else None,
            caveats=proposal.caveats,
        )

    def proposals(self, incident_public_id: UUID, scenario: str) -> ProposalList:
        """Propuestas del escenario a partir de la evidencia del caso. Sin efectos."""
        self._require(Permission.NETWORK_CONTROLS_REQUEST, "propose", incident_public_id)
        incident = self._incident(incident_public_id)
        items = soar.propose(self._session, incident, scenario)
        return ProposalList(
            scenario=scenario,
            scenario_name=soar.SCENARIO_NAMES[scenario],
            items=[self._proposal_read(p) for p in items],
        )

    def prepare_drafts(self, incident_public_id: UUID, body: DraftsRequest) -> DraftsResult:
        """Convierte propuestas en BORRADORES. Nunca envía a aprobación ni aplica nada.

        Lo usan el asistente de la consola y la acción `prepare_network_containment` de los
        playbooks. Una propuesta que no pasa la validación (protegida, duplicada, sin
        ejecutor...) se omite con su motivo; nunca se rebaja la política para que entre.
        """
        self._require(Permission.NETWORK_CONTROLS_REQUEST, "propose", incident_public_id)
        incident = self._incident(incident_public_id)
        wanted = set(body.proposal_ids)
        outcomes: list[DraftOutcome] = []
        # Lo que ya está propuesto y vivo en el caso (también borradores): repetir el
        # playbook o el asistente no duplica controles.
        existing = {
            (c.control_type, catalog.describe_target(c.control_type, c.target or {}, c.direction),
             c.asset_id, c.site_id if c.asset_id is None else None)
            for c in self._session.scalars(
                select(NetworkControlRequest).where(
                    NetworkControlRequest.incident_id == incident.id,
                    NetworkControlRequest.contract_version == catalog.CONTRACT_VERSION,
                    NetworkControlRequest.state.not_in(tuple(TERMINAL_STATES)),
                )
            )
        }  # fmt: skip
        for proposal in soar.propose(self._session, incident, body.scenario):
            if wanted and proposal.proposal_id not in wanted:
                continue
            key = (
                proposal.control_type,
                catalog.describe_target(proposal.control_type, proposal.target, proposal.direction),
                proposal.asset.id if proposal.asset else None,
                proposal.site_id if proposal.asset is None else None,
            )
            if key in existing:
                outcomes.append(
                    DraftOutcome(
                        proposal_id=proposal.proposal_id,
                        control_id=None,
                        execution_mode=None,
                        skipped="already_proposed",
                    )
                )
                continue
            capability = catalog.get_capability(proposal.control_type)
            modes = [body.execution_mode] if body.execution_mode in capability.modes else []
            if "manual" in capability.modes and "manual" not in modes:
                modes.append("manual")
            created: NetworkControlRequest | None = None
            skipped: str | None = "no_mode"
            for mode in modes:
                site = self._session.get(Site, proposal.site_id) if proposal.site_id else None
                try:
                    spec = ControlCreate(
                        control_type=proposal.control_type,
                        execution_mode=mode,
                        target=proposal.target,
                        direction=proposal.direction,
                        asset_id=proposal.asset.public_id if proposal.asset else None,
                        site_id=site.public_id if site and not proposal.asset else None,
                        duration_minutes=body.duration_minutes,
                        source=(
                            {"type": proposal.source_type, "id": proposal.source_id}
                            if proposal.source_type
                            else None
                        ),
                        justification=clean_text(
                            f"Propuesta SOAR ({soar.SCENARIO_NAMES[body.scenario]}):"
                            f" {proposal.rationale}",
                            5000,
                        ),
                        submit=False,
                    )
                    created = self.create(incident_public_id, spec)
                    skipped = None
                    break
                except (ExecutorUnavailableError, NetworkResponseDisabledError) as exc:
                    # Sin ejecutor gestionado ahora: se intenta como plan manual.
                    self._session.rollback()
                    skipped = exc.code
                except (SentraError, ValueError) as exc:
                    self._session.rollback()
                    skipped = getattr(exc, "code", "invalid_proposal")
                    break
            outcomes.append(
                DraftOutcome(
                    proposal_id=proposal.proposal_id,
                    control_id=created.public_id if created else None,
                    execution_mode=created.execution_mode if created else None,
                    skipped=skipped,
                )
            )
        return DraftsResult(
            scenario=body.scenario,
            created=sum(1 for o in outcomes if o.control_id),
            items=outcomes,
        )

    def cancel(self, public_id: UUID, body: ControlAction) -> NetworkControlRequest:
        self._require(Permission.NETWORK_CONTROLS_REQUEST, "cancel", public_id)
        control, _ = self._control(public_id, body.version)
        if control.requested_by_user_id != self.op.user.id and not self.op.has(
            Permission.NETWORK_CONTROLS_APPROVE
        ):
            raise PermissionDeniedError("Only the requester or an approver can cancel a control")
        if control.state not in ("draft", "pending_approval", "approved"):
            # Con el ejecutor trabajando o una regla aplicada, cancelar no la quita: se revierte.
            raise NetworkControlStateError(
                "Only drafts, pending or approved (not dispatched) controls can be cancelled"
            )
        move(
            self._session,
            control,
            "cancelled",
            "cancelled",
            "Control cancelado" + (f": {clean_text(body.note, 200)}" if body.note else ""),
            actor=self.op.actor,
        )
        self._session.commit()
        return control

    def _asset_public(self, asset_id: int | None) -> UUID | None:
        if asset_id is None:
            return None
        return self._session.scalar(select(Asset.public_id).where(Asset.id == asset_id))

    def _site_public(self, site_id: int | None) -> UUID | None:
        if site_id is None:
            return None
        return self._session.scalar(select(Site.public_id).where(Site.id == site_id))

    # --- Lectura -------------------------------------------------------------------------

    def get(self, public_id: UUID) -> ControlDetail:
        control = self._session.scalar(
            select(NetworkControlRequest).where(NetworkControlRequest.public_id == public_id)
        )
        if control is None or control.contract_version != catalog.CONTRACT_VERSION:
            raise NotFoundError("Network control not found")
        read = control_reads(self._session, [control])[0]
        events = self._session.scalars(
            select(NetworkControlEvent)
            .where(NetworkControlEvent.control_id == control.id)
            .order_by(NetworkControlEvent.id)
        ).all()
        executions = {
            row_id: public
            for row_id, public in self._session.execute(
                select(ResponseExecution.id, ResponseExecution.public_id).where(
                    ResponseExecution.id.in_(
                        {e.execution_id for e in events if e.execution_id is not None}
                    )
                )
            )
        }
        decisions = self._session.scalars(
            select(NetworkControlApproval)
            .where(NetworkControlApproval.control_id == control.id)
            .order_by(NetworkControlApproval.id)
        ).all()
        return ControlDetail(
            **read.model_dump(),
            decisions=[
                ApprovalRead(
                    approver=d.approver,
                    decision=d.decision,
                    material_version=d.material_version,
                    note=d.note,
                    created_at=d.created_at,
                    voided_at=d.voided_at,
                    void_reason=d.void_reason,
                )
                for d in decisions
            ],
            events=[
                ControlEventRead(
                    id=e.id,
                    occurred_at=e.occurred_at,
                    kind=e.kind,
                    from_state=e.from_state,
                    to_state=e.to_state,
                    actor=e.actor,
                    summary=e.summary,
                    details=e.details or {},
                    execution_id=executions.get(e.execution_id) if e.execution_id else None,
                )
                for e in events
            ],
        )

    def list(
        self,
        *,
        states: Sequence[str] = (),
        incident_public_id: UUID | None = None,
        asset_public_id: UUID | None = None,
        control_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> ControlList:
        query = select(NetworkControlRequest).where(
            NetworkControlRequest.contract_version == catalog.CONTRACT_VERSION
        )
        if states:
            query = query.where(NetworkControlRequest.state.in_(list(states)))
        if incident_public_id is not None:
            incident = self._incident(incident_public_id)
            query = query.where(NetworkControlRequest.incident_id == incident.id)
        if asset_public_id is not None:
            asset_id = self._session.scalar(
                select(Asset.id).where(Asset.public_id == asset_public_id)
            )
            if asset_id is None:
                raise NotFoundError("Asset not found")
            query = query.where(NetworkControlRequest.asset_id == asset_id)
        if control_type is not None:
            query = query.where(NetworkControlRequest.control_type == control_type)
        total = int(self._session.scalar(select(func.count()).select_from(query.subquery())) or 0)
        rows = self._session.scalars(
            query.order_by(NetworkControlRequest.updated_at.desc(), NetworkControlRequest.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
        return ControlList(items=control_reads(self._session, rows), total=total)

    # --- Redes protegidas (admin) ------------------------------------------------------------

    def protected_ranges(self) -> ProtectedRangeList:
        rows = self._session.scalars(
            select(NetworkProtectedRange).order_by(NetworkProtectedRange.id)
        ).all()
        sites = {
            row_id: public
            for row_id, public in self._session.execute(select(Site.id, Site.public_id))
        }
        return ProtectedRangeList(
            items=[
                ProtectedRangeRead(
                    id=row.public_id,
                    cidr=row.cidr,
                    kind=row.kind,
                    label=row.label,
                    site_id=sites.get(row.site_id) if row.site_id else None,
                    created_by=row.created_by,
                    created_at=row.created_at,
                )
                for row in rows
            ]
        )

    def add_protected_range(self, body: ProtectedRangeCreate) -> ProtectedRangeRead:
        self._require(Permission.NETWORK_CONTROLS_POLICY, "protected_range_add")
        entry = protection.entry(body.cidr, body.kind, body.label, "admin")
        if entry is None:
            raise ControlValidationError("cidr is not a valid address or network")
        site_id: int | None = None
        site_public: UUID | None = None
        if body.site_id is not None:
            site = self._session.scalar(select(Site).where(Site.public_id == body.site_id))
            if site is None:
                raise NotFoundError("Site not found")
            site_id, site_public = site.id, site.public_id
        now = _now()
        row = NetworkProtectedRange(
            site_id=site_id,
            cidr=str(entry.network),
            kind=body.kind,
            label=body.label,
            created_by=self.op.actor.name[:64],
            created_by_user_id=self.op.user.id,
            created_at=now,
        )
        self._session.add(row)
        self._session.flush()
        audit_service.record(
            self._session,
            self.op.actor,
            "network_protected_range_added",
            target_type="network_protected_range",
            target_id=row.public_id,
            details={"cidr": row.cidr, "kind": row.kind, "site": str(site_public)},
            commit=False,
        )
        self._session.commit()
        return ProtectedRangeRead(
            id=row.public_id,
            cidr=row.cidr,
            kind=row.kind,
            label=row.label,
            site_id=site_public,
            created_by=row.created_by,
            created_at=row.created_at,
        )

    def delete_protected_range(self, public_id: UUID) -> None:
        self._require(Permission.NETWORK_CONTROLS_POLICY, "protected_range_delete", public_id)
        row = self._session.scalar(
            select(NetworkProtectedRange).where(NetworkProtectedRange.public_id == public_id)
        )
        if row is None:
            raise NotFoundError("Protected range not found")
        audit_service.record(
            self._session,
            self.op.actor,
            "network_protected_range_deleted",
            target_type="network_protected_range",
            target_id=row.public_id,
            details={"cidr": row.cidr, "kind": row.kind},
            commit=False,
        )
        self._session.delete(row)
        self._session.commit()


def control_reads(session: Session, controls: Sequence[NetworkControlRequest]) -> list[ControlRead]:
    """Conversión por lotes (sin una consulta por fila para el caso, el activo y el site)."""
    incidents = {
        row_id: (public, number)
        for row_id, public, number in session.execute(
            select(Incident.id, Incident.public_id, Incident.number).where(
                Incident.id.in_({c.incident_id for c in controls})
            )
        )
    }
    assets = {
        row_id: public
        for row_id, public in session.execute(
            select(Asset.id, Asset.public_id).where(
                Asset.id.in_({c.asset_id for c in controls if c.asset_id})
            )
        )
    }
    sites = {
        row_id: public
        for row_id, public in session.execute(
            select(Site.id, Site.public_id).where(
                Site.id.in_({c.site_id for c in controls if c.site_id})
            )
        )
    }
    adapters = {
        row_id: public
        for row_id, public in session.execute(
            select(NetworkAdapter.id, NetworkAdapter.public_id).where(
                NetworkAdapter.id.in_({c.adapter_id for c in controls if c.adapter_id})
            )
        )
    }
    # Aprobaciones vigentes ligadas a la huella ACTUAL (las de otra huella no cuentan).
    hashes = {c.id: c.material_hash for c in controls}
    counts: dict[int, int] = {}
    for control_id, digest in session.execute(
        select(NetworkControlApproval.control_id, NetworkControlApproval.material_hash).where(
            NetworkControlApproval.control_id.in_(hashes),
            NetworkControlApproval.decision == "approve",
            NetworkControlApproval.voided_at.is_(None),
        )
    ):
        if digest == hashes.get(control_id):
            counts[control_id] = counts.get(control_id, 0) + 1
    items = []
    for c in controls:
        incident_public, number = incidents[c.incident_id]
        items.append(
            ControlRead(
                id=c.public_id,
                incident_id=incident_public,
                incident_number=number,
                control_type=c.control_type,
                contract_version=c.contract_version,
                execution_mode=c.execution_mode,
                executor_kind=c.executor_kind,
                state=c.state,
                status=c.status,
                summary=_describe(c),
                target=c.target or {},
                direction=c.direction,
                asset_id=assets.get(c.asset_id) if c.asset_id else None,
                site_id=sites.get(c.site_id) if c.site_id else None,
                scope_label=c.scope_label,
                risk_level=c.risk_level,
                duration_minutes=c.duration_minutes,
                justification=c.justification,
                material_hash=c.material_hash,
                material_version=c.material_version,
                source=ControlRefRead(
                    type=c.source_type, id=c.source_public_id, label=c.source_label
                ),
                target_identity=c.target_identity,
                protection=c.protection,
                evidence_before=c.evidence_before,
                verification=c.verification,
                result=c.result,
                requested_by=c.requested_by,
                created_at=c.created_at,
                updated_at=c.updated_at,
                queued_at=c.queued_at,
                verified_at=c.verified_at,
                active_until=c.active_until,
                revert_requested_at=c.revert_requested_at,
                reverted_at=c.reverted_at,
                reverted_by=c.reverted_by,
                revert_reason=c.revert_reason,
                attempts=c.attempts,
                version=c.version,
                expires_at=c.expires_at,
                required_approvals=c.required_approvals or 1,
                approvals=counts.get(c.id, 0),
                enforcement_status=c.enforcement_status,
                applied_by=c.applied_by,
                applied_at=c.applied_at,
                adapter_id=adapters.get(c.adapter_id) if c.adapter_id else None,
            )
        )
    return items


def _describe(control: NetworkControlRequest) -> str:
    try:
        return catalog.describe_target(
            control.control_type, control.target or {}, control.direction
        )
    except ControlTargetError:
        return control.control_type
