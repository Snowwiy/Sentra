"""API de respuesta de red controlada (Fase 7G, docs/api-reference.md#fase-7g).

Permisos (docs/fase-7g-security.md):
- network_controls:read (todos): catálogo, bandeja, historial y redes protegidas.
- network_controls:request (analyst, admin): vista previa, borrador, envío, cambio material
  antes de aprobar y cancelar los propios.
- network_controls:approve (admin): aprobar o rechazar (nunca la propia solicitud).
- network_controls:execute (admin): despachar un control aprobado e informar de una medida
  manual.
- network_controls:policy (admin): redes protegidas.
- network_adapters:manage (admin): adaptadores perimetrales y sus credenciales (7G.4).

Las rutas son finas: toda regla vive en services/network_response_service.py, que comprueba
otra vez los permisos de dominio (también los llaman los playbooks y el barrido).
"""

from collections.abc import Callable
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status

from app.api.auth import actor, require_permission
from app.api.deps import AppSettings, DbSession
from app.api.responses import error_responses
from app.core.exceptions import SentraError
from app.core.permissions import Permission
from app.schemas.network_response import (
    AdapterAction,
    AdapterCreate,
    AdapterCredential,
    AdapterList,
    AdapterRead,
    AdapterUpdate,
    CapabilityCatalog,
    ControlAction,
    ControlCreate,
    ControlDecision,
    ControlDetail,
    ControlList,
    ControlPreview,
    ControlPreviewIn,
    ControlReject,
    ControlRevert,
    ControlState,
    ControlType7G,
    ControlUpdate,
    DraftsRequest,
    DraftsResult,
    ManualReport,
    ProposalList,
    ProtectedRangeCreate,
    ProtectedRangeList,
    ProtectedRangeRead,
    ScenarioName,
)
from app.services import audit_service
from app.services.auth_service import AuthContext
from app.services.network_adapter_service import NetworkAdapterService
from app.services.network_response_service import NetOperator, NetworkResponseService

router = APIRouter(
    prefix="/network-response", tags=["network-response"], responses=error_responses(401, 403)
)

Reader = Annotated[AuthContext, Depends(require_permission(Permission.NETWORK_CONTROLS_READ))]
Requester = Annotated[AuthContext, Depends(require_permission(Permission.NETWORK_CONTROLS_REQUEST))]
Approver = Annotated[AuthContext, Depends(require_permission(Permission.NETWORK_CONTROLS_APPROVE))]
Executor = Annotated[AuthContext, Depends(require_permission(Permission.NETWORK_CONTROLS_EXECUTE))]
Policy = Annotated[AuthContext, Depends(require_permission(Permission.NETWORK_CONTROLS_POLICY))]
AdapterAdmin = Annotated[
    AuthContext, Depends(require_permission(Permission.NETWORK_ADAPTERS_MANAGE))
]
_MUTATION_ERRORS = error_responses(404, 409, 422)


def _service(session: DbSession, settings: AppSettings, ctx: AuthContext) -> NetworkResponseService:
    return NetworkResponseService(
        session, settings, NetOperator.from_context(ctx.user, ctx.client_ip, ctx.permissions)
    )


def _audited[T](
    session: DbSession,
    ctx: AuthContext,
    action: str,
    target: object,
    run: Callable[[], T],
) -> T:
    """Ejecuta la operación; si falla (403/404/409/422) audita el intento con su código."""
    try:
        return run()
    except SentraError as exc:
        session.rollback()
        audit_service.record(
            session,
            actor(ctx),
            action,
            audit_service.FAILURE,
            "network_control",
            target,
            details={"error": exc.code},
        )
        raise


@router.get("/catalog", response_model=CapabilityCatalog, responses=error_responses(404))
def capability_catalog(
    ctx: Reader,
    session: DbSession,
    settings: AppSettings,
    asset_id: UUID | None = None,
    site_id: UUID | None = None,
) -> CapabilityCatalog:
    """Catálogo cerrado de controles con la disponibilidad REAL de cada ejecutor."""
    return _service(session, settings, ctx).capability_catalog(asset_id, site_id)


@router.get("/controls", response_model=ControlList, responses=error_responses(404))
def list_controls(
    ctx: Reader,
    session: DbSession,
    settings: AppSettings,
    state: Annotated[list[ControlState] | None, Query()] = None,
    incident_id: UUID | None = None,
    asset_id: UUID | None = None,
    control_type: ControlType7G | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> ControlList:
    return _service(session, settings, ctx).list(
        states=state or [],
        incident_public_id=incident_id,
        asset_public_id=asset_id,
        control_type=control_type,
        limit=limit,
        offset=offset,
    )


@router.get("/controls/{control_id}", response_model=ControlDetail, responses=error_responses(404))
def control_detail(
    control_id: UUID, ctx: Reader, session: DbSession, settings: AppSettings
) -> ControlDetail:
    return _service(session, settings, ctx).get(control_id)


@router.post(
    "/incidents/{incident_id}/preview", response_model=ControlPreview, responses=_MUTATION_ERRORS
)
def preview_control(
    incident_id: UUID,
    payload: ControlPreviewIn,
    ctx: Requester,
    session: DbSession,
    settings: AppSettings,
) -> ControlPreview:
    """Validación completa en el servidor SIN guardar nada (alcance, protección, ejecutor)."""
    return _service(session, settings, ctx).preview(incident_id, payload)


@router.post(
    "/incidents/{incident_id}/controls",
    response_model=ControlDetail,
    status_code=status.HTTP_201_CREATED,
    responses=_MUTATION_ERRORS,
)
def create_control(
    incident_id: UUID,
    payload: ControlCreate,
    ctx: Requester,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    service = _service(session, settings, ctx)
    control = _audited(
        session,
        ctx,
        "network_control_requested",
        incident_id,
        lambda: service.create(incident_id, payload),
    )
    return service.get(control.public_id)


@router.get(
    "/incidents/{incident_id}/proposals",
    response_model=ProposalList,
    responses=error_responses(404, 422),
)
def containment_proposals(
    incident_id: UUID,
    scenario: ScenarioName,
    ctx: Requester,
    session: DbSession,
    settings: AppSettings,
) -> ProposalList:
    """7G.5: propuestas del escenario a partir de la evidencia del caso. Sin efectos."""
    return _service(session, settings, ctx).proposals(incident_id, scenario)


@router.post(
    "/incidents/{incident_id}/drafts",
    response_model=DraftsResult,
    status_code=status.HTTP_201_CREATED,
    responses=_MUTATION_ERRORS,
)
def prepare_drafts(
    incident_id: UUID,
    payload: DraftsRequest,
    ctx: Requester,
    session: DbSession,
    settings: AppSettings,
) -> DraftsResult:
    """7G.5: crea BORRADORES con las propuestas elegidas. Nunca envía ni aplica nada."""
    service = _service(session, settings, ctx)
    return _audited(
        session,
        ctx,
        "network_control_drafts_prepared",
        incident_id,
        lambda: service.prepare_drafts(incident_id, payload),
    )


@router.patch("/controls/{control_id}", response_model=ControlDetail, responses=_MUTATION_ERRORS)
def update_control(
    control_id: UUID,
    payload: ControlUpdate,
    ctx: Requester,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_control_changed",
        control_id,
        lambda: service.update(control_id, payload),
    )
    return service.get(control_id)


@router.post(
    "/controls/{control_id}/submit", response_model=ControlDetail, responses=_MUTATION_ERRORS
)
def submit_control(
    control_id: UUID,
    payload: ControlAction,
    ctx: Requester,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_control_submitted",
        control_id,
        lambda: service.submit(control_id, payload),
    )
    return service.get(control_id)


@router.post(
    "/controls/{control_id}/cancel", response_model=ControlDetail, responses=_MUTATION_ERRORS
)
def cancel_control(
    control_id: UUID,
    payload: ControlAction,
    ctx: Requester,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_control_cancelled",
        control_id,
        lambda: service.cancel(control_id, payload),
    )
    return service.get(control_id)


@router.post(
    "/controls/{control_id}/simulate", response_model=ControlDetail, responses=_MUTATION_ERRORS
)
def simulate_control(
    control_id: UUID,
    payload: ControlAction,
    ctx: Requester,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    """dry_run: el ejecutor valida todo y no cambia nada (no necesita aprobación)."""
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_control_simulated",
        control_id,
        lambda: service.simulate(control_id, payload),
    )
    return service.get(control_id)


@router.post(
    "/controls/{control_id}/approve", response_model=ControlDetail, responses=_MUTATION_ERRORS
)
def approve_control(
    control_id: UUID,
    payload: ControlDecision,
    ctx: Approver,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_control_approved",
        control_id,
        lambda: service.approve(control_id, payload),
    )
    return service.get(control_id)


@router.post(
    "/controls/{control_id}/reject", response_model=ControlDetail, responses=_MUTATION_ERRORS
)
def reject_control(
    control_id: UUID,
    payload: ControlReject,
    ctx: Approver,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_control_rejected",
        control_id,
        lambda: service.reject(control_id, payload),
    )
    return service.get(control_id)


@router.post(
    "/controls/{control_id}/dispatch", response_model=ControlDetail, responses=_MUTATION_ERRORS
)
def dispatch_control(
    control_id: UUID,
    payload: ControlAction,
    ctx: Executor,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    """Envía al ejecutor un control gestionado aprobado (revalida aprobaciones y alcance)."""
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_control_dispatched",
        control_id,
        lambda: service.dispatch(control_id, payload),
    )
    return service.get(control_id)


@router.post(
    "/controls/{control_id}/revert", response_model=ControlDetail, responses=_MUTATION_ERRORS
)
def revert_control(
    control_id: UUID,
    payload: ControlRevert,
    ctx: Executor,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    """Retira antes de caducar un control gestionado aplicado o en duda (con motivo)."""
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_control_revert_requested",
        control_id,
        lambda: service.revert(control_id, payload),
    )
    return service.get(control_id)


@router.post(
    "/controls/{control_id}/manual-report",
    response_model=ControlDetail,
    responses=_MUTATION_ERRORS,
)
def manual_report(
    control_id: UUID,
    payload: ManualReport,
    ctx: Executor,
    session: DbSession,
    settings: AppSettings,
) -> ControlDetail:
    """Medida manual aplicada o retirada fuera de Sentra: queda sin verificar (unknown)."""
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_control_manual_report",
        control_id,
        lambda: service.manual_report(control_id, payload),
    )
    return service.get(control_id)


@router.get("/protected-ranges", response_model=ProtectedRangeList)
def protected_ranges(ctx: Reader, session: DbSession, settings: AppSettings) -> ProtectedRangeList:
    return _service(session, settings, ctx).protected_ranges()


@router.post(
    "/protected-ranges",
    response_model=ProtectedRangeRead,
    status_code=status.HTTP_201_CREATED,
    responses=_MUTATION_ERRORS,
)
def add_protected_range(
    payload: ProtectedRangeCreate, ctx: Policy, session: DbSession, settings: AppSettings
) -> ProtectedRangeRead:
    service = _service(session, settings, ctx)
    return _audited(
        session,
        ctx,
        "network_protected_range_added",
        None,
        lambda: service.add_protected_range(payload),
    )


@router.delete(
    "/protected-ranges/{range_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    responses=error_responses(404),
)
def delete_protected_range(
    range_id: UUID, ctx: Policy, session: DbSession, settings: AppSettings
) -> Response:
    service = _service(session, settings, ctx)
    _audited(
        session,
        ctx,
        "network_protected_range_deleted",
        range_id,
        lambda: service.delete_protected_range(range_id),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- Fase 7G.4: adaptadores perimetrales ------------------------------------------------------


def _adapters(session: DbSession, settings: AppSettings, ctx: AuthContext) -> NetworkAdapterService:
    return NetworkAdapterService(
        session, settings, NetOperator.from_context(ctx.user, ctx.client_ip, ctx.permissions)
    )


def _adapter_audited[T](
    session: DbSession, ctx: AuthContext, action: str, target: object, run: Callable[[], T]
) -> T:
    try:
        return run()
    except SentraError as exc:
        session.rollback()
        audit_service.record(
            session,
            actor(ctx),
            action,
            audit_service.FAILURE,
            "network_adapter",
            target,
            details={"error": exc.code},
        )
        raise


@router.get("/adapters", response_model=AdapterList)
def list_adapters(ctx: AdapterAdmin, session: DbSession, settings: AppSettings) -> AdapterList:
    """Adaptadores registrados (sin credenciales) y tipos con su nivel de soporte."""
    return _adapters(session, settings, ctx).list()


@router.post(
    "/adapters",
    response_model=AdapterRead,
    status_code=status.HTTP_201_CREATED,
    responses=_MUTATION_ERRORS,
)
def create_adapter(
    payload: AdapterCreate, ctx: AdapterAdmin, session: DbSession, settings: AppSettings
) -> AdapterRead:
    service = _adapters(session, settings, ctx)
    adapter = _adapter_audited(
        session, ctx, "network_adapter_created", None, lambda: service.create(payload)
    )
    return service.read(adapter)


@router.get("/adapters/{adapter_id}", response_model=AdapterRead, responses=error_responses(404))
def adapter_detail(
    adapter_id: UUID, ctx: AdapterAdmin, session: DbSession, settings: AppSettings
) -> AdapterRead:
    return _adapters(session, settings, ctx).get(adapter_id)


@router.patch("/adapters/{adapter_id}", response_model=AdapterRead, responses=_MUTATION_ERRORS)
def update_adapter(
    adapter_id: UUID,
    payload: AdapterUpdate,
    ctx: AdapterAdmin,
    session: DbSession,
    settings: AppSettings,
) -> AdapterRead:
    service = _adapters(session, settings, ctx)
    adapter = _adapter_audited(
        session,
        ctx,
        "network_adapter_changed",
        adapter_id,
        lambda: service.update(adapter_id, payload),
    )
    return service.read(adapter)


@router.put(
    "/adapters/{adapter_id}/credential",
    response_model=AdapterRead,
    responses=error_responses(404, 409, 422, 503),
)
def set_adapter_credential(
    adapter_id: UUID,
    payload: AdapterCredential,
    ctx: AdapterAdmin,
    session: DbSession,
    settings: AppSettings,
) -> AdapterRead:
    """Guarda o rota la credencial (cifrada en el acto; nunca se devuelve)."""
    service = _adapters(session, settings, ctx)
    adapter = _adapter_audited(
        session,
        ctx,
        "network_adapter_credential_set",
        adapter_id,
        lambda: service.set_credential(adapter_id, payload),
    )
    return service.read(adapter)


@router.post("/adapters/{adapter_id}/test", response_model=AdapterRead, responses=_MUTATION_ERRORS)
def test_adapter(
    adapter_id: UUID,
    payload: AdapterAction,
    ctx: AdapterAdmin,
    session: DbSession,
    settings: AppSettings,
) -> AdapterRead:
    """Prueba de conexión real, solo de lectura en el firewall."""
    service = _adapters(session, settings, ctx)
    adapter = _adapter_audited(
        session,
        ctx,
        "network_adapter_tested",
        adapter_id,
        lambda: service.test(adapter_id, payload),
    )
    return service.read(adapter)


@router.post(
    "/adapters/{adapter_id}/enable", response_model=AdapterRead, responses=_MUTATION_ERRORS
)
def enable_adapter(
    adapter_id: UUID,
    payload: AdapterAction,
    ctx: AdapterAdmin,
    session: DbSession,
    settings: AppSettings,
) -> AdapterRead:
    service = _adapters(session, settings, ctx)
    adapter = _adapter_audited(
        session,
        ctx,
        "network_adapter_enabled",
        adapter_id,
        lambda: service.enable(adapter_id, payload),
    )
    return service.read(adapter)


@router.post(
    "/adapters/{adapter_id}/disable", response_model=AdapterRead, responses=_MUTATION_ERRORS
)
def disable_adapter(
    adapter_id: UUID,
    payload: AdapterAction,
    ctx: AdapterAdmin,
    session: DbSession,
    settings: AppSettings,
) -> AdapterRead:
    service = _adapters(session, settings, ctx)
    adapter = _adapter_audited(
        session,
        ctx,
        "network_adapter_disabled",
        adapter_id,
        lambda: service.disable(adapter_id, payload),
    )
    return service.read(adapter)
