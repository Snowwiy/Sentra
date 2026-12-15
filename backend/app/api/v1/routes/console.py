"""Gestión de agentes desde el dashboard: tokens de enrollment, revocar y rehabilitar.

Fase 4G: protegido por login y permisos (enrollment:manage y agents:manage, hoy solo admin)
en lugar de la guarda temporal de consola local. Mismas operaciones y servicios que la API
de administración legacy (/agent-enrollment-tokens, X-Admin-Key) y la CLI. La ruta
/console se mantiene para no romper el contrato con el frontend.

El valor del token de enrollment se devuelve una sola vez, en la creación; nada aquí
devuelve un token de agente, un hash ni un secreto guardado, y la auditoría tampoco.
"""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import select

from app.api.auth import actor, require_permission
from app.api.deps import (
    AppSettings,
    DbSession,
    get_agent_management_service,
    get_enrollment_token_service,
)
from app.api.responses import error_responses
from app.core.agent_platforms import TARGETS, find_target
from app.core.config import Settings
from app.core.exceptions import (
    EnrollmentConsumedError,
    EnrollmentServerUrlError,
    EnrollmentTargetUnsupportedError,
    SentraError,
)
from app.core.permissions import Permission
from app.models.enrollment import AgentEnrollmentToken, EnrollmentTokenKind, EnrollmentTokenState
from app.models.site import Site
from app.schemas.agent_management import (
    AgentRead,
    AgentRecoveryCreate,
    AgentRecoveryCreated,
    AgentRecoveryList,
    AgentRecoveryRead,
    AgentRotationRequest,
    ConsoleInfo,
)
from app.schemas.enrollment import (
    EnrollmentPackageCreate,
    EnrollmentPackageDetail,
    EnrollmentPackageReissue,
    EnrollmentPlatforms,
    EnrollmentTokenCreate,
    EnrollmentTokenCreated,
    EnrollmentTokenList,
    EnrollmentTokenRead,
    PlatformTargetRead,
    validate_package_server_url,
)
from app.services import audit_service
from app.services.agent_management_service import AgentManagementService, suggested_server_urls
from app.services.auth_service import AuthContext
from app.services.enrollment_package_service import build_package, find_installer
from app.services.enrollment_token_service import PACKAGE_TTL, EnrollmentTokenService

VIA = "dashboard"

router = APIRouter(prefix="/console", tags=["console"], responses=error_responses(401, 403))
Tokens = Annotated[EnrollmentTokenService, Depends(get_enrollment_token_service)]
Agents = Annotated[AgentManagementService, Depends(get_agent_management_service)]
EnrollmentAdmin = Annotated[AuthContext, Depends(require_permission(Permission.ENROLLMENT_MANAGE))]
AgentAdmin = Annotated[AuthContext, Depends(require_permission(Permission.AGENTS_MANAGE))]


def _failed(
    session: DbSession, ctx: AuthContext, action: str, kind: str, target: UUID, exc: SentraError
) -> None:
    session.rollback()
    audit_service.record(
        session,
        actor(ctx),
        action,
        audit_service.FAILURE,
        kind,
        target,
        details={"error": exc.code},
    )


@router.get("", response_model=ConsoleInfo)
def console_info(request: Request, settings: AppSettings, _: EnrollmentAdmin) -> ConsoleInfo:
    """Datos para el asistente "Añadir agente" (200 si la sesión puede crear tokens)."""
    # Esquema y puerto ya resueltos por el proxy de confianza (TrustedProxyMiddleware).
    port = request.url.port if request.url.scheme == "https" else None
    return ConsoleInfo(
        enrollment_token_ttl_minutes=settings.enrollment_token_ttl_minutes,
        suggested_server_urls=suggested_server_urls(settings.agent_server_url, port),
        server_url_configured=settings.agent_server_url is not None,
    )


@router.post(
    "/enrollment-tokens", response_model=EnrollmentTokenCreated, status_code=status.HTTP_201_CREATED
)
def create_enrollment_token(
    payload: EnrollmentTokenCreate, tokens: Tokens, ctx: EnrollmentAdmin, session: DbSession
) -> EnrollmentTokenCreated:
    created = tokens.create(payload, created_via=VIA, issuer=ctx.user)
    # Solo el id del token y sus restricciones, nunca el valor.
    audit_service.record(
        session,
        actor(ctx),
        "enrollment_token_created",
        target_type="enrollment_token",
        target_id=created.token_id,
        details={
            "max_uses": created.max_uses,
            "platform": payload.expected_platform,
            "hostname": payload.expected_hostname,
        },
    )
    return created


# --- Enrolamiento individualizado por equipo (docs/agent-enrollment.md) ---------------------
# Solo con sesión del panel y enrollment:manage: el token queda ligado a la persona que lo
# emite. La API legacy con X-Admin-Key no lo ofrece a propósito, porque esa clave no identifica
# a nadie. El ZIP es la única copia del token: ni se guarda ni existe ruta para volver a
# obtenerlo. Las respuestas llevan Cache-Control: no-store (middleware) y Pragma: no-cache.

ZIP_HEADERS = {"Pragma": "no-cache", "X-Content-Type-Options": "nosniff"}


def _platforms(settings: Settings) -> EnrollmentPlatforms:
    targets = []
    for target in TARGETS:
        installer = (
            find_installer(settings.agent_artifacts_dir, target) if target.supported else None
        )
        targets.append(
            PlatformTargetRead(
                platform=target.platform,
                architecture=target.architecture,
                supported=target.supported,
                verified=target.verified,
                formats=list(target.formats),
                note=target.note,
                installer_available=installer is not None,
                installer_version=installer.version if installer else None,
            )
        )
    return EnrollmentPlatforms(
        ttl_minutes=int(PACKAGE_TTL.total_seconds() // 60),
        targets=targets,
        server_url=settings.agent_server_url,
        server_url_locked=settings.agent_server_url is not None,
    )


def _authorized_server_url(requested: str | None, settings: Settings) -> str:
    """URL que se escribirá en el paquete: la conexión autorizada al servidor.

    Con AGENT_SERVER_URL definido es la única admitida (si se envía otra, 422): así una cuenta
    de administrador comprometida no puede dirigir los equipos a un servidor ajeno desde el
    panel. En producción es obligatorio definirla. En desarrollo, sin ella, se admite una URL
    https:// validada (laboratorio). El servidor nunca se conecta a esta URL (sin SSRF).
    """
    configured = settings.agent_server_url
    if configured is not None:
        try:
            configured = validate_package_server_url(configured)
        except ValueError as exc:
            raise EnrollmentServerUrlError(
                "AGENT_SERVER_URL must be an https:// URL reachable from the endpoints"
            ) from exc
        if requested is not None and requested != configured:
            raise EnrollmentServerUrlError("server_url must be the configured AGENT_SERVER_URL")
        return configured
    if settings.is_production:
        raise EnrollmentServerUrlError("Set AGENT_SERVER_URL before issuing enrollment packages")
    if requested is None:
        raise EnrollmentServerUrlError("server_url is required when AGENT_SERVER_URL is unset")
    return requested


def _issue_package(
    payload: EnrollmentPackageCreate,
    tokens: EnrollmentTokenService,
    ctx: AuthContext,
    session: DbSession,
    settings: Settings,
    reissued_from: AgentEnrollmentToken | None = None,
) -> Response:
    target = find_target(payload.platform, payload.architecture)
    if target is None or not target.supported:
        raise EnrollmentTargetUnsupportedError(
            f"No Sentra agent for {payload.platform}/{payload.architecture}"
        )
    server_url = _authorized_server_url(payload.server_url, settings)
    row, token = tokens.create_package(
        payload,
        server_url=server_url,
        created_via=VIA,
        issuer=ctx.user,
        reissued_from=reissued_from,
    )
    site = session.get(Site, row.site_id) if row.site_id is not None else None
    built = build_package(
        row,
        token,
        site_public_id=site.public_id if site else None,
        site_name=site.name if site else None,
        artifacts_dir=settings.agent_artifacts_dir,
    )
    scope = {
        "enrollment_id": str(row.public_id),
        "display_name": row.display_name,
        "platform": row.expected_platform,
        "architecture": row.expected_architecture,
        "hostname": row.expected_hostname,
        "site_id": str(site.public_id) if site else None,
        "expires_at": row.expires_at.isoformat(),
    }
    # Creación y entrega en la misma transacción que la fila: o existen el token y sus dos
    # registros o nada. Ni el token ni el contenido del paquete: solo id, alcance y el
    # SHA-256 del ZIP entregado (permite reconocer después qué archivo circuló).
    audit_service.record(
        session,
        actor(ctx),
        "enrollment_created",
        target_type="enrollment_token",
        target_id=row.public_id,
        details=scope
        | {
            "label": row.label,
            "reissued_from": str(reissued_from.public_id) if reissued_from else None,
        },
        commit=False,
    )
    audit_service.record(
        session,
        actor(ctx),
        "enrollment_package_delivered",
        target_type="enrollment_token",
        target_id=row.public_id,
        details=scope
        | {
            "filename": built.filename,
            "archive_sha256": built.sha256,
            "size": len(built.content),
            "installer": built.installer.name if built.installer else None,
            "installer_sha256": built.installer.sha256 if built.installer else None,
        },
        commit=False,
    )
    session.commit()
    return Response(
        content=built.content,
        status_code=status.HTTP_201_CREATED,
        media_type="application/zip",
        headers={
            **ZIP_HEADERS,
            "Content-Disposition": f'attachment; filename="{built.filename}"',
            "X-Sentra-SHA256": built.sha256,
            "X-Sentra-Enrollment-Id": str(row.public_id),
            "X-Sentra-Expires-At": row.expires_at.isoformat(),
        },
    )


_ZIP_RESPONSE: dict[int | str, dict[str, Any]] = {
    status.HTTP_201_CREATED: {
        "content": {"application/zip": {}},
        "description": (
            "Individual enrollment package (ZIP). The only copy of its one-time token: it is "
            "not stored and cannot be downloaded again. Headers: X-Sentra-SHA256, "
            "X-Sentra-Enrollment-Id, X-Sentra-Expires-At."
        ),
    }
}


@router.get("/enrollment-platforms", response_model=EnrollmentPlatforms)
def enrollment_platforms(settings: AppSettings, _: EnrollmentAdmin) -> EnrollmentPlatforms:
    """Combinaciones plataforma/arquitectura reales y si hay instalador oficial disponible."""
    return _platforms(settings)


@router.post(
    "/enrollment-packages",
    response_class=Response,
    status_code=status.HTTP_201_CREATED,
    responses={**_ZIP_RESPONSE, **error_responses(404, 409, 422)},
)
def create_enrollment_package(
    payload: EnrollmentPackageCreate,
    tokens: Tokens,
    ctx: EnrollmentAdmin,
    session: DbSession,
    settings: AppSettings,
) -> Response:
    """Enrolamiento individualizado para un equipo: emite el token y entrega su ZIP una vez."""
    try:
        return _issue_package(payload, tokens, ctx, session, settings)
    except SentraError as exc:
        session.rollback()
        audit_service.record(
            session,
            actor(ctx),
            "enrollment_created",
            audit_service.FAILURE,
            target_type="enrollment_token",
            details={
                "error": exc.code,
                "platform": payload.platform,
                "architecture": payload.architecture,
                "hostname": payload.hostname,
            },
        )
        raise


@router.get("/enrollment-packages", response_model=EnrollmentTokenList)
def list_enrollment_packages(tokens: Tokens, _: EnrollmentAdmin) -> EnrollmentTokenList:
    """Enrolamientos por equipo (los 100 más recientes). Nunca contienen el token."""
    tokens.record_expired()
    return tokens.list(100, kind=EnrollmentTokenKind.PACKAGE)


@router.get(
    "/enrollment-packages/{enrollment_id}",
    response_model=EnrollmentPackageDetail,
    responses=error_responses(404),
)
def get_enrollment_package(
    enrollment_id: UUID, tokens: Tokens, _: EnrollmentAdmin
) -> EnrollmentPackageDetail:
    """Metadatos y eventos de auditoría de un enrolamiento. No hay forma de obtener el token."""
    tokens.record_expired()
    return tokens.detail(enrollment_id)


@router.post(
    "/enrollment-packages/{enrollment_id}/reissue",
    response_class=Response,
    status_code=status.HTTP_201_CREATED,
    responses={**_ZIP_RESPONSE, **error_responses(404, 409, 422)},
)
def reissue_enrollment_package(
    enrollment_id: UUID,
    _payload: EnrollmentPackageReissue,
    tokens: Tokens,
    ctx: EnrollmentAdmin,
    session: DbSession,
    settings: AppSettings,
) -> Response:
    """Genera un enrolamiento NUEVO con el mismo alcance y revoca el anterior si seguía vivo.

    Nunca reactiva ni prorroga el token anterior. Si el anterior ya se consumió, 409: ese
    equipo tiene identidad y lo que necesita es una recuperación autorizada, no otro paquete.
    """
    action = "enrollment_reissued"
    try:
        previous = tokens.get_package(enrollment_id, lock=True)
        state = previous.state(datetime.now(UTC))
        if state == EnrollmentTokenState.CONSUMED:
            raise EnrollmentConsumedError(
                "This enrollment was already used; authorize a recovery of its agent instead"
            )
        site_public_id = None
        if previous.site_id is not None:
            site_public_id = session.scalar(
                select(Site.public_id).where(Site.id == previous.site_id)
            )
        payload = EnrollmentPackageCreate(
            display_name=previous.display_name or previous.expected_hostname or "",
            platform=previous.expected_platform,
            architecture=previous.expected_architecture,
            hostname=previous.expected_hostname or "",
            server_url=None if settings.agent_server_url else previous.server_url,
            site_id=site_public_id,
            label=previous.label,
            note=previous.note,
        )
        if state == EnrollmentTokenState.ACTIVE:
            tokens.revoke(previous.public_id, commit=False)
            audit_service.record(
                session,
                actor(ctx),
                "enrollment_token_revoked",
                target_type="enrollment_token",
                target_id=previous.public_id,
                details={"reason": "reissued"},
                commit=False,
            )
        audit_service.record(
            session,
            actor(ctx),
            action,
            target_type="enrollment_token",
            target_id=previous.public_id,
            details={"previous_state": state.value},
            commit=False,
        )
        return _issue_package(payload, tokens, ctx, session, settings, reissued_from=previous)
    except SentraError as exc:
        _failed(session, ctx, action, "enrollment_token", enrollment_id, exc)
        raise


@router.get("/enrollment-tokens", response_model=EnrollmentTokenList)
def list_enrollment_tokens(tokens: Tokens, _: EnrollmentAdmin) -> EnrollmentTokenList:
    return tokens.list(100)


@router.post(
    "/enrollment-tokens/{token_id}/revoke",
    response_model=EnrollmentTokenRead,
    responses=error_responses(404, 409),
)
def revoke_enrollment_token(
    token_id: UUID, tokens: Tokens, ctx: EnrollmentAdmin, session: DbSession
) -> EnrollmentTokenRead:
    action = "enrollment_token_revoked"
    try:
        revoked = tokens.revoke(token_id)
    except SentraError as exc:
        _failed(session, ctx, action, "enrollment_token", token_id, exc)
        raise
    audit_service.record(
        session, actor(ctx), action, target_type="enrollment_token", target_id=token_id
    )
    return revoked


@router.post("/agents/{asset_id}/revoke", response_model=AgentRead, responses=error_responses(404))
def revoke_agent(asset_id: UUID, agents: Agents, ctx: AgentAdmin, session: DbSession) -> AgentRead:
    """Cut the agent off now. Keeps the asset and all its history."""
    try:
        result = agents.revoke(asset_id, via=VIA)
    except SentraError as exc:
        _failed(session, ctx, "agent_revoked", "asset", asset_id, exc)
        raise
    audit_service.record(
        session,
        actor(ctx),
        "agent_revoked",
        target_type="asset",
        target_id=asset_id,
        details={"hostname": result.hostname},
    )
    return result


@router.post(
    "/agents/{asset_id}/reinstate", response_model=AgentRead, responses=error_responses(404, 409)
)
def reinstate_agent(
    asset_id: UUID, agents: Agents, ctx: AgentAdmin, session: DbSession
) -> AgentRead:
    """Lift a revocation; the host comes back with a recovery authorization (Fase 7D.1)."""
    try:
        result = agents.reinstate(asset_id, via=VIA)
    except SentraError as exc:
        _failed(session, ctx, "agent_reactivated", "asset", asset_id, exc)
        raise
    audit_service.record(
        session,
        actor(ctx),
        "agent_reactivated",
        target_type="asset",
        target_id=asset_id,
        details={"hostname": result.hostname},
    )
    return result


# --- Fase 7D.1 (H01): recuperación y rotación de identidad de agentes -----------------------
# Un token de enrollment ordinario o la clave legacy ya no pueden reemplazar la credencial de
# un agent_id existente. Recuperar una identidad (reinstalación, disco nuevo, credencial
# perdida) exige esta autorización de un administrador: ligada a agente, activo y site, de un
# solo uso, de vida corta, con motivo y confirmación explícita, y auditada sin el token.


@router.post(
    "/agents/{asset_id}/recovery-tokens",
    response_model=AgentRecoveryCreated,
    status_code=status.HTTP_201_CREATED,
    responses=error_responses(404, 409, 422),
)
def create_agent_recovery(
    asset_id: UUID,
    payload: AgentRecoveryCreate,
    agents: Agents,
    ctx: AgentAdmin,
    session: DbSession,
    settings: AppSettings,
) -> AgentRecoveryCreated:
    """Authorize ONE recovery of this agent's identity. The token is shown only once."""
    try:
        created = agents.create_recovery(
            asset_id,
            payload,
            actor(ctx).name,
            ctx.user.id,
            timedelta(minutes=settings.agent_recovery_token_ttl_minutes),
        )
    except SentraError as exc:
        _failed(session, ctx, "agent_recovery_authorized", "asset", asset_id, exc)
        raise
    # La entrada de auditoría va en la misma transacción que la autorización: o existen las
    # dos o ninguna. Nunca incluye el token (solo su id).
    audit_service.record(
        session,
        actor(ctx),
        "agent_recovery_authorized",
        target_type="asset",
        target_id=asset_id,
        details={
            "recovery_id": str(created.recovery_id),
            "agent_id": str(created.agent_id),
            "expires_at": created.expires_at.isoformat(),
            "reason": created.reason,
            "expected_hostname": created.expected_hostname,
        },
    )
    return created


@router.get(
    "/agents/{asset_id}/recovery-tokens",
    response_model=AgentRecoveryList,
    responses=error_responses(404),
)
def list_agent_recoveries(asset_id: UUID, agents: Agents, _: AgentAdmin) -> AgentRecoveryList:
    """Recovery authorizations of this agent (never the token values)."""
    return agents.list_recoveries(asset_id)


@router.post(
    "/agents/recovery-tokens/{recovery_id}/revoke",
    response_model=AgentRecoveryRead,
    responses=error_responses(404, 409),
)
def revoke_agent_recovery(
    recovery_id: UUID, agents: Agents, ctx: AgentAdmin, session: DbSession
) -> AgentRecoveryRead:
    """Cancel an unused recovery authorization."""
    try:
        result = agents.revoke_recovery(recovery_id)
    except SentraError as exc:
        _failed(session, ctx, "agent_recovery_revoked", "agent_recovery", recovery_id, exc)
        raise
    audit_service.record(
        session,
        actor(ctx),
        "agent_recovery_revoked",
        target_type="agent_recovery",
        target_id=recovery_id,
        details={"asset_id": str(result.asset_id)},
    )
    return result


@router.post(
    "/agents/{asset_id}/rotate-credential",
    response_model=AgentRead,
    responses=error_responses(404, 409, 422),
)
def request_agent_rotation(
    asset_id: UUID,
    payload: AgentRotationRequest,
    agents: Agents,
    ctx: AgentAdmin,
    session: DbSession,
) -> AgentRead:
    """Ask the agent to rotate its credential on its next heartbeat (no outage)."""
    try:
        result = agents.request_rotation(asset_id)
    except SentraError as exc:
        _failed(session, ctx, "agent_rotation_requested", "asset", asset_id, exc)
        raise
    audit_service.record(
        session,
        actor(ctx),
        "agent_rotation_requested",
        target_type="asset",
        target_id=asset_id,
        details={"hostname": result.hostname, "reason": payload.reason},
    )
    return result
