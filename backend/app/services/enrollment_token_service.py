"""One-time enrollment tokens: create, list, revoke, and consume at agent enrollment.

Threats considered and how they are handled:
- Database leak: only SHA-256 hashes are stored (tokens are 256-bit random, so the hash is
  not brute-forceable); a leaked table cannot enroll anything.
- Token leak after use: single use by default and short lived (ENROLLMENT_TOKEN_TTL_MINUTES,
  15 min); the agent gets its own token and the bootstrap one is dead.
- Replay / race: consumption happens in the same transaction as the enrollment, under a row
  lock (SELECT ... FOR UPDATE), so two agents racing with one token cannot both get in.
- Probing: every rejection (unknown, expired, revoked, used, wrong platform/host) answers
  the same 401; the specific reason is logged server side, with the token id, never the
  token.
- Scope: a bootstrap token is only accepted by POST /agents/register. Heartbeat, telemetry,
  inventory, processes and events authenticate with the per-agent token only.

Paquete de enrolamiento por equipo (docs/agent-enrollment.md): es el mismo token de
un solo uso, emitido por un admin del panel para UN equipo (plataforma y hostname
obligatorios) y entregado dentro de un archivo que el instalador lee y borra. Añade dos
garantías: el token queda ligado al administrador que lo emitió (solo vale mientras ese
administrador siga activo y con enrollment:manage) y el servidor no guarda el paquete, así
que no se puede volver a descargar ni lo ve nadie más que quien lo generó.

Enrolamiento individualizado completo (docs/agent-enrollment.md): el paquete fija también la
arquitectura, vive siempre 15 minutos desde la emisión, exige HTTPS (o loopback) al enrolar y
deja en auditoría cada rechazo con motivo normalizado, el consumo con el activo creado y la
caducidad sin uso. La auditoría nunca recibe el token ni una parte de él.
"""

import logging
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.agent_platforms import architecture_family
from app.core.exceptions import (
    ConflictError,
    NotFoundError,
    SecureTransportRequiredError,
    SiteConflictError,
    SiteNotFoundError,
    UnauthorizedError,
)
from app.core.permissions import Permission, permissions_for
from app.core.platforms import is_macos
from app.core.security import (
    ENROLLMENT_TOKEN_PREFIX,
    MAX_CREDENTIAL_LENGTH,
    generate_enrollment_token,
    hash_token,
)
from app.models.asset import Asset
from app.models.audit import AuditEvent
from app.models.enrollment import AgentEnrollmentToken, EnrollmentTokenKind, EnrollmentTokenState
from app.models.site import Site
from app.models.user import User
from app.schemas.agent import HostInfo
from app.schemas.enrollment import (
    EnrollmentEvent,
    EnrollmentPackageCreate,
    EnrollmentPackageDetail,
    EnrollmentTokenCreate,
    EnrollmentTokenCreated,
    EnrollmentTokenList,
    EnrollmentTokenRead,
)
from app.services import audit_service

logger = logging.getLogger(__name__)

SYSTEM = audit_service.Actor("system")
# Vigencia fija de un paquete: 15 minutos desde la emisión, sin prórroga posible. No depende
# de ENROLLMENT_TOKEN_TTL_MINUTES (que puede ser mayor para tokens ordinarios) y la base la
# refuerza con ck_agent_enrollment_tokens_package_scope.
PACKAGE_TTL = timedelta(minutes=15)
# Transportes aceptables para consumir un paquete (mismo criterio que la recuperación).
_SECURE_TRANSPORTS = frozenset({"https", "http_loopback"})


def _platform_matches(expected: str, os_name: str) -> bool:
    # Windows y Linux conservan la comparación por subcadena de siempre. El agente de macOS
    # informa "macOS" (o "Darwin" uno anterior), que no contiene la palabra "macos" en todos
    # los casos, así que se usa la regla común de app.core.platforms.
    if expected == "macos":
        return is_macos(os_name)
    return expected in os_name.lower()


INVALID_TOKEN = "Invalid enrollment token"  # noqa: S105  (an error message)

# Formato del archivo de paquete. Los instaladores rechazan cualquier otro formato o versión.
PACKAGE_FORMAT = "sentra-enrollment-package"
PACKAGE_VERSION = "1"


def render_package(
    *,
    token: str,
    token_id: UUID,
    platform: str,
    architecture: str,
    hostname: str,
    server_url: str,
    site_id: UUID | None,
    expires_at: datetime,
) -> str:
    """Texto del paquete: líneas clave=valor, solo ASCII y LF.

    Se eligió clave=valor (y no JSON) porque lo leen sin dependencias PowerShell 5.1, bash y
    el sh de macOS; los valores ya vienen validados por listas blancas (sin espacios, comillas
    ni saltos de línea). Solo ASCII: PowerShell 5.1 lee los archivos sin BOM como ANSI.
    """
    expires = expires_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# Paquete de enrolamiento de Sentra: un solo uso y solo para el equipo indicado.",
        "# Contiene un token secreto: no lo compartas. El instalador lo borra al usarlo.",
        f"format={PACKAGE_FORMAT}",
        f"version={PACKAGE_VERSION}",
        f"token_id={token_id}",
        f"platform={platform}",
        f"architecture={architecture}",
        f"hostname={hostname}",
        f"server_url={server_url}",
        f"site_id={site_id or ''}",
        f"expires_at={expires}",
        f"token={token}",
    ]
    return "\n".join(lines) + "\n"


def issuer_can_enroll(user: User | None) -> bool:
    """¿Sigue autorizado el administrador que emitió un paquete?

    Se comprueba en el momento de enrolar, no solo al emitir: si el administrador se
    desactiva o pierde enrollment:manage, sus paquetes pendientes dejan de valer sin tener
    que revocarlos uno a uno.
    """
    if user is None or not user.is_active:
        return False
    return Permission.ENROLLMENT_MANAGE in permissions_for(user.role)


class EnrollmentTokenService:
    def __init__(self, session: Session, default_ttl: timedelta = timedelta(minutes=15)) -> None:
        self._session = session
        self._default_ttl = default_ttl

    def _resolve_site(self, site_public_id: UUID | None) -> int | None:
        if site_public_id is None:
            return None
        site = self._session.scalar(select(Site).where(Site.public_id == site_public_id))
        if site is None:
            raise SiteNotFoundError("Site not found")
        if site.status != "active":
            raise SiteConflictError("site_not_active", f"Site is {site.status}")
        return site.id

    def create(
        self, request: EnrollmentTokenCreate, created_via: str, issuer: User | None = None
    ) -> EnrollmentTokenCreated:
        now = datetime.now(UTC)
        ttl = timedelta(minutes=request.ttl_minutes) if request.ttl_minutes else self._default_ttl
        site_id = self._resolve_site(request.site_id)
        token = generate_enrollment_token()
        row = AgentEnrollmentToken(
            token_hash=hash_token(token),
            created_at=now,
            expires_at=now + ttl,
            max_uses=request.max_uses,
            use_count=0,
            expected_platform=request.expected_platform,
            expected_hostname=request.expected_hostname,
            note=request.note,
            created_via=created_via,
            site_id=site_id,
            created_by=issuer.username if issuer is not None else None,
            created_by_user_id=issuer.id if issuer is not None else None,
        )
        self._session.add(row)
        self._session.commit()
        logger.info(
            "enrollment token created",
            extra={
                "token_id": str(row.public_id),
                "expires_at": row.expires_at.isoformat(),
                "max_uses": row.max_uses,
                "via": created_via,
            },
        )
        return EnrollmentTokenCreated(**self._read(row, now).model_dump(), token=token)

    def create_package(
        self,
        request: EnrollmentPackageCreate,
        *,
        server_url: str,
        created_via: str,
        issuer: User,
        reissued_from: AgentEnrollmentToken | None = None,
    ) -> tuple[AgentEnrollmentToken, str]:
        """Emite el token de un solo uso de un paquete. Devuelve (fila, token en claro).

        Solo se guarda el SHA-256 del token; quien llama construye el paquete en memoria y lo
        entrega en la misma respuesta. Plataforma, arquitectura, hostname, uso único, emisor
        y vigencia de 15 minutos quedan fijados en la fila (y la base los exige con
        ck_agent_enrollment_tokens_package_scope). No hace commit: la emisión, la auditoría y
        la revocación del paquete sustituido van en la misma transacción.
        """
        if not issuer_can_enroll(issuer):
            # La ruta ya exige el permiso; esto evita emitir un paquete que nacería inválido.
            raise UnauthorizedError("The issuing user cannot manage enrollment")
        now = datetime.now(UTC)
        site_id = self._resolve_site(request.site_id)
        token = generate_enrollment_token()
        row = AgentEnrollmentToken(
            token_hash=hash_token(token),
            kind=EnrollmentTokenKind.PACKAGE,
            created_at=now,
            expires_at=now + PACKAGE_TTL,
            max_uses=1,
            use_count=0,
            expected_platform=request.platform,
            expected_architecture=request.architecture,
            expected_hostname=request.hostname,
            display_name=request.display_name,
            label=request.label,
            note=request.note,
            server_url=server_url,
            created_via=created_via,
            site_id=site_id,
            created_by=issuer.username,
            created_by_user_id=issuer.id,
            reissued_from_id=reissued_from.id if reissued_from is not None else None,
        )
        self._session.add(row)
        self._session.flush()
        logger.info(
            "enrollment package created",
            extra={
                "token_id": str(row.public_id),
                "expires_at": row.expires_at.isoformat(),
                "platform": request.platform,
                "via": created_via,
            },
        )
        return row, token

    def get_package(self, public_id: UUID, *, lock: bool = False) -> AgentEnrollmentToken:
        query = select(AgentEnrollmentToken).where(
            AgentEnrollmentToken.public_id == public_id,
            AgentEnrollmentToken.kind == EnrollmentTokenKind.PACKAGE,
        )
        row = self._session.scalar(query.with_for_update() if lock else query)
        if row is None:
            raise NotFoundError("Enrollment package not found")
        return row

    def read(self, row: AgentEnrollmentToken) -> EnrollmentTokenRead:
        return self._read(row, datetime.now(UTC))

    def detail(self, public_id: UUID) -> EnrollmentPackageDetail:
        """Metadatos y eventos de auditoría de un paquete. Nunca el token ni su hash."""
        row = self.get_package(public_id)
        base = self._read(row, datetime.now(UTC))
        events = self._session.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.target_type == "enrollment_token",
                AuditEvent.target_id == str(row.public_id),
            )
            .order_by(AuditEvent.created_at, AuditEvent.id)
            .limit(200)
        ).all()
        hostname = None
        if row.last_asset_id is not None:
            hostname = self._session.scalar(
                select(Asset.hostname).where(Asset.id == row.last_asset_id)
            )
        return EnrollmentPackageDetail(
            **base.model_dump(),
            events=[
                EnrollmentEvent(
                    created_at=event.created_at,
                    action=event.action,
                    result=event.result,
                    actor=event.actor,
                    reason=(event.details or {}).get("reason"),
                )
                for event in events
            ],
            asset_hostname=hostname,
        )

    def record_expired(self, limit: int = 200) -> int:
        """Registra en auditoría, una sola vez, los paquetes que caducaron sin usarse.

        La caducidad es un estado derivado (no hace falta escribir nada para que el token deje
        de valer); esto solo deja constancia. SKIP LOCKED: si una petición o el job paralelo
        ya está tratando una fila, se salta en lugar de esperar.
        """
        now = datetime.now(UTC)
        rows = self._session.scalars(
            select(AgentEnrollmentToken)
            .where(
                AgentEnrollmentToken.kind == EnrollmentTokenKind.PACKAGE,
                AgentEnrollmentToken.consumed_at.is_(None),
                AgentEnrollmentToken.revoked_at.is_(None),
                AgentEnrollmentToken.expiry_recorded_at.is_(None),
                AgentEnrollmentToken.expires_at <= now,
            )
            .order_by(AgentEnrollmentToken.expires_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        ).all()
        for row in rows:
            row.expiry_recorded_at = now
            audit_service.record(
                self._session,
                SYSTEM,
                "enrollment_expired",
                target_type="enrollment_token",
                target_id=row.public_id,
                details=self._scope(row) | {"reason": "expired"},
                commit=False,
            )
        self._session.commit()
        return len(rows)

    def list(self, limit: int = 100, kind: str | None = None) -> EnrollmentTokenList:
        now = datetime.now(UTC)
        query = select(AgentEnrollmentToken)
        if kind is not None:
            query = query.where(AgentEnrollmentToken.kind == kind)
        rows = self._session.scalars(
            query.order_by(
                AgentEnrollmentToken.created_at.desc(), AgentEnrollmentToken.id.desc()
            ).limit(limit)
        ).all()
        return EnrollmentTokenList(items=[self._read(row, now) for row in rows])

    def revoke(self, token_public_id: UUID, commit: bool = True) -> EnrollmentTokenRead:
        row = self._session.scalar(
            select(AgentEnrollmentToken)
            .where(AgentEnrollmentToken.public_id == token_public_id)
            .with_for_update()
        )
        if row is None:
            raise NotFoundError("Enrollment token not found")
        now = datetime.now(UTC)
        state = row.state(now)
        if state == EnrollmentTokenState.CONSUMED:
            raise ConflictError("Enrollment token already used up; revoke the agent instead")
        if row.revoked_at is None:
            row.revoked_at = now
            logger.info("enrollment token revoked", extra={"token_id": str(row.public_id)})
        if commit:
            self._session.commit()
        return self._read(row, now)

    def lock_for_enrollment(
        self, token: str, host: HostInfo, transport: str | None = None, client_ip: str | None = None
    ) -> AgentEnrollmentToken:
        """Validate a presented token and lock its row until the enrollment commits.

        Raises UnauthorizedError (same message for every reason). Does not consume it:
        call `consume` once the asset is in place, in the same transaction.

        Los rechazos de un token conocido quedan en auditoría con un motivo normalizado
        (`enrollment_rejected`), sin el token. Los tokens desconocidos o malformados solo van
        al log: no identifican ningún enrolamiento y registrarlos permitiría llenar la tabla
        de auditoría probando valores al azar (ya frenado por el límite de /agents/register).
        """
        if not token.startswith(ENROLLMENT_TOKEN_PREFIX) or len(token) > MAX_CREDENTIAL_LENGTH:
            logger.warning("enrollment token rejected", extra={"reason": "malformed"})
            raise UnauthorizedError(INVALID_TOKEN)
        row = self._session.scalar(
            select(AgentEnrollmentToken)
            .where(AgentEnrollmentToken.token_hash == hash_token(token))
            .with_for_update()
        )
        if row is None:
            logger.warning("enrollment token rejected", extra={"reason": "unknown"})
            raise UnauthorizedError(INVALID_TOKEN)
        state = row.state(datetime.now(UTC))
        reason = None
        is_package = row.kind == EnrollmentTokenKind.PACKAGE
        if state != EnrollmentTokenState.ACTIVE:
            reason = state.value
        elif is_package and transport is not None and transport not in _SECURE_TRANSPORTS:
            # Paquete: la credencial nueva del agente no se emite por HTTP fuera de loopback.
            reason = "insecure_transport"
        elif row.expected_platform and not _platform_matches(row.expected_platform, host.os_name):
            reason = "platform_mismatch"
        elif row.expected_architecture and (
            architecture_family(host.architecture) is None
            or architecture_family(host.architecture)
            != architecture_family(row.expected_architecture)
        ):
            # Arquitectura desconocida = incompatible (fallo seguro), nunca "cualquiera".
            reason = "architecture_mismatch"
        elif row.expected_hostname and row.expected_hostname.lower() != host.hostname.lower():
            reason = "hostname_mismatch"
        elif is_package and not issuer_can_enroll(
            self._session.get(User, row.created_by_user_id)
            if row.created_by_user_id is not None
            else None
        ):
            # Paquete por equipo: el token es del administrador que lo emitió. Si ese
            # administrador ya no está autorizado (desactivado, sin el permiso o borrado),
            # su paquete no enrola. Misma respuesta 401 que cualquier otro rechazo.
            reason = "issuer_not_authorized"
        elif row.site_id is not None:
            # Fase 5F: un token de un site deshabilitado o archivado ya no enrola a nadie.
            site_status = self._session.scalar(select(Site.status).where(Site.id == row.site_id))
            if site_status != "active":
                reason = "site_not_active"
        if reason is not None:
            logger.warning(
                "enrollment token rejected",
                extra={"reason": reason, "token_id": str(row.public_id)},
            )
            self._reject(row, reason, host, client_ip)
            if reason == "insecure_transport":
                raise SecureTransportRequiredError("Agent enrollment requires HTTPS (or loopback)")
            raise UnauthorizedError(INVALID_TOKEN)
        return row

    def _reject(
        self, row: AgentEnrollmentToken, reason: str, host: HostInfo, client_ip: str | None
    ) -> None:
        # Se suelta el bloqueo (rollback) y la auditoría va en su propia transacción: el
        # enrolamiento no sigue, pero el intento rechazado debe quedar registrado. Solo lo
        # que el host dijo de sí mismo y el motivo; nunca el token.
        public_id = row.public_id
        scope = self._scope(row)
        self._session.rollback()
        audit_service.record(
            self._session,
            SYSTEM,
            "enrollment_rejected",
            audit_service.DENIED,
            target_type="enrollment_token",
            target_id=public_id,
            details=scope
            | {
                "reason": reason,
                "reported_hostname": host.hostname[:255],
                "reported_os": host.os_name[:64],
                "reported_architecture": host.architecture[:32],
                "client_ip": client_ip,
            },
        )

    def _scope(self, row: AgentEnrollmentToken) -> dict[str, object]:
        site = None
        if row.site_id is not None:
            site = self._session.scalar(select(Site.public_id).where(Site.id == row.site_id))
        return _scope_of(row, site)

    def audit_refused_existing_agent(self, row: AgentEnrollmentToken) -> None:
        """El token era válido pero el agent_id ya existe: no se consume (recuperación aparte)."""
        audit_service.record(
            self._session,
            SYSTEM,
            "enrollment_rejected",
            audit_service.DENIED,
            target_type="enrollment_token",
            target_id=row.public_id,
            details=self._scope(row) | {"reason": "agent_recovery_required"},
        )

    def consume(self, row: AgentEnrollmentToken, asset: Asset) -> None:
        """Count one use (no commit: part of the enrollment transaction)."""
        now = datetime.now(UTC)
        row.use_count += 1
        row.last_used_at = now
        row.last_asset_id = asset.id
        if row.use_count >= row.max_uses:
            row.consumed_at = now
        # Consumo y asociación con el activo, en la transacción del alta: o existen los dos
        # (activo y registro) o ninguno.
        audit_service.record(
            self._session,
            SYSTEM,
            "enrollment_consumed",
            target_type="enrollment_token",
            target_id=row.public_id,
            details=self._scope(row)
            | {"asset_id": str(asset.public_id), "agent_id": str(asset.agent_id)},
            commit=False,
        )
        logger.info(
            "enrollment token used",
            extra={
                "token_id": str(row.public_id),
                "asset_id": str(asset.public_id),
                "uses": f"{row.use_count}/{row.max_uses}",
            },
        )

    def _read(self, row: AgentEnrollmentToken, now: datetime) -> EnrollmentTokenRead:
        site = self._session.get(Site, row.site_id) if row.site_id is not None else None
        asset_id = None
        if row.last_asset_id is not None:
            asset_id = self._session.scalar(
                select(Asset.public_id).where(Asset.id == row.last_asset_id)
            )
        return EnrollmentTokenRead(
            token_id=row.public_id,
            state=row.state(now),
            created_at=row.created_at,
            expires_at=row.expires_at,
            consumed_at=row.consumed_at,
            revoked_at=row.revoked_at,
            last_used_at=row.last_used_at,
            max_uses=row.max_uses,
            use_count=row.use_count,
            expected_platform=row.expected_platform,
            expected_hostname=row.expected_hostname,
            note=row.note,
            created_via=row.created_via,
            kind=row.kind,
            created_by=row.created_by,
            expected_architecture=row.expected_architecture,
            display_name=row.display_name,
            label=row.label,
            server_url=row.server_url,
            reissued_from=(
                self._session.scalar(
                    select(AgentEnrollmentToken.public_id).where(
                        AgentEnrollmentToken.id == row.reissued_from_id
                    )
                )
                if row.reissued_from_id is not None
                else None
            ),
            last_asset_id=asset_id,
            site_id=site.public_id if site is not None else None,
            site_name=site.name if site is not None else None,
        )


def _scope_of(row: AgentEnrollmentToken, site_public_id: UUID | None) -> dict[str, object]:
    """Alcance no secreto de un enrolamiento para la auditoría (sin token ni hash).

    La clave es "enrollment_id" y no "token_id": la auditoría descarta cualquier clave que
    contenga "token" (audit_service._clean), y además deja claro que no es el secreto.
    """
    return {
        "enrollment_id": str(row.public_id),
        "kind": row.kind,
        "platform": row.expected_platform,
        "architecture": row.expected_architecture,
        "hostname": row.expected_hostname,
        "site_id": str(site_public_id) if site_public_id is not None else None,
    }
