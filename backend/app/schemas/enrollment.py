import ipaddress
import re
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import Field, field_validator

from app.models.enrollment import EnrollmentTokenState
from app.schemas.common import RequestModel, ResponseModel

Platform = Literal["windows", "linux", "macos"]


class EnrollmentTokenCreate(RequestModel):
    # Minutes until it expires (default ENROLLMENT_TOKEN_TTL_MINUTES, at most one day).
    ttl_minutes: int | None = Field(default=None, ge=1, le=1440)
    # 1 = one agent. More only for imaging/batch installs; still expires.
    max_uses: int = Field(default=1, ge=1, le=100)
    expected_platform: Platform | None = None
    expected_hostname: str | None = Field(default=None, min_length=1, max_length=255)
    note: str | None = Field(default=None, max_length=200)
    # Fase 5F: site en el que quedará el agente que se enrole con el token (sin valor: el
    # site por defecto). Lo decide el admin al crear el token, nunca el host que se enrola.
    site_id: UUID | None = None


class EnrollmentTokenRead(ResponseModel):
    """A token as listed: never contains the token itself (it is not stored)."""

    token_id: UUID
    state: EnrollmentTokenState
    created_at: datetime
    expires_at: datetime
    consumed_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None
    max_uses: int
    use_count: int
    expected_platform: str | None
    expected_hostname: str | None
    note: str | None
    created_via: str
    # "token" o "package" (paquete de enrolamiento por equipo).
    kind: str
    # Usuario del panel que lo emitió (null en tokens de la CLI o de X-Admin-Key).
    created_by: str | None
    # Paquete por equipo: arquitectura autorizada, nombre, etiqueta, URL del servidor y
    # paquete al que sustituye. Null en los tokens ordinarios.
    expected_architecture: str | None = None
    display_name: str | None = None
    label: str | None = None
    server_url: str | None = None
    reissued_from: UUID | None = None
    # Asset of the agent that used it last (null until used, or if that asset was deleted).
    last_asset_id: UUID | None
    # Fase 5F: null = site por defecto.
    site_id: UUID | None
    site_name: str | None


class EnrollmentTokenCreated(EnrollmentTokenRead):
    # Shown only in this response, once. Store it nowhere but the target host.
    token: str


class EnrollmentTokenList(ResponseModel):
    items: list[EnrollmentTokenRead]


# Paquete de enrolamiento por equipo. Los valores van a un archivo clave=valor que leen los
# instaladores de Windows (PowerShell), Linux y macOS (sh): las listas blancas impiden que un
# hostname o una URL rompan ese formato o inyecten algo en la configuración que se escribe.
PACKAGE_HOSTNAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$"
_PACKAGE_URL_CHARS = re.compile(r"^https://[A-Za-z0-9._~:/\[\]%-]+$")


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost" or host.lower().endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


Architecture = Literal["x64", "amd64", "arm64", "x86_64"]
# Texto libre visible (nombre, etiqueta, observaciones): sin caracteres de control, para que
# no rompa el README del paquete ni la auditoría.
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
LABEL_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9 ._:-]{0,63}$"


def _no_control(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if _CONTROL.search(value):
        raise ValueError("control characters are not allowed")
    return value or None


class EnrollmentPackageCreate(RequestModel):
    """Enrolamiento individualizado para UN equipo concreto, emitido por un admin del panel.

    A diferencia de un token genérico, plataforma, arquitectura, hostname y nombre son
    obligatorios, el uso es único y la vigencia es fija (15 minutos desde la emisión): el
    paquete solo sirve para el equipo para el que se generó. No hay ttl_minutes a propósito.
    """

    display_name: str = Field(min_length=1, max_length=120)
    platform: Platform
    architecture: Architecture
    hostname: str = Field(min_length=1, max_length=253, pattern=PACKAGE_HOSTNAME_PATTERN)
    # URL con la que el equipo llegará al servidor. Solo https:// y nunca loopback: el
    # paquete se usa en OTRO equipo, cuyo localhost no es este servidor, y el agente no
    # acepta http:// fuera de loopback (Fase 7D.1). Con AGENT_SERVER_URL definido, si se
    # omite se usa ese valor y, si se envía, debe coincidir con él (conexión autorizada).
    server_url: str | None = Field(default=None, min_length=9, max_length=2048)
    site_id: UUID | None = None
    label: str | None = Field(default=None, max_length=64, pattern=LABEL_PATTERN)
    note: str | None = Field(default=None, max_length=200)

    @field_validator("display_name", "note")
    @classmethod
    def _plain_text(cls, value: str | None) -> str | None:
        return _no_control(value)

    @field_validator("server_url")
    @classmethod
    def _check_server_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_package_server_url(value)


def validate_package_server_url(value: str) -> str:
    """URL del servidor apta para un paquete: https, sin credenciales, query ni loopback."""
    value = value.strip().rstrip("/")
    if not _PACKAGE_URL_CHARS.match(value):
        raise ValueError("server_url must be an https:// URL without credentials or query")
    parts = urlsplit(value)
    try:
        parts.port  # noqa: B018  (valida el puerto: lanza ValueError si no es válido)
    except ValueError as exc:
        raise ValueError("server_url has an invalid port") from exc
    host = parts.hostname
    if not host:
        raise ValueError("server_url must include a host")
    if _is_loopback(host):
        raise ValueError("server_url cannot be loopback: the package is used on another host")
    return value


class EnrollmentPackageReissue(RequestModel):
    """Genera un enrolamiento nuevo con el mismo alcance que uno anterior.

    El anterior, si sigue pendiente, se revoca en la misma transacción. Nunca se reactiva ni
    se amplía la caducidad de un token existente.
    """


class EnrollmentEvent(ResponseModel):
    """Entrada de auditoría de un enrolamiento (sin secretos: la auditoría nunca los tiene)."""

    created_at: datetime
    action: str
    result: str
    actor: str
    reason: str | None


class EnrollmentPackageDetail(EnrollmentTokenRead):
    events: list[EnrollmentEvent]
    # Activo del agente enrolado y su hostname, para navegar a él desde el panel.
    asset_hostname: str | None


class PlatformTargetRead(ResponseModel):
    platform: Platform
    architecture: str
    supported: bool
    verified: bool
    formats: list[str]
    note: str
    # Hay un artefacto oficial verificado en AGENT_ARTIFACTS_DIR para incluirlo en el paquete.
    installer_available: bool
    installer_version: str | None


class EnrollmentPlatforms(ResponseModel):
    ttl_minutes: int
    targets: list[PlatformTargetRead]
    server_url: str | None
    server_url_locked: bool
