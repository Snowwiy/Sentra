"""Lectura del paquete de enrolamiento por equipo (generado en el panel de Sentra).

El paquete es un archivo de texto clave=valor con la URL del servidor y un token de un solo
uso emitido para UN equipo (plataforma y hostname fijados por el administrador). Lo usa el
instalador de Windows a través de `sentra_agent.winsetup` (check-package / stage-package);
los instaladores de Linux y macOS aplican las mismas reglas en shell.

Las comprobaciones locales (formato, plataforma, hostname, caducidad) solo sirven para dar un
error claro antes de instalar: el servidor vuelve a validar todo al enrolar y es quien manda.
Ningún error de este módulo incluye el token ni el contenido del archivo.
"""

import os
import platform as _platform
import re
import socket
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

PACKAGE_FORMAT = "sentra-enrollment-package"
PACKAGE_VERSION = "1"
PLATFORMS = ("windows", "linux", "macos")
# Familias de arquitectura, igual que el servidor (app/core/agent_platforms.py): cada sistema
# llama distinto a la misma arquitectura. Una desconocida es incompatible, nunca "cualquiera".
_ARCH_FAMILY = {
    "x86_64": "x86_64",
    "x86-64": "x86_64",
    "amd64": "x86_64",
    "x64": "x86_64",
    "arm64": "arm64",
    "aarch64": "arm64",
    "arm64e": "arm64",
}
# Mismo patrón que el servidor (app/schemas/enrollment.py, PACKAGE_HOSTNAME_PATTERN).
HOSTNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")
EXPIRES = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
TOKEN = re.compile(r"sentra_et_[A-Za-z0-9_-]{20,200}")
# Un paquete real ocupa menos de 1 KiB; el límite evita leer un archivo equivocado enorme.
MAX_PACKAGE_BYTES = 16 * 1024
_KNOWN = {
    "format",
    "version",
    "token_id",
    "platform",
    "architecture",
    "hostname",
    "server_url",
    "site_id",
    "expires_at",
    "token",
}


class PackageError(ValueError):
    """Paquete ilegible, de otro equipo o caducado (mensaje apto para el operador)."""


class PackageExpiredError(PackageError):
    """Paquete caducado: ya no sirve a nadie, el instalador puede borrarlo."""


def architecture_family(value: str) -> str | None:
    return _ARCH_FAMILY.get(value.strip().lower())


@dataclass(frozen=True)
class EnrollmentPackage:
    platform: str
    architecture: str
    hostname: str
    server_url: str
    expires_at: datetime
    token: str
    token_id: str

    def public(self) -> dict[str, str]:
        """Lo que se puede mostrar o devolver al instalador: todo menos el token."""
        return {
            "platform": self.platform,
            "architecture": self.architecture,
            "hostname": self.hostname,
            "server_url": self.server_url,
            "expires_at": self.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "token_id": self.token_id,
        }


def parse_package(text: str) -> EnrollmentPackage:
    fields: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip("\r")
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise PackageError("malformed enrollment package (line without '=')")
        if key not in _KNOWN:
            raise PackageError(f"unknown field in the enrollment package: {key[:40]!r}")
        if key in fields:
            raise PackageError(f"duplicated field in the enrollment package: {key}")
        fields[key] = value
    if fields.get("format") != PACKAGE_FORMAT or fields.get("version") != PACKAGE_VERSION:
        raise PackageError("not a Sentra enrollment package, or an unsupported version")
    platform = fields.get("platform", "")
    if platform not in PLATFORMS:
        raise PackageError("the enrollment package has an invalid platform")
    architecture = fields.get("architecture", "")
    if architecture_family(architecture) is None:
        raise PackageError("the enrollment package has an invalid architecture")
    hostname = fields.get("hostname", "")
    if not HOSTNAME.fullmatch(hostname):
        raise PackageError("the enrollment package has an invalid hostname")
    expires = fields.get("expires_at", "")
    if not EXPIRES.fullmatch(expires):
        raise PackageError("the enrollment package has an invalid expiry")
    token = fields.get("token", "")
    if not TOKEN.fullmatch(token):
        raise PackageError("the enrollment package does not contain a Sentra enrollment token")
    server_url = fields.get("server_url", "")
    if not server_url:
        raise PackageError("the enrollment package has no server_url")
    return EnrollmentPackage(
        platform=platform,
        architecture=architecture,
        hostname=hostname,
        server_url=server_url,
        expires_at=datetime.strptime(expires, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC),
        token=token,
        token_id=fields.get("token_id", ""),
    )


def _is_link_or_reparse_point(mode: int, file_attributes: int) -> bool:
    """¿Es un enlace simbólico o (en Windows) cualquier reparse point?

    En Windows un enlace simbólico de archivo, una junction (de directorio), un punto de
    montaje o un AppExecLink son reparse points; solo los enlaces simbólicos activan
    S_ISLNK. Por eso se mira también FILE_ATTRIBUTE_REPARSE_POINT, que en Linux y macOS
    siempre vale 0 (os.stat_result no tiene st_file_attributes).
    """
    return stat.S_ISLNK(mode) or bool(file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _file_attributes(st: os.stat_result) -> int:
    return int(getattr(st, "st_file_attributes", 0))


def _same_file(before: os.stat_result, after: os.stat_result) -> bool:
    """¿El archivo abierto es el mismo que se comprobó con lstat?

    Si alguien sustituye el paquete por un enlace entre la comprobación y la apertura, en
    Windows os.open sigue el enlace y abriría otro archivo; el identificador (volumen, índice
    de archivo) delata el cambio. Si la plataforma no informa del índice (st_ino == 0) no se
    puede comparar y se confía en las comprobaciones sobre el descriptor abierto.
    """
    if before.st_ino == 0 or after.st_ino == 0:
        return True
    return (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)


def _read_bounded(path: Path) -> bytes:
    """Lee el paquete sin seguir enlaces, solo si es un archivo regular y como mucho
    MAX_PACKAGE_BYTES + 1 bytes.

    Fix1: antes se comprobaba is_symlink() y después read_bytes() leía el archivo entero.
    Eso dejaba tres huecos: (1) una junction u otro reparse point que no fuera un enlace
    simbólico pasaba la comprobación; (2) un FIFO o un dispositivo (/dev/zero) se leía sin
    límite o bloqueaba al instalador antes de mirar el tamaño; (3) entre is_symlink() y la
    apertura el archivo se podía sustituir por un enlace. Ahora el tipo se comprueba con
    lstat y otra vez con fstat sobre el descriptor ya abierto, y la lectura está acotada.
    """
    try:
        before = os.lstat(path)
    except OSError as exc:
        raise PackageError(f"cannot read the enrollment package: {exc.strerror or exc}") from exc
    if _is_link_or_reparse_point(before.st_mode, _file_attributes(before)):
        raise PackageError("the enrollment package must be a regular file, not a link")
    if not stat.S_ISREG(before.st_mode):
        raise PackageError("the enrollment package must be a regular file")
    if before.st_size > MAX_PACKAGE_BYTES:
        raise PackageError("that file is too large to be a Sentra enrollment package")
    # O_NOFOLLOW (POSIX) hace fallar la apertura si el último componente pasó a ser un enlace;
    # O_NONBLOCK evita quedarse bloqueado si lo sustituyeron por un FIFO. En Windows no
    # existen: allí protege la comparación de identidad de _same_file.
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise PackageError(f"cannot read the enrollment package: {exc.strerror or exc}") from exc
    try:
        after = os.fstat(fd)
        if (
            not stat.S_ISREG(after.st_mode)
            or _is_link_or_reparse_point(after.st_mode, _file_attributes(after))
            or not _same_file(before, after)
        ):
            raise PackageError("the enrollment package changed while it was being read")
        chunks: list[bytes] = []
        remaining = MAX_PACKAGE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as exc:
        raise PackageError(f"cannot read the enrollment package: {exc.strerror or exc}") from exc
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    # El archivo puede crecer después de lstat: el límite se vuelve a aplicar a lo leído.
    if len(raw) > MAX_PACKAGE_BYTES:
        raise PackageError("that file is too large to be a Sentra enrollment package")
    return raw


def read_package(path: Path) -> EnrollmentPackage:
    # Un enlace o reparse point podría apuntar a otro archivo con secretos; el paquete debe
    # ser un archivo regular (ver _read_bounded).
    raw = _read_bounded(path)
    # Si alguien lo abrió y guardó con el Bloc de notas puede llevar BOM (UTF-8 o UTF-16).
    for bom, encoding in ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le")):
        if raw.startswith(bom):
            text = raw[len(bom) :].decode(encoding, "replace")
            break
    else:
        text = raw.decode("utf-8", "replace")
    return parse_package(text)


def check_for_this_host(
    package: EnrollmentPackage,
    platform: str,
    hostname: str | None = None,
    now: datetime | None = None,
    machine: str | None = None,
) -> None:
    """¿Es este paquete para este equipo y sigue vigente?

    El hostname se compara sin distinguir mayúsculas, como el servidor, con el mismo valor
    que el agente informará al enrolar (socket.gethostname()). La arquitectura se compara por
    familia con platform.machine() (en Windows "AMD64" o "ARM64").
    """
    if package.platform != platform:
        raise PackageError(f"this enrollment package is for {package.platform!r}, not {platform}")
    here_machine = machine if machine is not None else _platform.machine()
    if architecture_family(here_machine) != architecture_family(package.architecture):
        raise PackageError(
            f"this enrollment package is for {package.architecture},"
            f" but this host is {here_machine or 'unknown'}"
        )
    here = hostname if hostname is not None else socket.gethostname()
    if package.hostname.lower() != here.lower():
        raise PackageError(
            f"this enrollment package is for host {package.hostname!r}, but this host is {here!r}"
        )
    if package.expires_at <= (now or datetime.now(UTC)):
        raise PackageExpiredError(
            f"the enrollment package expired at {package.public()['expires_at']};"
            " generate a new one in the Sentra panel"
        )
