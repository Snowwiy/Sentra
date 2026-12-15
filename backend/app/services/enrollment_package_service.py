"""Construcción del paquete individualizado de enrolamiento (ZIP por equipo).

El paquete se construye en memoria en la misma petición que emite el token y se entrega una
sola vez: el servidor no lo guarda en disco ni en la base, así que no se puede volver a
descargar. Si se pierde, se revoca el enrolamiento y se genera otro.

Contenido (SENTRA-Agent-<Plataforma>-<HOST>-<arch>/):
- `sentra-enrollment-<HOST>.conf`: configuración temporal clave=valor con la URL del
  servidor y el token de un solo uso. Es la ÚNICA credencial del paquete.
- `manifest.json`: alcance del enrolamiento, caducidad y SHA-256 de cada archivo. Sin token.
  Los instaladores no ejecutan nada que venga de aquí: es información, no instrucciones.
- `SHA256SUMS`: los mismos hashes en el formato de `sha256sum -c`.
- `LEEME.txt`: instrucciones y compatibilidad para esa plataforma.
- `installer/<artefacto oficial>`: solo si AGENT_ARTIFACTS_DIR contiene el artefacto del
  build para esa plataforma y arquitectura y su `.sha256` coincide. Es el mismo binario para
  todos los equipos: no se recompila nada por equipo.

Un SHA-256 sin firma detecta corrupción o cambios accidentales, pero NO prueba la
autenticidad: quien pueda modificar el ZIP puede recalcular los hashes. La autenticidad del
instalador depende de la cadena de firma del build (Authenticode del runtime de Windows, .pkg
sin firmar en macOS hoy); ver docs/agent-enrollment.md.
"""

import hashlib
import io
import json
import logging
import os
import re
import stat
import zipfile
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from uuid import UUID

from app.core.agent_platforms import PLATFORM_LABELS, PlatformTarget, artifact_regex, find_target
from app.models.enrollment import AgentEnrollmentToken
from app.services.enrollment_token_service import render_package

logger = logging.getLogger(__name__)

# Un artefacto del agente ocupa decenas de MiB; el límite evita cargar en memoria un archivo
# equivocado enorme dejado en la carpeta.
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
_SHA256 = re.compile(r"^([0-9a-f]{64})\b")
# Fecha fija dentro del ZIP: evita filtrar la hora exacta del servidor en metadatos que no
# aportan nada (la emisión ya figura en manifest.json).
_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


@dataclass(frozen=True)
class InstallerArtifact:
    path: Path
    name: str
    version: str
    sha256: str
    size: int


@dataclass(frozen=True)
class BuiltPackage:
    filename: str
    content: bytes
    sha256: str
    installer: InstallerArtifact | None


def safe_host_component(hostname: str) -> str:
    """Hostname apto para un nombre de archivo y de carpeta en los tres sistemas.

    El hostname ya pasó la lista blanca del esquema; aquí además se cambian puntos y guiones
    bajos por guiones para que no parezca una extensión ni dé problemas en ningún sistema de
    archivos, y se acorta. Nunca puede contener separadores ni "..".
    """
    cleaned = re.sub(r"[^A-Za-z0-9-]+", "-", hostname).strip("-")[:63].strip("-")
    return cleaned or "HOST"


def package_basename(platform: str, hostname: str, architecture: str) -> str:
    return (
        f"SENTRA-Agent-{PLATFORM_LABELS[platform]}-{safe_host_component(hostname)}-{architecture}"
    )


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version)[:4])


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_installer(artifacts_dir: str | None, target: PlatformTarget) -> InstallerArtifact | None:
    """Artefacto oficial más reciente para esa combinación, verificado contra su .sha256.

    Solo se buscan archivos regulares directamente en la carpeta configurada (sin recorrer
    subcarpetas ni seguir enlaces) cuyo nombre coincida EXACTAMENTE con el patrón del build:
    un nombre manipulado no puede apuntar fuera de la carpeta. Si el .sha256 falta o no
    coincide, el artefacto se ignora (y se registra), nunca se entrega.
    """
    pattern = artifact_regex(target)
    if not artifacts_dir or pattern is None:
        return None
    base = Path(artifacts_dir)
    candidates: list[tuple[tuple[int, ...], str, Path]] = []
    try:
        with os.scandir(base) as entries:
            for entry in entries:
                match = pattern.fullmatch(entry.name)
                if match is None or entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                    continue
                candidates.append((_version_key(match.group(1)), match.group(1), Path(entry.path)))
    except OSError as exc:
        logger.warning("agent artifacts dir unreadable", extra={"error": exc.strerror})
        return None
    for _, version, path in sorted(candidates, reverse=True):
        artifact = _verified(path, version)
        if artifact is not None:
            return artifact
    return None


def _verified(path: Path, version: str) -> InstallerArtifact | None:
    sidecar = path.with_name(path.name + ".sha256")
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARTIFACT_BYTES:
            logger.warning("agent artifact rejected", extra={"artifact": path.name, "why": "size"})
            return None
        if sidecar.is_symlink() or not sidecar.is_file():
            logger.warning(
                "agent artifact rejected", extra={"artifact": path.name, "why": "no sha256"}
            )
            return None
        match = _SHA256.match(sidecar.read_text(encoding="ascii", errors="replace").strip())
        actual = _sha256_file(path)
    except OSError as exc:
        logger.warning(
            "agent artifact unreadable", extra={"artifact": path.name, "error": exc.strerror}
        )
        return None
    if match is None or match.group(1) != actual:
        logger.error("agent artifact sha256 mismatch", extra={"artifact": path.name})
        return None
    return InstallerArtifact(path, path.name, version, actual, info.st_size)


def _readme(
    row: AgentEnrollmentToken,
    target: PlatformTarget,
    conf_name: str,
    installer: InstallerArtifact | None,
    expires: str,
) -> str:
    platform = row.expected_platform or ""
    lines = [
        "SENTRA - paquete de enrolamiento individualizado",
        "=================================================",
        "",
        f"Equipo:        {row.display_name}",
        f"Hostname:      {row.expected_hostname}",
        f"Plataforma:    {PLATFORM_LABELS[platform]} {target.architecture}",
        f"Enrolamiento:  {row.public_id}",
        f"Caduca (UTC):  {expires}",
        "",
        "AVISO DE SEGURIDAD",
        "- Este paquete contiene una credencial temporal de un solo uso valida SOLO para el",
        "  equipo indicado. Tratalo como un secreto hasta que se use o caduque.",
        "- La vigencia empezo al generarlo en el panel (15 minutos), no al ejecutar el",
        "  instalador. Si caduca, genera un enrolamiento nuevo: no se puede prorrogar.",
        "- No lo envies por canales publicos ni lo copies a otros equipos.",
        "- Los hashes de SHA256SUMS detectan danos o cambios accidentales, pero NO prueban la",
        "  autenticidad: verifica el instalador por su canal oficial (ver docs).",
        "",
        "COMPATIBILIDAD",
        f"- Formatos: {', '.join(target.formats) or 'ninguno'}",
        f"- {target.note}",
    ]
    if not target.verified:
        lines.append("- Combinacion SIN verificar en CI ni en QA fisica: pruebala en laboratorio.")
    lines += ["", "INSTALACION"]
    if installer is not None:
        lines.append(
            f"1. Instalador incluido: installer/{installer.name} (version {installer.version})."
        )
    else:
        lines.append(
            "1. Este servidor no tiene el instalador oficial configurado (AGENT_ARTIFACTS_DIR):"
        )
        lines.append(
            "   obten el paquete oficial del agente para esta plataforma y verifica su SHA-256."
        )
    if platform == "windows":
        lines += [
            "2. Comprueba los hashes:  Get-FileHash -Algorithm SHA256 <archivo>  (ver SHA256SUMS)",
            "3. Descomprime el instalador del agente y, en PowerShell como administrador:",
            "   powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-sentra-agent.ps1 `",
            f"     -EnrollmentPackage <ruta>\\{conf_name}",
            "4. El instalador valida plataforma, arquitectura, hostname, caducidad y TLS antes de",
            "   tocar nada, y borra el archivo .conf al enrolar o si el servidor lo rechaza.",
        ]
    elif platform == "linux":
        lines += [
            "2. Comprueba los hashes:  sha256sum -c SHA256SUMS",
            "3. Descomprime el tar.gz del agente y, como root:",
            f"   sudo ./install-sentra-agent.sh --enrollment-package <ruta>/{conf_name}",
            "   (Debian/Ubuntu con el .deb: sudo sentra-agent-setup --enrollment-package ...)",
            "4. El instalador valida plataforma, arquitectura, hostname, caducidad y TLS antes de",
            "   tocar nada, y borra el archivo .conf al enrolar o si el servidor lo rechaza.",
        ]
    else:
        lines += [
            "2. Comprueba los hashes:  shasum -a 256 -c SHA256SUMS",
            "3. Descomprime el tar.gz del agente y, en Terminal:",
            f"   sudo ./install-sentra-agent.sh --enrollment-package <ruta>/{conf_name}",
            "4. El .pkg y el tar.gz NO estan firmados con Developer ID ni notarizados: Gatekeeper",
            "   puede bloquearlos. No desactives Gatekeeper ni SIP; ver la guia de macOS.",
        ]
    lines += [
        "",
        "Este paquete NO instala ni activa el helper de control de red (SentraNetControl) ni",
        "concede capacidades de respuesta activa. Ver docs/agent-enrollment.md.",
        "",
    ]
    return "\n".join(lines)


def _zip_entry(archive: zipfile.ZipFile, name: str, data: bytes, mode: int) -> None:
    info = zipfile.ZipInfo(name, date_time=_ZIP_DATE)
    # Permisos POSIX (los respetan unzip y bsdtar): la configuración con el token 0600.
    info.external_attr = (stat.S_IFREG | mode) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    archive.writestr(info, data)


def build_package(
    row: AgentEnrollmentToken,
    token: str,
    *,
    site_public_id: UUID | None,
    site_name: str | None,
    artifacts_dir: str | None,
) -> BuiltPackage:
    """ZIP del paquete en memoria. `token` solo va dentro del .conf, nunca en otro archivo."""
    platform = row.expected_platform or ""
    architecture = row.expected_architecture or ""
    target = find_target(platform, architecture)
    if target is None or not target.supported:
        # El esquema y la ruta ya lo impiden; esto es la última barrera (fallo seguro).
        raise ValueError("unsupported platform/architecture")
    hostname = row.expected_hostname or ""
    root = package_basename(platform, hostname, architecture)
    conf_name = f"sentra-enrollment-{safe_host_component(hostname)}.conf"
    expires = row.expires_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    conf = render_package(
        token=token,
        token_id=row.public_id,
        platform=platform,
        architecture=architecture,
        hostname=hostname,
        server_url=row.server_url or "",
        site_id=site_public_id,
        expires_at=row.expires_at,
    ).encode("ascii")
    installer = find_installer(artifacts_dir, target)
    readme = _readme(row, target, conf_name, installer, expires).encode("utf-8")

    hashes = {
        conf_name: hashlib.sha256(conf).hexdigest(),
        "LEEME.txt": hashlib.sha256(readme).hexdigest(),
    }
    if installer is not None:
        hashes[f"installer/{installer.name}"] = installer.sha256
    manifest = {
        "format": "sentra-agent-enrollment-bundle",
        "version": 1,
        "enrollment_id": str(row.public_id),
        "display_name": row.display_name,
        "hostname": hostname,
        "platform": platform,
        "architecture": architecture,
        "site": {"id": str(site_public_id) if site_public_id else None, "name": site_name},
        "label": row.label,
        "server_url": row.server_url,
        "issued_at": row.created_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires,
        "issued_by": row.created_by,
        "single_use": True,
        "installer": (
            {
                "file": f"installer/{installer.name}",
                "version": installer.version,
                "sha256": installer.sha256,
                "size": installer.size,
                "source": "AGENT_ARTIFACTS_DIR",
            }
            if installer is not None
            else None
        ),
        "files": dict(sorted(hashes.items())),
        # Recordatorio explícito para quien lo audite: integridad, no autenticidad.
        "integrity": "sha256 (unsigned: detects corruption, does not prove authenticity)",
    }
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    hashes["manifest.json"] = hashlib.sha256(manifest_bytes).hexdigest()
    sums = "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())).encode()

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        _zip_entry(archive, f"{root}/LEEME.txt", readme, 0o644)
        _zip_entry(archive, f"{root}/manifest.json", manifest_bytes, 0o644)
        _zip_entry(archive, f"{root}/SHA256SUMS", sums, 0o644)
        _zip_entry(archive, f"{root}/{conf_name}", conf, 0o600)
        if installer is not None:
            info = zipfile.ZipInfo(f"{root}/installer/{installer.name}", date_time=_ZIP_DATE)
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            # Ya está comprimido (zip/tar.gz): almacenarlo tal cual ahorra CPU.
            info.compress_type = zipfile.ZIP_STORED
            with installer.path.open("rb") as source, archive.open(info, "w") as sink:
                digest = hashlib.sha256()
                for chunk in iter(lambda: source.read(1 << 20), b""):
                    digest.update(chunk)
                    sink.write(chunk)
            # Si el archivo cambió entre la verificación y la copia, no se entrega.
            if digest.hexdigest() != installer.sha256:
                raise ValueError("agent artifact changed while building the package")
    content = buffer.getvalue()
    logger.info(
        "enrollment package built",
        extra={
            "token_id": str(row.public_id),
            "installer": installer.name if installer else None,
            "bytes": len(content),
        },
    )
    return BuiltPackage(
        filename=f"{root}.zip",
        content=content,
        sha256=hashlib.sha256(content).hexdigest(),
        installer=installer,
    )
