"""Compatibilidad real del agente por plataforma y arquitectura (enrolamiento por equipo).

Esta tabla es la única fuente de verdad del servidor sobre qué combinaciones se pueden
elegir al generar un paquete de enrolamiento. Refleja lo que el repositorio sabe construir y
probar hoy, no lo que sería deseable:

- Windows x64: `agent/packaging/windows/build.py` (Python embebido amd64 y rueda psutil
  win_amd64). Windows ARM64 no existe: no hay runtime ni rueda para esa arquitectura.
- Linux amd64 y arm64: `agent/packaging/linux/build.sh` genera el tar.gz y el .deb para
  x86_64 y aarch64. arm64 solo tiene el build: ningún runner de CI lo ejecuta, por eso se
  marca `verified=False` y el panel lo advierte.
- macOS arm64 y x86_64: `agent/packaging/macos/build-pkg.sh`; CI ejecuta los tests del agente
  en macOS 15 ARM64 e Intel. El .pkg sale sin firmar ni notarizar.

Si se añade soporte para otra combinación, hay que cambiar esta tabla, el build y los tests a
la vez: el panel y la API no deben ofrecer algo que el instalador no sabe instalar.
"""

import re
from dataclasses import dataclass

# Familias de arquitectura normalizadas. Cada sistema operativo llama distinto a la misma
# arquitectura (Windows informa "AMD64", Linux "x86_64" o "aarch64", macOS "arm64"); el
# enrolamiento compara familias, no cadenas.
FAMILY_X86_64 = "x86_64"
FAMILY_ARM64 = "arm64"

_FAMILY_ALIASES = {
    "x86_64": FAMILY_X86_64,
    "x86-64": FAMILY_X86_64,
    "amd64": FAMILY_X86_64,
    "x64": FAMILY_X86_64,
    "em64t": FAMILY_X86_64,
    "arm64": FAMILY_ARM64,
    "aarch64": FAMILY_ARM64,
    "arm64e": FAMILY_ARM64,
    "armv8": FAMILY_ARM64,
    "armv8l": FAMILY_ARM64,
}


def architecture_family(value: str | None) -> str | None:
    """Familia de una arquitectura informada por un agente o elegida en el panel.

    Devuelve None si no se reconoce: quien llama debe tratarlo como incompatible (fallo
    seguro), nunca como "cualquiera".
    """
    if not value:
        return None
    return _FAMILY_ALIASES.get(value.strip().lower())


@dataclass(frozen=True)
class PlatformTarget:
    """Una combinación plataforma + arquitectura que el panel puede ofrecer."""

    platform: str  # "windows" | "linux" | "macos"
    architecture: str  # etiqueta que ve el administrador ("x64", "amd64", "arm64"...)
    family: str
    supported: bool
    # True solo si hay CI o QA que ejecute el agente en esa combinación.
    verified: bool
    # Nombre del artefacto oficial que produce el build (regex con la versión como grupo 1).
    artifact_pattern: str | None
    # Formatos de instalación reales para esa combinación.
    formats: tuple[str, ...]
    note: str


_VERSION = r"(\d+\.\d+\.\d+(?:[.+~-][0-9A-Za-z.]+)?)"

TARGETS: tuple[PlatformTarget, ...] = (
    PlatformTarget(
        "windows",
        "x64",
        FAMILY_X86_64,
        supported=True,
        verified=True,
        artifact_pattern=rf"sentra-agent-{_VERSION}-windows-x86_64\.zip",
        formats=("zip + install-sentra-agent.ps1",),
        note="Servicio de Windows con cuenta virtual; probado en Windows 11 x64.",
    ),
    PlatformTarget(
        "windows",
        "arm64",
        FAMILY_ARM64,
        supported=False,
        verified=False,
        artifact_pattern=None,
        formats=(),
        note="Sin runtime Python embebido ni rueda psutil para Windows ARM64 en el build.",
    ),
    PlatformTarget(
        "linux",
        "amd64",
        FAMILY_X86_64,
        supported=True,
        verified=True,
        artifact_pattern=rf"sentra-agent-{_VERSION}-linux-x86_64\.tar\.gz",
        formats=("tar.gz + install-sentra-agent.sh", ".deb (Debian/Ubuntu)"),
        note="systemd. Tests en CI (Ubuntu). Arch/CachyOS: tar.gz, sin QA física.",
    ),
    PlatformTarget(
        "linux",
        "arm64",
        FAMILY_ARM64,
        supported=True,
        verified=False,
        artifact_pattern=rf"sentra-agent-{_VERSION}-linux-aarch64\.tar\.gz",
        formats=("tar.gz + install-sentra-agent.sh", ".deb (Debian/Ubuntu)"),
        note="El build genera aarch64, pero ningún runner de CI lo ejecuta: sin verificar.",
    ),
    PlatformTarget(
        "macos",
        "arm64",
        FAMILY_ARM64,
        supported=True,
        verified=True,
        artifact_pattern=rf"sentra-agent-{_VERSION}-macos-arm64\.tar\.gz",
        formats=("tar.gz + install-sentra-agent.sh", ".pkg sin firmar"),
        note="launchd. Tests en CI macOS 15 ARM64. Sin firma Developer ID ni notarización.",
    ),
    PlatformTarget(
        "macos",
        "x86_64",
        FAMILY_X86_64,
        supported=True,
        verified=True,
        artifact_pattern=rf"sentra-agent-{_VERSION}-macos-x86_64\.tar\.gz",
        formats=("tar.gz + install-sentra-agent.sh", ".pkg sin firmar"),
        note="launchd. Tests en CI macOS 15 Intel. Sin firma Developer ID ni notarización.",
    ),
)

PLATFORM_LABELS = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}


def find_target(platform: str, architecture: str) -> PlatformTarget | None:
    for target in TARGETS:
        if target.platform == platform and target.architecture == architecture:
            return target
    return None


def artifact_regex(target: PlatformTarget) -> re.Pattern[str] | None:
    return re.compile(target.artifact_pattern) if target.artifact_pattern else None
