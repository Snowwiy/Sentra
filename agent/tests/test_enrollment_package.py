"""Paquete de enrolamiento por equipo: lectura estricta y comandos de winsetup para Windows.

El formato es el que genera el servidor (backend/app/services/enrollment_token_service.py,
render_package). Los instaladores de Linux y macOS aplican las mismas reglas en shell y se
prueban en test_linux_packaging.py y test_macos_packaging.py.
"""

import json
import os
import re
import stat
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sentra_agent import enrollment_package, winsetup
from sentra_agent.enrollment_package import (
    PackageError,
    PackageExpiredError,
    check_for_this_host,
    parse_package,
    read_package,
)

TOKEN = "sentra_et_" + "Q" * 43
INSTALLER = (
    Path(__file__).resolve().parents[1] / "packaging" / "windows" / "install-sentra-agent.ps1"
)


@pytest.fixture(autouse=True)
def _windows_x64(monkeypatch: pytest.MonkeyPatch) -> None:
    # La arquitectura del equipo se fija: los tests corren también en los runners ARM64 de
    # macOS y en Linux, y aquí se prueba la lógica del paquete, no la máquina de CI.
    monkeypatch.setattr("sentra_agent.enrollment_package._platform.machine", lambda: "AMD64")


def _content(**overrides: str) -> str:
    fields = {
        "format": "sentra-enrollment-package",
        "version": "1",
        "token_id": "00000000-0000-0000-0000-000000000001",
        "platform": "windows",
        "architecture": "x64",
        "hostname": "PC-ANA",
        "server_url": "https://sentra.example.local",
        "site_id": "",
        "expires_at": "2999-01-01T00:00:00Z",
        "token": TOKEN,
    }
    fields.update(overrides)
    lines = ["# Paquete de enrolamiento de Sentra"]
    lines += [f"{key}={value}" for key, value in fields.items()]
    return "\n".join(lines) + "\n"


def _write(tmp_path: Path, content: str | bytes) -> Path:
    path = tmp_path / "sentra-enrollment-PC-ANA.conf"
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, newline="")
    return path


def test_parses_the_server_format() -> None:
    package = parse_package(_content())
    assert package.platform == "windows" and package.hostname == "PC-ANA"
    assert package.token == TOKEN
    assert package.expires_at == datetime(2999, 1, 1, tzinfo=UTC)
    assert TOKEN not in json.dumps(package.public())


@pytest.mark.parametrize(
    "encoded",
    [
        _content().replace("\n", "\r\n").encode(),
        b"\xef\xbb\xbf" + _content().encode(),
        b"\xff\xfe" + _content().encode("utf-16-le"),
    ],
)
def test_reads_crlf_and_bom_variants(tmp_path: Path, encoded: bytes) -> None:
    assert read_package(_write(tmp_path, encoded)).token == TOKEN


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (_content(format="otra-cosa"), "not a Sentra enrollment package"),
        (_content(version="2"), "unsupported version"),
        (_content(platform="solaris"), "invalid platform"),
        (_content(hostname="pc ana"), "invalid hostname"),
        (_content(expires_at="mañana"), "invalid expiry"),
        (_content(token="abc"), "does not contain a Sentra enrollment token"),
        (_content(server_url=""), "no server_url"),
        (_content() + "api_key=x\n", "unknown field"),
        (_content() + f"token={TOKEN}\n", "duplicated field"),
        (_content() + "sin igual\n", "malformed"),
    ],
)
def test_rejects_anything_else_without_echoing_secrets(content: str, message: str) -> None:
    with pytest.raises(PackageError) as caught:
        parse_package(content)
    assert message in str(caught.value)
    assert TOKEN not in str(caught.value)


# --- Enlaces, reparse points, tipo de archivo y tamaño (Fix1) ----------------------------------
#
# La prueba original creaba un enlace simbólico y, en la misma función, comprobaba el tamaño.
# En Windows sin SeCreateSymbolicLinkPrivilege (ni modo desarrollador) symlink_to() falla con
# WinError 1314 antes de llegar a Sentra, y con ella se perdía también la prueba de tamaño.
# Ahora hay tres capas independientes:
#   1. unitarias portables: la detección con valores de stat simulados (siempre se ejecutan);
#   2. tipo, tamaño y sustitución con archivos reales que cualquier usuario puede crear;
#   3. integración con enlaces y reparse points reales: enlace simbólico de archivo (Linux,
#      macOS y Windows con capacidad) y junction de directorio (Windows, sin privilegios).

WINERROR_PRIVILEGE_NOT_HELD = 1314
SYMLINK_CAPABILITY_PENDING = (
    "CAPABILITY-LIMITATION WinError 1314: this process lacks SeCreateSymbolicLinkPrivilege, so"
    " a real file symlink cannot be created here. The refusal logic is still covered by the"
    " portable unit tests and the junction test. PENDING: run this test on an authorized"
    " Windows runner that can create symbolic links (no global privileges are granted by"
    " the suite)."
)


def _make_file_symlink(link: Path, target: Path) -> None:
    """Crea un enlace simbólico de archivo real o registra la limitación de capacidad.

    Solo WinError 1314 se convierte en omisión explícita: cualquier otro error es un fallo
    de la prueba, no una limitación del entorno.
    """
    try:
        link.symlink_to(target)
    except OSError as exc:
        if getattr(exc, "winerror", None) == WINERROR_PRIVILEGE_NOT_HELD:
            pytest.skip(SYMLINK_CAPABILITY_PENDING)
        raise


@pytest.mark.parametrize(
    ("mode", "attributes", "refused"),
    [
        (stat.S_IFREG | 0o600, 0, False),
        (stat.S_IFLNK | 0o777, 0, True),  # enlace simbólico POSIX o de Windows
        # Windows: junction, punto de montaje, AppExecLink... no son S_IFLNK pero llevan el
        # atributo de reparse point; se rechazan igual.
        (stat.S_IFREG | 0o600, stat.FILE_ATTRIBUTE_REPARSE_POINT, True),
        (stat.S_IFDIR | 0o700, stat.FILE_ATTRIBUTE_REPARSE_POINT, True),
        (stat.S_IFREG | 0o600, stat.FILE_ATTRIBUTE_ARCHIVE, False),
    ],
    ids=["regular", "symlink", "reparse-file", "reparse-dir-junction", "archive-attribute"],
)
def test_link_and_reparse_point_detection(mode: int, attributes: int, refused: bool) -> None:
    assert enrollment_package._is_link_or_reparse_point(mode, attributes) is refused


def _fake_lstat(real: Callable[[Any], os.stat_result], **changes: int) -> Callable[..., Any]:
    """lstat que devuelve el resultado real con algunos campos cambiados (simulación)."""

    def lstat(path: Any) -> Any:
        st = real(path)
        fields = {name: getattr(st, name) for name in ("st_mode", "st_ino", "st_dev", "st_size")}
        fields["st_file_attributes"] = int(getattr(st, "st_file_attributes", 0))
        fields.update(changes)
        return SimpleNamespace(**fields)

    return lstat


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"st_mode": stat.S_IFLNK | 0o777}, "not a link"),
        ({"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT}, "not a link"),
        ({"st_mode": stat.S_IFIFO | 0o600}, "must be a regular file"),
        ({"st_mode": stat.S_IFCHR | 0o600}, "must be a regular file"),
    ],
)
def test_simulated_links_and_special_files_are_refused_before_opening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changes: dict[str, int], message: str
) -> None:
    path = _write(tmp_path, _content())
    monkeypatch.setattr(os, "lstat", _fake_lstat(os.lstat, **changes))
    opened: list[Any] = []
    monkeypatch.setattr(os, "open", lambda *a, **k: opened.append(a))
    with pytest.raises(PackageError, match=message):
        read_package(path)
    assert opened == []  # se rechaza sin abrir el archivo


def test_a_file_swapped_after_the_check_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Simula la carrera: lstat vio un archivo y, al abrir, la ruta ya apunta a otro (lo que
    # ocurriría si en Windows lo sustituyen por un enlace, que os.open sigue).
    path = _write(tmp_path, _content())
    decoy = tmp_path / "decoy.conf"
    decoy.write_text(_content())
    real_lstat = os.lstat
    monkeypatch.setattr(os, "lstat", lambda p: real_lstat(decoy))
    with pytest.raises(PackageError, match="changed while it was being read"):
        read_package(path)


def test_huge_files_are_refused(tmp_path: Path) -> None:
    # Independiente de los enlaces: se ejecuta siempre y en todas las plataformas.
    big = tmp_path / "big.conf"
    big.write_bytes(b"#" * 20_000)
    with pytest.raises(PackageError, match="too large"):
        read_package(big)


def test_the_size_limit_is_enforced_while_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Si el archivo crece después de lstat (o lstat miente sobre el tamaño), la lectura
    # acotada vuelve a rechazarlo sin cargarlo entero en memoria.
    big = tmp_path / "grows.conf"
    big.write_bytes(_content().encode() + b"#" * 40_000)
    monkeypatch.setattr(os, "lstat", _fake_lstat(os.lstat, st_size=10))
    reads: list[int] = []
    real_read = os.read

    def read(fd: int, n: int) -> bytes:
        reads.append(n)
        return real_read(fd, n)

    monkeypatch.setattr(os, "read", read)
    with pytest.raises(PackageError, match="too large"):
        read_package(big)
    assert sum(reads) <= enrollment_package.MAX_PACKAGE_BYTES + 1


def test_a_package_at_the_size_limit_is_accepted(tmp_path: Path) -> None:
    content = _content().encode()
    padding = enrollment_package.MAX_PACKAGE_BYTES - len(content)
    path = _write(tmp_path, content + b"#" * (padding - 1) + b"\n")
    assert path.stat().st_size == enrollment_package.MAX_PACKAGE_BYTES
    assert read_package(path).token == TOKEN


def test_a_directory_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "sentra-enrollment-PC-ANA.conf"
    folder.mkdir()
    with pytest.raises(PackageError, match="must be a regular file"):
        read_package(folder)


def test_a_missing_package_gives_a_clean_error(tmp_path: Path) -> None:
    with pytest.raises(PackageError, match="cannot read the enrollment package"):
        read_package(tmp_path / "missing.conf")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs exist only on POSIX")
def test_a_fifo_is_refused_without_blocking(tmp_path: Path) -> None:
    # Integración real (Linux/macOS): antes read_bytes() se quedaba bloqueado esperando a un
    # escritor que nunca llega.
    fifo = tmp_path / "sentra-enrollment-PC-ANA.conf"
    os.mkfifo(fifo)  # type: ignore[attr-defined,unused-ignore]
    with pytest.raises(PackageError, match="must be a regular file"):
        read_package(fifo)


@pytest.mark.skipif(not Path("/dev/zero").exists(), reason="no /dev/zero on this platform")
def test_a_character_device_is_refused() -> None:
    # /dev/zero nunca termina: antes se leía sin límite hasta agotar la memoria.
    with pytest.raises(PackageError, match="must be a regular file"):
        read_package(Path("/dev/zero"))


def test_real_file_symlink_is_refused(tmp_path: Path) -> None:
    # Integración con un enlace simbólico de archivo real. En Linux y macOS siempre se
    # ejecuta; en Windows solo si el proceso puede crear enlaces (ver _make_file_symlink).
    real = _write(tmp_path, _content())
    link = tmp_path / "link.conf"
    _make_file_symlink(link, real)
    with pytest.raises(PackageError, match="not a link"):
        read_package(link)
    assert read_package(real).token == TOKEN  # el destino, leído directamente, es válido


def test_real_dangling_symlink_is_refused_as_a_link(tmp_path: Path) -> None:
    link = tmp_path / "dangling.conf"
    _make_file_symlink(link, tmp_path / "does-not-exist.conf")
    with pytest.raises(PackageError, match="not a link"):
        read_package(link)


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are a Windows/NTFS feature")
def test_real_junction_reparse_point_is_refused(tmp_path: Path) -> None:
    # Una junction es un reparse point de DIRECTORIO (IO_REPARSE_TAG_MOUNT_POINT), no un enlace
    # simbólico de archivo: no necesita privilegios y valida la rama FILE_ATTRIBUTE_REPARSE_POINT
    # con un reparse point real, no simulado.
    import _winapi  # solo existe en Windows

    target = tmp_path / "target-dir"
    target.mkdir()
    junction = tmp_path / "sentra-enrollment-PC-ANA.conf"
    _winapi.CreateJunction(str(target), str(junction))  # type: ignore[attr-defined,unused-ignore]
    attributes = int(getattr(os.lstat(junction), "st_file_attributes", 0))
    assert attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
    assert not junction.is_symlink()  # la diferencia que la prueba original no cubría
    with pytest.raises(PackageError, match="not a link"):
        read_package(junction)


def test_host_platform_and_expiry_checks() -> None:
    package = parse_package(_content())
    check_for_this_host(package, "windows", "pc-ana")  # sin distinguir mayúsculas
    with pytest.raises(PackageError, match="not linux"):
        check_for_this_host(package, "linux", "PC-ANA")
    with pytest.raises(PackageError, match="is for host 'PC-ANA'"):
        check_for_this_host(package, "windows", "PC-LUIS")
    with pytest.raises(PackageExpiredError):
        check_for_this_host(package, "windows", "PC-ANA", now=datetime(2999, 1, 1, tzinfo=UTC))


def test_winsetup_check_package_returns_only_public_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("socket.gethostname", lambda: "pc-ana")
    path = _write(tmp_path, _content(server_url="https://10.0.0.5:8443/"))

    assert winsetup.main(["check-package", "--file", str(path)]) == 0

    out = capsys.readouterr().out
    assert TOKEN not in out
    data = json.loads(out)
    assert data["server_url"] == "https://10.0.0.5:8443" and data["hostname"] == "PC-ANA"
    assert path.exists()


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"platform": "linux"}, "not windows"),
        ({"hostname": "PC-LUIS"}, "is for host"),
        ({"server_url": "http://10.0.0.5:8000"}, "https"),
        ({"server_url": "https://x;calc"}, "not valid"),
    ],
)
def test_winsetup_check_package_rejects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    overrides: dict[str, str],
    message: str,
) -> None:
    monkeypatch.setattr("socket.gethostname", lambda: "PC-ANA")
    path = _write(tmp_path, _content(**overrides))

    assert winsetup.main(["check-package", "--file", str(path), "--delete-if-expired"]) == 2

    captured = capsys.readouterr()
    assert message in captured.err and TOKEN not in captured.err + captured.out
    assert path.exists()  # solo un paquete caducado se borra


def test_winsetup_deletes_an_expired_package_only_when_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("socket.gethostname", lambda: "PC-ANA")
    path = _write(tmp_path, _content(expires_at="2001-01-01T00:00:00Z"))

    assert winsetup.main(["check-package", "--file", str(path)]) == 2
    assert path.exists()
    assert winsetup.main(["check-package", "--file", str(path), "--delete-if-expired"]) == 2
    assert not path.exists()
    assert "expired" in capsys.readouterr().err


def test_winsetup_stage_package_writes_only_the_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("socket.gethostname", lambda: "PC-ANA")
    path = _write(tmp_path, b"\xef\xbb\xbf" + _content().replace("\n", "\r\n").encode())
    dest = tmp_path / "state" / "enrollment.token"
    dest.parent.mkdir()

    assert winsetup.main(["stage-package", "--source", str(path), "--dest", str(dest)]) == 0

    assert dest.read_text() == TOKEN
    assert TOKEN not in capsys.readouterr().out


def test_windows_installer_takes_the_package_as_a_file_only() -> None:
    text = INSTALLER.read_text(encoding="utf-8-sig")
    params = re.search(r"param\((.*?)\n\)", text, re.S)
    assert params is not None and "[string]$EnrollmentPackage" in params.group(1)
    # Validación antes de tocar nada y borrado tras enrolar o ser rechazado.
    assert text.index("'check-package'") < text.index("Install-Runtime -Plan")
    assert "'--delete-if-expired'" in text and "'stage-package'" in text
    assert "Remove-Item -LiteralPath $EnrollmentPackage -Force" in text
    for call in re.findall(r"Invoke-Winsetup[^\n]*", text):
        assert "token" not in call.lower().replace("$plan.token_file", "").replace(
            "stage-token", ""
        ).replace("check-token", "").replace("$tokenfile", ""), call


@pytest.mark.parametrize(
    ("package_arch", "machine", "ok"),
    [
        ("x64", "AMD64", True),
        ("amd64", "x86_64", True),
        ("arm64", "aarch64", True),
        ("x86_64", "x86_64", True),
        ("x64", "ARM64", False),
        ("arm64", "AMD64", False),
        ("x64", "", False),
        ("x64", "sparc", False),
    ],
)
def test_architecture_is_compared_by_family(package_arch: str, machine: str, ok: bool) -> None:
    package = parse_package(_content(architecture=package_arch))
    if ok:
        check_for_this_host(package, "windows", "PC-ANA", machine=machine)
    else:
        with pytest.raises(PackageError, match="is for"):
            check_for_this_host(package, "windows", "PC-ANA", machine=machine)


@pytest.mark.parametrize("value", ["", "mips", "x64;reboot", "../x64"])
def test_invalid_architecture_in_the_package_is_refused(value: str) -> None:
    with pytest.raises(PackageError, match="invalid architecture"):
        parse_package(_content(architecture=value))


def test_winsetup_refuses_a_package_for_another_architecture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sentra_agent.enrollment_package._platform.machine", lambda: "ARM64")
    path = _write(tmp_path, _content())
    with pytest.raises(winsetup.SetupError, match="is for x64"):
        winsetup.check_package(path, "PC-ANA")
    dest = tmp_path / "state" / "enrollment.token"
    dest.parent.mkdir()
    with pytest.raises(winsetup.SetupError):
        winsetup.stage_package(path, dest, "PC-ANA")
    assert not dest.exists() and path.exists()
