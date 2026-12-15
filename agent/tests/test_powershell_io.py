"""Contrato de E/S con PowerShell (Enrollment Fix1), probado sin PowerShell.

Estas pruebas se ejecutan en cualquier plataforma. Usan bytes construidos a mano y procesos
reales de Python que imitan la salida de PowerShell en una consola CP850 (español de
Latinoamérica). No sustituyen a las pruebas con PowerShell real de test_windows_packaging.py.
"""

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests import powershell_io
from tests.powershell_io import CapturedRun, PowerShellRunError, parse_result

MARK = powershell_io.RESULT_MARKER.encode()
# "paquete dañado" tal como lo escribe PowerShell con la página OEM 850: "ñ" es 0xA4, el byte
# exacto del UnicodeDecodeError del informe de QA.
CP850_MESSAGE = "el archivo a.py no coincide (paquete dañado o modificado)".encode("cp850")


def run(stdout: bytes, stderr: bytes = b"", returncode: int = 0) -> CapturedRun:
    return CapturedRun(returncode, stdout, stderr)


def test_cp850_bytes_reproduce_the_original_failure() -> None:
    # Documenta la causa raíz: decodificar como UTF-8 la salida OEM falla en el byte 0xA4.
    assert b"\xa4" in CP850_MESSAGE
    with pytest.raises(UnicodeDecodeError):
        CP850_MESSAGE.decode("utf-8")


def test_ascii_escaped_result_restores_accents() -> None:
    line = MARK + b'{"ok":false,"error":"paquete da\\u00f1ado"}\r\n'
    assert parse_result(run(line)) == {"ok": False, "error": "paquete dañado"}


def test_non_utf8_diagnostics_do_not_break_the_result() -> None:
    stdout = CP850_MESSAGE + b"\r\n" + MARK + b'{"ok":true,"n":2}\r\n'
    assert parse_result(run(stdout, stderr=CP850_MESSAGE)) == {"ok": True, "n": 2}


def test_utf8_bom_before_the_result_is_tolerated() -> None:
    assert parse_result(run(b"\xef\xbb\xbf" + MARK + b'{"n":1}\n')) == {"n": 1}


def test_raw_non_ascii_in_the_result_line_is_an_error() -> None:
    # Nunca "ignore"/"replace": un byte fuera de contrato invalida el resultado.
    stdout = MARK + b'{"ok":false,"error":"' + CP850_MESSAGE + b'"}\n'
    with pytest.raises(PowerShellRunError, match=r"not ASCII .*0xa4"):
        parse_result(run(stdout))


@pytest.mark.parametrize(
    ("stdout", "message"),
    [
        (b"", "no result line"),
        (b"\r\n\r\n", "no result line"),
        (b'{"ok":true,"n":2}\n', "no result line"),  # JSON sin el prefijo del contrato
        (MARK + b'{"ok":true,\n', "not valid JSON"),
        (MARK + b"\n", "not valid JSON"),
        (MARK + b"{}\n" + MARK + b"{}\n", "2 result lines"),
    ],
)
def test_missing_or_malformed_results_are_errors(stdout: bytes, message: str) -> None:
    with pytest.raises(PowerShellRunError, match=message):
        parse_result(run(stdout))


def test_a_failed_process_is_not_a_verdict_even_with_a_result_line() -> None:
    stdout = MARK + b'{"ok":false,"error":"x"}\n'
    with pytest.raises(PowerShellRunError, match="PowerShell failed") as caught:
        parse_result(run(stdout, stderr=CP850_MESSAGE, returncode=1))
    assert "da\\xa4ado" in str(caught.value)  # diagnóstico legible, sin perder el byte


def _completed(stdout: object, stderr: object) -> Any:
    def runner(*args: Any, **kwargs: Any) -> Any:
        return subprocess.CompletedProcess([], 0, stdout, stderr)

    return runner


@pytest.mark.parametrize(
    ("stdout", "stderr", "message"),
    [
        (None, b"", "not captured"),
        (b"", None, "not captured"),
        ("texto", b"", "as bytes"),
    ],
)
def test_capture_refuses_absent_or_text_streams(
    stdout: object, stderr: object, message: str
) -> None:
    with pytest.raises(PowerShellRunError, match=message):
        powershell_io.capture(["x"], runner=_completed(stdout, stderr))


def test_capture_reports_a_simulated_timeout_with_partial_output() -> None:
    def runner(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(["pwsh"], 3, output=CP850_MESSAGE, stderr=None)

    with pytest.raises(PowerShellRunError, match="did not finish within 3 s") as caught:
        powershell_io.capture(["pwsh"], timeout=3, runner=runner)
    assert "da\\xa4ado" in str(caught.value)


# --- Procesos reales (Python imita a PowerShell) ----------------------------------------------


def _python(code: str) -> list[str]:
    return [sys.executable, "-I", "-c", code]


def test_real_process_with_cp850_output_and_ascii_result() -> None:
    code = (
        "import sys; out = sys.stdout.buffer;"
        f" out.write({CP850_MESSAGE!r} + b'\\r\\n');"
        f' out.write({MARK!r} + b\'{{"ok":false,"error":"da\\\\u00f1ado"}}\\r\\n\');'
        f" sys.stderr.buffer.write({CP850_MESSAGE!r})"
    )
    captured = powershell_io.capture(_python(code))
    assert captured.stderr == CP850_MESSAGE
    assert parse_result(captured) == {"ok": False, "error": "dañado"}


def test_real_process_with_empty_stdout() -> None:
    with pytest.raises(PowerShellRunError, match="no result line"):
        parse_result(powershell_io.capture(_python("pass")))


def test_real_process_exit_code_is_checked() -> None:
    code = f"import sys; sys.stdout.buffer.write({MARK!r} + b'{{}}\\n'); sys.exit(5)"
    with pytest.raises(PowerShellRunError, match="exit code 5"):
        parse_result(powershell_io.capture(_python(code)))


def test_real_process_timeout() -> None:
    with pytest.raises(PowerShellRunError, match="did not finish"):
        powershell_io.capture(_python("import time; time.sleep(30)"), timeout=1)


def test_missing_executable_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(PowerShellRunError, match="could not be started"):
        powershell_io.capture([str(tmp_path / "no-such-pwsh")])


# --- Esquema del veredicto de integridad --------------------------------------------------------


@pytest.mark.parametrize(
    "result",
    [{"ok": True, "n": 2}, {"ok": False, "error": "el archivo x no coincide"}],
)
def test_integrity_verdict_accepts_the_two_shapes(result: dict[str, Any]) -> None:
    assert powershell_io.integrity_verdict(result) == result


@pytest.mark.parametrize(
    "result",
    [
        None,
        [],
        "ok",
        {"ok": "false", "error": "x"},
        {"ok": True},
        {"ok": True, "n": 0},
        {"ok": True, "n": True},
        {"ok": True, "n": 2, "error": "x"},
        {"ok": False},
        {"ok": False, "error": "  "},
        {"ok": False, "error": 3},
    ],
)
def test_integrity_verdict_rejects_anything_else(result: Any) -> None:
    with pytest.raises(PowerShellRunError, match="unexpected integrity result"):
        powershell_io.integrity_verdict(result)


def test_result_script_wraps_the_body_without_changing_scope() -> None:
    script = powershell_io.result_script("ConvertTo-Json -Compress @{ a = 1 }")
    # ". { }" (ámbito actual) y no "& { }" (ámbito hijo): las funciones del instalador cargadas
    # con "." dentro del cuerpo deben seguir visibles igual que antes de Fix1.
    assert script.startswith("$__sentraItems = @(. {\n")
    assert "[^\\x00-\\x7F]" in script and powershell_io.RESULT_MARKER in script
    assert "OutputEncoding" not in script  # no se toca la página de códigos de la consola
