"""Contrato de entrada/salida entre pytest y PowerShell (Enrollment Fix1).

Problema que resuelve: las pruebas ejecutaban PowerShell con ``subprocess.run(text=True)``.
Python decodificaba stdout con su codificación preferida (UTF-8 en Python 3.15 por PEP 686,
o la página ANSI en versiones anteriores), mientras que PowerShell, con la salida redirigida,
escribe con ``[Console]::OutputEncoding``, que en Windows es la página OEM de la consola (850
en español de Latinoamérica). El mensaje "paquete dañado" lleva una "ñ" que en CP850 es el
byte 0xA4: el hilo lector de subprocess fallaba con UnicodeDecodeError, ``stdout`` quedaba en
None y la prueba terminaba con AttributeError en lugar de comprobar el rechazo.

Contrato:
- Python captura bytes (nunca ``text=True``), con stdout y stderr separados y timeout.
- El script envuelto por :func:`result_script` emite el resultado en UNA línea con el prefijo
  ``SENTRA_TEST_RESULT=`` y JSON en ASCII puro: cada carácter no ASCII se escapa como
  ``\\uXXXX`` dentro de PowerShell. Al ser ASCII, la línea se lee igual con CP850, CP1252 o
  UTF-8, en PowerShell 7 y en Windows PowerShell 5.1, sin depender del idioma de Windows.
- Python decodifica esa línea en ASCII ESTRICTO y la valida como JSON. Cualquier anomalía
  (sin salida, JSON roto, bytes no ASCII, código de salida distinto de 0, timeout) es un
  :class:`PowerShellRunError`, nunca un "paquete rechazado".
- El resto de stdout/stderr es solo diagnóstico: se decodifica con ``backslashreplace`` para
  mostrarlo, y nunca decide el resultado de una prueba.

No se cambia ``[Console]::OutputEncoding`` en el proceso hijo: comparte la consola del
proceso padre y SetConsoleOutputCP cambiaría la página de códigos de esa consola (la terminal
del usuario) también después de la prueba.
"""

import json
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

RESULT_MARKER = "SENTRA_TEST_RESULT="
NO_RESULT_MARKER = "SENTRA_TEST_NO_RESULT"
DEFAULT_TIMEOUT = 120.0

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]


class PowerShellRunError(AssertionError):
    """PowerShell no produjo un resultado utilizable (error de ejecución, no de contenido).

    Hereda de AssertionError para que pytest lo muestre como fallo de la prueba con su
    diagnóstico, y para que nunca se confunda con un rechazo legítimo del paquete.
    """


@dataclass(frozen=True)
class CapturedRun:
    returncode: int
    stdout: bytes
    stderr: bytes

    def diagnostics(self) -> str:
        """stdout y stderr legibles para el informe del fallo; no deciden nada."""
        out = self.stdout.decode("utf-8", "backslashreplace")
        err = self.stderr.decode("utf-8", "backslashreplace")
        return f"exit code {self.returncode}\n--- stdout ---\n{out}\n--- stderr ---\n{err}"


def capture(
    argv: Sequence[str],
    cwd: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    runner: Runner = subprocess.run,
) -> CapturedRun:
    """Ejecuta un proceso capturando bytes, con timeout y errores explícitos."""
    try:
        completed = runner(list(argv), capture_output=True, cwd=cwd, check=False, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        partial = CapturedRun(-1, _as_bytes(exc.stdout), _as_bytes(exc.stderr))
        raise PowerShellRunError(
            f"the process did not finish within {timeout:g} s\n{partial.diagnostics()}"
        ) from exc
    except OSError as exc:
        raise PowerShellRunError(f"the process could not be started: {exc}") from exc
    if completed.stdout is None or completed.stderr is None:
        raise PowerShellRunError("stdout/stderr were not captured (got None)")
    if not isinstance(completed.stdout, bytes) or not isinstance(completed.stderr, bytes):
        raise PowerShellRunError("stdout/stderr must be captured as bytes, not text")
    return CapturedRun(completed.returncode, completed.stdout, completed.stderr)


def _as_bytes(value: object) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace")
    return b""


def powershell_argv(executable: str, script: str) -> list[str]:
    # Bypass solo para este proceso de prueba (en Windows la directiva por defecto impide
    # cargar el script con "."); no cambia la directiva del equipo.
    return [
        executable,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]


def result_script(body: str) -> str:
    """Envuelve ``body`` para que su último objeto de salida se emita según el contrato.

    ``. { }`` ejecuta el cuerpo en el ámbito actual, igual que antes (las funciones del
    instalador cargadas con "." y las variables del cuerpo siguen visibles). Los saltos de
    línea del JSON solo pueden estar entre tokens (dentro de cadenas van escapados), así que
    sustituirlos por espacios no cambia su valor.
    """
    return (
        "$__sentraItems = @(. {\n"
        f"{body}\n"
        "})\n"
        "$__sentraItems = @($__sentraItems | Where-Object { $null -ne $_ })\n"
        "if ($__sentraItems.Count -eq 0) {\n"
        f"  [Console]::Error.WriteLine('{NO_RESULT_MARKER}: the script produced no output')\n"
        "  exit 3\n"
        "}\n"
        "foreach ($__sentraItem in @($__sentraItems | Select-Object -SkipLast 1)) {\n"
        "  [Console]::Out.WriteLine([string]$__sentraItem)\n"
        "}\n"
        "$__sentraJson = ([string]$__sentraItems[-1]) -replace '[\\r\\n]+', ' '\n"
        "$__sentraAscii = [regex]::Replace($__sentraJson, '[^\\x00-\\x7F]', {\n"
        "  param($m) '\\u{0:x4}' -f [int][char]$m.Value\n"
        "})\n"
        f"[Console]::Out.WriteLine('{RESULT_MARKER}' + $__sentraAscii)\n"
        "[Console]::Out.Flush()\n"
    )


def parse_result(run: CapturedRun) -> Any:
    """Devuelve el JSON de la línea de resultado o lanza PowerShellRunError."""
    if run.returncode != 0:
        raise PowerShellRunError(f"PowerShell failed (not a content verdict)\n{run.diagnostics()}")
    marker = RESULT_MARKER.encode("ascii")
    lines = [
        line.lstrip(b"\xef\xbb\xbf")
        for line in run.stdout.splitlines()
        if line.lstrip(b"\xef\xbb\xbf").startswith(marker)
    ]
    if not lines:
        raise PowerShellRunError(f"no result line in PowerShell stdout\n{run.diagnostics()}")
    if len(lines) > 1:
        raise PowerShellRunError(f"{len(lines)} result lines, expected one\n{run.diagnostics()}")
    payload = lines[0][len(marker) :].strip()
    try:
        text = payload.decode("ascii")  # estricto: nunca "ignore" ni "replace"
    except UnicodeDecodeError as exc:
        raise PowerShellRunError(
            f"the result line is not ASCII (byte 0x{payload[exc.start]:02x} at {exc.start}):"
            " the PowerShell side broke the encoding contract"
        ) from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise PowerShellRunError(f"the result line is not valid JSON: {exc}\n{text}") from exc


def integrity_verdict(result: Any) -> dict[str, Any]:
    """Valida el esquema de la respuesta de Test-PackageIntegrity en las pruebas.

    Aceptado: {"ok": true, "n": <int >= 1>}. Rechazado: {"ok": false, "error": <texto>}.
    Cualquier otra forma es un error de la prueba, no un veredicto.
    """
    if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
        raise PowerShellRunError(f"unexpected integrity result: {result!r}")
    if result["ok"]:
        n = result.get("n")
        if set(result) != {"ok", "n"} or not isinstance(n, int) or isinstance(n, bool) or n < 1:
            raise PowerShellRunError(f"unexpected integrity result: {result!r}")
    else:
        error = result.get("error")
        if set(result) != {"ok", "error"} or not isinstance(error, str) or not error.strip():
            raise PowerShellRunError(f"unexpected integrity result: {result!r}")
    return result
