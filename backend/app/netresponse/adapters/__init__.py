"""Adaptadores perimetrales de controles de red (Fase 7G.4, docs/fase-7g-network-adapters.md).

Interfaz CERRADA: un adaptador solo sabe probar la conexión, añadir UNA dirección a la tabla
propia de Sentra, quitarla y (si su contrato lo permite) comprobar si está. No hay
operaciones genéricas, ni reglas en texto, ni rutas o métodos HTTP elegidos por el usuario.

Solo se implementa un producto cuando su API oficial documenta el contrato que se usa. Los
demás se declaran `unsupported` con el motivo: la UI nunca ofrece un adaptador que no existe.
"""

from dataclasses import dataclass
from typing import Literal, Protocol

Support = Literal["experimental", "unsupported"]


@dataclass(frozen=True)
class AdapterKind:
    kind: str
    name: str
    support: Support
    detail: str
    # Si el contrato permite leer de vuelta la tabla. Sin lectura, nada pasa a "aplicado".
    can_verify: bool


KINDS: tuple[AdapterKind, ...] = (
    AdapterKind(
        kind="opnsense",
        name="OPNsense (alias de firewall)",
        support="experimental",
        detail=(
            "Usa alias_util add/delete de la API de OPNsense sobre un alias que el"
            " administrador creó para Sentra. El formato de la lista del alias no está"
            " confirmado: Sentra no puede leerlo de vuelta y el control queda en unknown"
            " hasta que una persona lo comprueba en el firewall."
        ),
        can_verify=False,
    ),
    AdapterKind(
        kind="pfsense",
        name="pfSense",
        support="unsupported",
        detail="Sin contrato oficial verificado para editar tablas por API en 7G.",
        can_verify=False,
    ),
    AdapterKind(
        kind="dns",
        name="DNS (sinkhole / RPZ)",
        support="unsupported",
        detail="Sin adaptador DNS con contrato oficial verificado en 7G: solo plan manual.",
        can_verify=False,
    ),
)
IMPLEMENTED = frozenset(k.kind for k in KINDS if k.support != "unsupported")


def kind_info(kind: str) -> AdapterKind | None:
    return next((k for k in KINDS if k.kind == kind), None)


class AdapterError(Exception):
    """Fallo de un adaptador con código estable y mensaje sin secretos ni respuestas."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


Outcome = Literal["added", "removed", "rejected", "failed", "unknown"]


@dataclass(frozen=True)
class AdapterResult:
    outcome: Outcome
    # Código estable (done, failed, not_an_address, http_401...). Nunca el cuerpo crudo.
    code: str
    # True solo si la tabla se leyó de vuelta y confirma el cambio.
    verified: bool = False


class PerimeterAdapter(Protocol):
    kind: str

    def test(self) -> None:
        """Conexión y credencial válidas (AdapterError si no)."""

    def add(self, address: str) -> AdapterResult: ...

    def remove(self, address: str) -> AdapterResult: ...

    def contains(self, address: str) -> bool | None:
        """True/False si la tabla se pudo leer de forma fiable; None si no se puede saber."""
