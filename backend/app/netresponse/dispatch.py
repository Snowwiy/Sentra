"""Registro de ejecutores de controles de red 7G (docs/fase-7g-architecture.md).

El servicio no sabe cómo habla cada ejecutor: tras validar y pasar el control a `queued`, se
lo entrega al manejador de su `executor_kind`. Cada manejador encola su trabajo (un comando
firmado para el agente, una llamada al adaptador perimetral...) en la MISMA transacción, de
modo que un fallo del commit no deja un trabajo encolado sin su control ni al revés.

Sin manejador registrado para un ejecutor, el despacho se rechaza (fallo cerrado).
"""

from datetime import datetime
from typing import TYPE_CHECKING, Protocol

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.services.audit_service import Actor

if TYPE_CHECKING:
    from app.models.case_operations import NetworkControlRequest


class ExecutorHandler(Protocol):
    def send(
        self,
        session: Session,
        settings: Settings,
        control: "NetworkControlRequest",
        actor: Actor,
        now: datetime,
    ) -> None:
        """Encola la aplicación (o la simulación, en dry_run). Sin commit."""

    def revert(
        self,
        session: Session,
        settings: Settings,
        control: "NetworkControlRequest",
        actor: Actor,
        now: datetime,
    ) -> None:
        """Encola la retirada de la regla propia de Sentra. Sin commit."""


_HANDLERS: dict[str, ExecutorHandler] = {}


def register(executor_kind: str, handler: ExecutorHandler) -> None:
    _HANDLERS[executor_kind] = handler


def unregister(executor_kind: str) -> None:
    _HANDLERS.pop(executor_kind, None)


def handler_for(executor_kind: str | None) -> ExecutorHandler | None:
    if executor_kind is None or executor_kind == "manual":
        return None
    return _HANDLERS.get(executor_kind)
