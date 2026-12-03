"""Máquina de estados de un control de red 7G (docs/fase-7g-approvals.md).

    draft -> pending_approval -> approved -> queued -> applying -> verifying -> applied
    applied -> reverting -> reverted

Separa la DECISIÓN humana (pending_approval, approved, rejected, cancelled, expired) del
RESULTADO técnico (queued ... applied, failed, unknown, reverting, reverted, revert_failed).
`simulated` es el final de un dry_run: el ejecutor validó todo y NO cambió nada.

Reglas que protegen de los fallos peligrosos:
- Ninguna transición salta la aprobación: `approved` solo llega desde `pending_approval`, y
  `queued` solo desde `approved` (gestionado) o desde `draft` en un dry_run.
- `applied` solo llega desde `verifying` o desde `unknown` cuando la conciliación con el
  ejecutor confirma la regla leída de vuelta. Nunca desde `queued` ni desde un resultado sin
  verificación.
- En la duda (resultado perdido, plazo vencido, ejecutor que no confirma) el estado es
  `unknown`, nunca `applied` ni `reverted`.
- Los estados finales no se reabren: un resultado tardío no cambia un control ya terminado.
"""

from app.core.exceptions import ConflictError

TRANSITIONS: dict[str, frozenset[str]] = {
    "draft": frozenset({"pending_approval", "cancelled", "queued"}),
    "pending_approval": frozenset(
        {"pending_approval", "approved", "rejected", "cancelled", "expired"}
    ),
    "approved": frozenset({"queued", "cancelled", "expired", "pending_approval"}),
    "queued": frozenset({"applying", "failed", "unknown", "cancelled"}),
    "applying": frozenset({"verifying", "failed", "unknown", "simulated"}),
    "verifying": frozenset({"applied", "failed", "unknown", "simulated"}),
    "applied": frozenset({"reverting", "unknown"}),
    "unknown": frozenset({"applied", "reverting", "reverted", "failed"}),
    "reverting": frozenset({"reverted", "revert_failed", "unknown"}),
    "revert_failed": frozenset({"reverting", "reverted", "unknown"}),
    "failed": frozenset(),
    "rejected": frozenset(),
    "cancelled": frozenset(),
    "expired": frozenset(),
    "reverted": frozenset(),
    "simulated": frozenset(),
}
TERMINAL_STATES = frozenset(state for state, nxt in TRANSITIONS.items() if not nxt)
# Estados en los que el ejecutor trabaja o puede tener una regla aplicada.
IN_FLIGHT_STATES = frozenset({"queued", "applying", "verifying", "reverting"})
# Estados desde los que se puede pedir la reversión (puede haber una regla aplicada).
REVERTIBLE_STATES = frozenset({"applied", "unknown", "revert_failed"})
# Estados que un humano todavía debe decidir.
DECISION_STATES = frozenset({"draft", "pending_approval"})

# Resumen para la columna `status` del código 7A.6 (contadores, fusión de incidentes).
_LEGACY_STATUS = {
    "draft": "draft",
    "pending_approval": "pending_approval",
    "approved": "approved",
    "queued": "approved",
    "applying": "approved",
    "verifying": "approved",
    "applied": "approved",
    "unknown": "approved",
    "reverting": "approved",
    "revert_failed": "approved",
    "rejected": "rejected",
    "cancelled": "cancelled",
    "expired": "expired",
    "failed": "closed",
    "reverted": "closed",
    "simulated": "closed",
}


class InvalidTransitionError(ConflictError):
    code = "network_control_invalid_transition"


def can_transition(current: str, target: str) -> bool:
    return target in TRANSITIONS.get(current, frozenset())


def check_transition(current: str, target: str) -> None:
    if not can_transition(current, target):
        raise InvalidTransitionError(
            f"A control in state {current} cannot move to {target}",
            details=[{"state": current, "requested": target}],
        )


def legacy_status(state: str) -> str:
    return _LEGACY_STATUS[state]
