"""Reglas de aprobación de controles de red 7G (docs/fase-7g-approvals.md).

Una aprobación cuenta solo si se cumplen TODAS estas condiciones en el momento en que se usa
(al completar el número de aprobaciones y otra vez justo antes de despachar):

- la dio una persona distinta del solicitante (nadie se aprueba a sí mismo, en ningún modo);
- está ligada al hash material ACTUAL del control (un cambio de alcance la anula);
- la cuenta del aprobador sigue activa y su rol sigue teniendo `network_controls:approve`;
- no está anulada.

Por qué se vuelve a comprobar al despachar: entre la aprobación y la ejecución pueden pasar
minutos en los que una cuenta se desactiva o pierde el rol (p. ej. porque se sospecha que
estaba comprometida). Una aprobación de una cuenta revocada no debe aplicar nada.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.permissions import Permission, permissions_for
from app.models.case_operations import NetworkControlRequest
from app.models.network_response import NetworkControlApproval
from app.models.user import User

_RISK_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


MIN_HIGH_RISK_APPROVALS = 2


def required_approvals(risk_level: str | None, high_risk_approvals: int) -> int:
    """Aprobaciones de personas distintas del solicitante.

    Riesgo alto o crítico (bloqueos gestionados en equipo o perímetro, cuarentena de VLAN):
    `NETWORK_RESPONSE_HIGH_RISK_APPROVALS` (2 por defecto, aprobación dual). Un riesgo
    desconocido se trata como crítico: equivocarse pidiendo de más es el fallo seguro.
    """
    if _RISK_RANK.get(risk_level or "", 3) >= _RISK_RANK["high"]:
        # Decisión de Jesus (2026-12-03): nunca menos de dos administradores distintos del
        # solicitante. Sin ellas solo queda el procedimiento manual; el control no se omite.
        return max(MIN_HIGH_RISK_APPROVALS, high_risk_approvals)
    return 1


@dataclass(frozen=True)
class ApprovalCheck:
    valid: list[NetworkControlApproval]
    # (aprobación, motivo) de las que dejaron de valer.
    invalid: list[tuple[NetworkControlApproval, str]]


def live_approvals(
    session: Session, control: NetworkControlRequest
) -> list[NetworkControlApproval]:
    return list(
        session.scalars(
            select(NetworkControlApproval)
            .where(
                NetworkControlApproval.control_id == control.id,
                NetworkControlApproval.decision == "approve",
                NetworkControlApproval.voided_at.is_(None),
            )
            .order_by(NetworkControlApproval.id)
        )
    )


def check(session: Session, control: NetworkControlRequest) -> ApprovalCheck:
    rows = live_approvals(session, control)
    users = {
        u.id: u
        for u in session.scalars(
            select(User).where(
                User.id.in_({r.approver_user_id for r in rows if r.approver_user_id})
            )
        )
    }
    valid: list[NetworkControlApproval] = []
    invalid: list[tuple[NetworkControlApproval, str]] = []
    for row in rows:
        user = users.get(row.approver_user_id) if row.approver_user_id else None
        if row.material_hash != control.material_hash:
            invalid.append((row, "material_changed"))
        elif user is None or not user.is_active:
            invalid.append((row, "approver_inactive"))
        elif Permission.NETWORK_CONTROLS_APPROVE not in permissions_for(user.role):
            invalid.append((row, "approver_lost_permission"))
        elif user.id == control.requested_by_user_id:
            # Defensa en profundidad: el servicio ya lo impide al aprobar.
            invalid.append((row, "self_approval"))
        else:
            valid.append(row)
    return ApprovalCheck(valid, invalid)


def void(
    rows: Sequence[tuple[NetworkControlApproval, str]] | Sequence[NetworkControlApproval],
    now: datetime,
    reason: str | None = None,
) -> int:
    """Anula (no borra) aprobaciones: el historial de decisiones es evidencia."""
    count = 0
    for item in rows:
        row, why = item if isinstance(item, tuple) else (item, reason or "voided")
        if row.voided_at is None:
            row.voided_at = now
            row.void_reason = why[:32]
            count += 1
    return count
