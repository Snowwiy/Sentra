"""Fase 7G.2: aprobaciones de controles de red ligadas al contenido material

Revision ID: 0061
Revises: 0060
Create Date: 2026-11-30

Cambios (docs/fase-7g-migrations.md, docs/fase-7g-approvals.md):
- `network_control_approvals`: una fila por decisión de una persona (aprobar o rechazar) con
  el hash material que vio. Una aprobación vale solo para ese hash: si el alcance cambia o el
  aprobador pierde la cuenta o el permiso, se anula (`voided_at`, `void_reason`) y no se
  borra, porque el historial de decisiones es evidencia.
- `network_control_requests.required_approvals`: aprobaciones exigidas, fijadas al pedir el
  control. Cambiar el ajuste después no rebaja lo que se exigió a un control ya pedido.
- Índice único parcial: una misma persona no puede tener dos aprobaciones vigentes del mismo
  control (doble clic, dos pestañas o una repetición no cuentan como dos aprobadores).

Datos: tabla nueva, vacía. Las solicitudes 7A.6 siguen usando sus columnas de decisión.

DOWNGRADE: elimina la tabla. Se pierde el historial de aprobaciones 7G; los eventos del
control (`network_control_events`) conservan un resumen de cada decisión.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0061"
down_revision: str | None = "0060"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "network_control_approvals"


def upgrade() -> None:
    op.add_column("network_control_requests", sa.Column("required_approvals", sa.SmallInteger()))
    op.create_table(
        TABLE,
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column(
            "control_id",
            sa.BigInteger(),
            sa.ForeignKey("network_control_requests.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "approver_user_id",
            sa.BigInteger(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
        ),
        sa.Column("approver", sa.String(64), nullable=False),
        sa.Column("decision", sa.String(8), nullable=False),
        sa.Column("material_hash", sa.String(64), nullable=False),
        sa.Column("material_version", sa.Integer(), nullable=False),
        sa.Column("note", sa.String(1000)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("voided_at", sa.DateTime(timezone=True)),
        sa.Column("void_reason", sa.String(32)),
        sa.CheckConstraint(
            "decision IN ('approve', 'reject')", name="ck_network_control_approvals_decision"
        ),
    )
    op.create_index("ix_network_control_approvals_control", TABLE, ["control_id", "id"])
    op.create_index(
        "ix_network_control_approvals_approver",
        TABLE,
        ["approver_user_id"],
        postgresql_where=sa.text("approver_user_id IS NOT NULL"),
    )
    op.create_index(
        "uq_network_control_approvals_live",
        TABLE,
        ["control_id", "approver_user_id"],
        unique=True,
        postgresql_where=sa.text(
            "voided_at IS NULL AND approver_user_id IS NOT NULL AND decision = 'approve'"
        ),
    )


def downgrade() -> None:
    op.drop_index("uq_network_control_approvals_live", table_name=TABLE)
    op.drop_index("ix_network_control_approvals_approver", table_name=TABLE)
    op.drop_index("ix_network_control_approvals_control", table_name=TABLE)
    op.drop_table(TABLE)
    op.drop_column("network_control_requests", "required_approvals")
