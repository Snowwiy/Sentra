"""Fase 7G.3: ejecutor de controles de red en el equipo (helper sentra-netcontrol)

Revision ID: 0062
Revises: 0061
Create Date: 2026-11-30

Cambios (docs/fase-7g-migrations.md, docs/fase-7g-endpoint-controls.md):
- alert_rule: valor nuevo 'network_control_state' (un control del equipo no coincide con
  Sentra, desapareció antes de caducar o su reversión falló).
- assets.netcontrol_status / netcontrol_status_at: último estado del helper sentra-netcontrol
  que informó el agente (helper y reglas propias de Sentra), como `isolation_status` en 6E.

Datos: columnas nuevas vacías. No se aplica nada en ningún equipo.

DOWNGRADE: borra las dos columnas. El valor 'network_control_state' del enum alert_rule se
queda (PostgreSQL no permite quitar valores de un enum; es inocuo).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0062"
down_revision: str | None = "0061"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ADD VALUE dentro de la transacción: válido en PostgreSQL 12+ si no se usa en ella.
    op.execute("ALTER TYPE alert_rule ADD VALUE IF NOT EXISTS 'network_control_state'")
    op.add_column("assets", sa.Column("netcontrol_status", postgresql.JSONB()))
    op.add_column("assets", sa.Column("netcontrol_status_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    op.drop_column("assets", "netcontrol_status_at")
    op.drop_column("assets", "netcontrol_status")
