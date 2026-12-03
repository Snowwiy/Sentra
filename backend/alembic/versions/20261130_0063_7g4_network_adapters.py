"""Fase 7G.4: adaptadores de controles perimetrales

Revision ID: 0063
Revises: 0062
Create Date: 2026-11-30

Cambios (docs/fase-7g-migrations.md, docs/fase-7g-network-adapters.md):
- network_adapters: un adaptador perimetral por fila, siempre ligado a un site. Guarda la URL
  (solo https, comprobada contra NETWORK_ADAPTER_ALLOWED_HOSTS), la tabla/alias propio de
  Sentra, la CA opcional y la credencial CIFRADA con la clave externa
  NETWORK_ADAPTER_KEY_FILE (AES-256-GCM, como los perfiles SNMP). Nunca en claro.
- Como mucho un adaptador habilitado por site (índice único parcial).
- network_control_requests.adapter_id: adaptador fijado al pedir el control (forma parte de
  la huella material: cambiarlo anula las aprobaciones).

Datos: tabla vacía y columna NULL. Ningún adaptador nace habilitado y nada se conecta a un
firewall al migrar.

DOWNGRADE: borra la columna y la tabla (se pierden los adaptadores y sus credenciales
cifradas; los controles perimetrales quedan sin adaptador y su historial se conserva).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0063"
down_revision: str | None = "0062"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "network_adapters",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("public_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column(
            "site_id",
            sa.BigInteger(),
            sa.ForeignKey("sites.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("base_url", sa.String(512), nullable=False),
        sa.Column("table_name", sa.String(64), nullable=False),
        sa.Column("ca_pem", sa.Text()),
        sa.Column("secret_blob", sa.Text()),
        sa.Column("secret_key_id", sa.String(64)),
        sa.Column("secret_set_at", sa.DateTime(timezone=True)),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("health", sa.String(16), nullable=False, server_default="untested"),
        sa.Column("health_code", sa.String(64)),
        sa.Column("health_checked_at", sa.DateTime(timezone=True)),
        sa.Column(
            "enabled_by_user_id",
            sa.BigInteger(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
        ),
        sa.Column("enabled_by", sa.String(64)),
        sa.Column("enabled_at", sa.DateTime(timezone=True)),
        sa.Column(
            "created_by_user_id",
            sa.BigInteger(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
        ),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.CheckConstraint("kind IN ('opnsense')", name="ck_network_adapters_kind"),
        sa.CheckConstraint(
            "health IN ('untested', 'healthy', 'error')", name="ck_network_adapters_health"
        ),
    )
    op.create_index("ix_network_adapters_site", "network_adapters", ["site_id"])
    op.create_index(
        "ix_network_adapters_enabled_by",
        "network_adapters",
        ["enabled_by_user_id"],
        postgresql_where=sa.text("enabled_by_user_id IS NOT NULL"),
    )
    op.create_index(
        "ix_network_adapters_created_by",
        "network_adapters",
        ["created_by_user_id"],
        postgresql_where=sa.text("created_by_user_id IS NOT NULL"),
    )
    op.create_index(
        "uq_network_adapters_site_enabled",
        "network_adapters",
        ["site_id"],
        unique=True,
        postgresql_where=sa.text("enabled"),
    )
    op.add_column(
        "network_control_requests",
        sa.Column(
            "adapter_id",
            sa.BigInteger(),
            sa.ForeignKey("network_adapters.id", ondelete="SET NULL"),
        ),
    )
    op.create_index(
        "ix_network_control_requests_adapter",
        "network_control_requests",
        ["adapter_id"],
        postgresql_where=sa.text("adapter_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_network_control_requests_adapter", table_name="network_control_requests")
    op.drop_column("network_control_requests", "adapter_id")
    op.drop_table("network_adapters")
