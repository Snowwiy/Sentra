"""Fase 7G.1: arquitectura de controles de red (catálogo cerrado, contrato v2 y evidencia)

Revision ID: 0060
Revises: 0059
Create Date: 2026-11-30

Cambios (docs/fase-7g-migrations.md):
- `network_control_requests` (Fase 7A.6) se EXTIENDE en lugar de crear un segundo motor:
  * tipos nuevos del catálogo 7G (`endpoint_block_ip`, `endpoint_block_flow`,
    `perimeter_block_ip`, `dns_block_domain`, `vlan_quarantine`, `manual_containment`);
  * `contract_version` (1 = solicitud 7A.6, 2 = solicitud 7G), `execution_mode`
    (manual, dry_run, managed) y `state`, la máquina de estados técnica completa;
  * `status` admite `draft` y `closed` (resumen de la decisión para el código 7A.6);
  * evidencia: identidad del objetivo, evaluación de direcciones protegidas, evidencia previa,
    verificación, resultado, reversión, origen (detección, anomalía NDR, evento SIEM...).
- `network_control_events`: historial append-only de cada transición (timeline verificable).
- `network_protected_ranges`: redes que ningún control puede bloquear (gateway, DNS, DHCP,
  gestión, recuperación, redes críticas), por site o globales.

Datos: las solicitudes existentes quedan con contract_version=1, execution_mode=manual y
state=status (los cinco estados 7A.6 son también estados de la máquina 7G). Nada se aplica.

DOWNGRADE: elimina las dos tablas nuevas y las columnas añadidas. Antes borra las solicitudes
7G (contract_version=2), porque sus tipos no existen en 7A.6: exportarlas antes si se necesitan
como evidencia. Las solicitudes 7A.6 se conservan intactas.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0060"
down_revision: str | None = "0059"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB = postgresql.JSONB(astext_type=sa.Text())
TABLE = "network_control_requests"

LEGACY_TYPES = (
    "block_port",
    "block_service",
    "block_address",
    "block_domain",
    "restrict_site_access",
    "prevent_upload",
)
NEW_TYPES = (
    "endpoint_block_ip",
    "endpoint_block_flow",
    "perimeter_block_ip",
    "dns_block_domain",
    "vlan_quarantine",
    "manual_containment",
)
LEGACY_STATUSES = ("pending_approval", "approved", "rejected", "cancelled", "expired")
STATUSES = (*LEGACY_STATUSES, "draft", "closed")
STATES = (
    "draft",
    "pending_approval",
    "approved",
    "queued",
    "applying",
    "verifying",
    "applied",
    "rejected",
    "cancelled",
    "expired",
    "failed",
    "unknown",
    "reverting",
    "reverted",
    "revert_failed",
    "simulated",
)
# Estados en los que un control puede estar (o llegar a estar) aplicado en un ejecutor.
ACTIVE_STATES = (
    "approved",
    "queued",
    "applying",
    "verifying",
    "applied",
    "unknown",
    "reverting",
    "revert_failed",
)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def _ts(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=True)


def _fk(name: str, table: str, ondelete: str = "SET NULL") -> sa.Column[object]:
    return sa.Column(
        name, sa.BigInteger(), sa.ForeignKey(f"{table}.id", ondelete=ondelete), nullable=True
    )


def upgrade() -> None:
    op.drop_constraint("ck_network_controls_type", TABLE, type_="check")
    op.create_check_constraint(
        "ck_network_controls_type", TABLE, _in("control_type", LEGACY_TYPES + NEW_TYPES)
    )
    op.drop_constraint("ck_network_controls_status", TABLE, type_="check")
    op.create_check_constraint("ck_network_controls_status", TABLE, _in("status", STATUSES))

    op.add_column(
        TABLE, sa.Column("contract_version", sa.SmallInteger(), nullable=False, server_default="1")
    )
    op.add_column(
        TABLE,
        sa.Column("execution_mode", sa.String(16), nullable=False, server_default="manual"),
    )
    op.add_column(TABLE, sa.Column("state", sa.String(16), nullable=True))
    # Backfill: los cinco estados 7A.6 existen con el mismo nombre en la máquina 7G.
    op.execute(f"UPDATE {TABLE} SET state = status")  # noqa: S608 (constante)
    op.alter_column(TABLE, "state", nullable=False)
    for column in (
        sa.Column("executor_kind", sa.String(24)),
        sa.Column("risk_level", sa.String(16)),
        sa.Column("duration_minutes", sa.Integer()),
        sa.Column("material_hash", sa.String(64)),
        sa.Column("material_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("source_type", sa.String(24)),
        sa.Column("source_public_id", sa.Uuid()),
        sa.Column("source_label", sa.String(255)),
        sa.Column("executor_agent_id", sa.Uuid()),
        sa.Column("target_identity", _JSONB),
        sa.Column("protection", _JSONB),
        sa.Column("evidence_before", _JSONB),
        sa.Column("verification", _JSONB),
        sa.Column("result", _JSONB),
        _ts("queued_at"),
        _ts("verified_at"),
        _ts("active_until"),
        _ts("revert_requested_at"),
        _ts("reverted_at"),
        sa.Column("reverted_by", sa.String(64)),
        _fk("reverted_by_user_id", "users"),
        sa.Column("revert_reason", sa.String(500)),
        _fk("apply_execution_id", "response_executions"),
        _fk("revert_execution_id", "response_executions"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("idempotency_key", sa.String(64)),
        sa.Column("active_key", sa.String(200)),
    ):
        op.add_column(TABLE, column)
    op.create_check_constraint(
        "ck_network_controls_mode", TABLE, _in("execution_mode", ("manual", "dry_run", "managed"))
    )
    op.create_check_constraint("ck_network_controls_state", TABLE, _in("state", STATES))
    op.create_check_constraint("ck_network_controls_contract", TABLE, "contract_version IN (1, 2)")
    # Un control 7G gestionado se registra siempre con un modo y un ejecutor explícitos.
    op.create_check_constraint(
        "ck_network_controls_v2_executor",
        TABLE,
        "contract_version = 1 OR executor_kind IS NOT NULL",
    )
    for name, column in (
        ("ix_network_controls_reverter", "reverted_by_user_id"),
        ("ix_network_controls_apply_exec", "apply_execution_id"),
        ("ix_network_controls_revert_exec", "revert_execution_id"),
    ):
        op.create_index(name, TABLE, [column], postgresql_where=sa.text(f"{column} IS NOT NULL"))
    # Bandeja SOAR y barridos: solo controles 7G vivos.
    op.create_index(
        "ix_network_controls_v2_state",
        TABLE,
        ["state", "active_until"],
        postgresql_where=sa.text("contract_version = 2"),
    )
    # Anti-duplicado: el mismo control material sobre el mismo ejecutor no puede estar vivo
    # dos veces (doble clic, dos analistas a la vez, playbook repetido).
    op.create_index(
        "uq_network_controls_active_key",
        TABLE,
        ["active_key"],
        unique=True,
        postgresql_where=sa.text(f"active_key IS NOT NULL AND {_in('state', ACTIVE_STATES)}"),
    )
    op.create_index(
        "uq_network_controls_idempotency",
        TABLE,
        ["requested_by_user_id", "idempotency_key"],
        unique=True,
        postgresql_where=sa.text("idempotency_key IS NOT NULL"),
    )

    op.create_table(
        "network_control_events",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        _fk("control_id", TABLE, "CASCADE"),
        sa.Column("control_public_id", sa.Uuid(), nullable=False),
        _fk("incident_id", "incidents"),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("from_state", sa.String(16)),
        sa.Column("to_state", sa.String(16)),
        sa.Column("actor", sa.String(64), nullable=False),
        _fk("actor_user_id", "users"),
        sa.Column("summary", sa.String(300), nullable=False),
        sa.Column("details", _JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        _fk("execution_id", "response_executions"),
    )
    op.create_index(
        "ix_network_control_events_control", "network_control_events", ["control_id", "id"]
    )
    for name, column in (
        ("ix_network_control_events_incident", "incident_id"),
        ("ix_network_control_events_actor", "actor_user_id"),
        ("ix_network_control_events_execution", "execution_id"),
    ):
        op.create_index(
            name,
            "network_control_events",
            [column],
            postgresql_where=sa.text(f"{column} IS NOT NULL"),
        )

    op.create_table(
        "network_protected_ranges",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("public_id", sa.Uuid(), nullable=False, unique=True),
        _fk("site_id", "sites", "CASCADE"),
        sa.Column("cidr", sa.String(49), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("label", sa.String(200), nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        _fk("created_by_user_id", "users"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            _in(
                "kind",
                (
                    "gateway",
                    "dns",
                    "dhcp",
                    "management",
                    "recovery",
                    "sentra_server",
                    "agent_link",
                    "critical",
                ),
            ),
            name="ck_network_protected_ranges_kind",
        ),
    )
    op.create_index(
        "ix_network_protected_ranges_site",
        "network_protected_ranges",
        ["site_id"],
        postgresql_where=sa.text("site_id IS NOT NULL"),
    )
    op.create_index(
        "ix_network_protected_ranges_creator",
        "network_protected_ranges",
        ["created_by_user_id"],
        postgresql_where=sa.text("created_by_user_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_table("network_protected_ranges")
    op.drop_table("network_control_events")
    # Las solicitudes 7G no caben en el esquema 7A.6 (tipos y estados nuevos).
    op.execute(f"DELETE FROM {TABLE} WHERE contract_version = 2")  # noqa: S608 (constante)
    for name in (
        "uq_network_controls_idempotency",
        "uq_network_controls_active_key",
        "ix_network_controls_v2_state",
        "ix_network_controls_revert_exec",
        "ix_network_controls_apply_exec",
        "ix_network_controls_reverter",
    ):
        op.drop_index(name, table_name=TABLE)
    for name in (
        "ck_network_controls_v2_executor",
        "ck_network_controls_contract",
        "ck_network_controls_state",
        "ck_network_controls_mode",
    ):
        op.drop_constraint(name, TABLE, type_="check")
    for column in (
        "active_key",
        "idempotency_key",
        "attempts",
        "revert_execution_id",
        "apply_execution_id",
        "revert_reason",
        "reverted_by_user_id",
        "reverted_by",
        "reverted_at",
        "revert_requested_at",
        "active_until",
        "verified_at",
        "queued_at",
        "result",
        "verification",
        "evidence_before",
        "protection",
        "target_identity",
        "executor_agent_id",
        "source_label",
        "source_public_id",
        "source_type",
        "material_version",
        "material_hash",
        "duration_minutes",
        "risk_level",
        "executor_kind",
        "state",
        "execution_mode",
        "contract_version",
    ):
        op.drop_column(TABLE, column)
    op.drop_constraint("ck_network_controls_status", TABLE, type_="check")
    op.create_check_constraint("ck_network_controls_status", TABLE, _in("status", LEGACY_STATUSES))
    op.drop_constraint("ck_network_controls_type", TABLE, type_="check")
    op.create_check_constraint("ck_network_controls_type", TABLE, _in("control_type", LEGACY_TYPES))
