"""Enrolamiento individualizado de agentes (paquete por equipo)

Revision ID: 0064
Revises: 0063
Create Date: 2026-12-08

Cambios (docs/agent-enrollment.md):
- agent_enrollment_tokens.kind: "token" (el token de siempre) o "package" (token emitido
  dentro de un paquete de enrolamiento para UN equipo concreto). Las filas existentes quedan
  como "token" y conservan su comportamiento.
- created_by / created_by_user_id: administrador que emitió el token. En un paquete es
  obligatorio y condiciona su uso: si ese administrador se desactiva o pierde
  enrollment:manage antes de que el equipo enrole, el token deja de valer.
- expected_architecture, display_name, label, server_url: alcance y metadatos del paquete
  (ninguno es secreto).
- reissued_from_id: paquete al que sustituye uno nuevo (linaje de auditoría).
- expiry_recorded_at: la caducidad de un paquete sin usar se registra una sola vez.
- CHECK use_count_range (0 <= use_count <= max_uses) para todos los tokens y CHECK
  package_scope: un paquete es de un solo uso, con plataforma, arquitectura, hostname,
  nombre y emisor, y vive como mucho 15 minutos.
- Índice parcial de paquetes pendientes para el barrido de caducidad.

Datos: solo columnas nuevas; ninguna fila cambia de estado y ningún token se regenera.
Antes del CHECK use_count_range se comprueba que ninguna fila lo incumple (el servicio nunca
ha permitido superar max_uses); si alguna lo hiciera, la migración falla en vez de alterar
datos de credenciales.

DOWNGRADE: borra las columnas. Los paquetes que sigan activos pasarían a ser tokens
ordinarios con menos restricciones (sin arquitectura ni emisor), así que el downgrade los
revoca antes para no ampliar lo que permiten.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0064"
down_revision: str | None = "0063"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "agent_enrollment_tokens"


def upgrade() -> None:
    op.add_column(TABLE, sa.Column("kind", sa.String(16), nullable=False, server_default="token"))
    op.create_check_constraint(
        "ck_agent_enrollment_tokens_kind", TABLE, "kind IN ('token', 'package')"
    )
    op.add_column(TABLE, sa.Column("created_by", sa.String(64)))
    op.add_column(
        TABLE,
        sa.Column(
            "created_by_user_id",
            sa.BigInteger(),
            sa.ForeignKey(
                "users.id",
                ondelete="SET NULL",
                name="fk_agent_enrollment_tokens_created_by_user_id_users",
            ),
        ),
    )
    op.create_index("ix_agent_enrollment_tokens_created_by_user_id", TABLE, ["created_by_user_id"])
    op.add_column(TABLE, sa.Column("expected_architecture", sa.String(16)))
    op.add_column(TABLE, sa.Column("display_name", sa.String(120)))
    op.add_column(TABLE, sa.Column("label", sa.String(64)))
    op.add_column(TABLE, sa.Column("server_url", sa.String(2048)))
    op.add_column(
        TABLE,
        sa.Column(
            "reissued_from_id",
            sa.BigInteger(),
            sa.ForeignKey(
                "agent_enrollment_tokens.id",
                ondelete="SET NULL",
                name="fk_agent_enrollment_tokens_reissued_from",
            ),
        ),
    )
    op.create_index("ix_agent_enrollment_tokens_reissued_from_id", TABLE, ["reissued_from_id"])
    op.add_column(TABLE, sa.Column("expiry_recorded_at", sa.DateTime(timezone=True)))

    bad = op.get_bind().scalar(
        sa.text(f"SELECT count(*) FROM {TABLE} WHERE use_count < 0 OR use_count > max_uses")  # noqa: S608
    )
    if bad:
        raise RuntimeError(
            f"{bad} enrollment token(s) have use_count outside 0..max_uses; review them by hand"
        )
    op.create_check_constraint(
        "ck_agent_enrollment_tokens_use_count_range",
        TABLE,
        "use_count >= 0 AND use_count <= max_uses",
    )
    # Un paquete siempre nace ligado a una persona, una plataforma, una arquitectura, un
    # hostname y un único uso, con vida máxima de 15 minutos. La base lo garantiza aunque un
    # error de código intentara saltárselo.
    op.create_check_constraint(
        "ck_agent_enrollment_tokens_package_scope",
        TABLE,
        "kind <> 'package' OR (max_uses = 1 AND expected_platform IS NOT NULL"
        " AND expected_hostname IS NOT NULL AND expected_architecture IS NOT NULL"
        " AND display_name IS NOT NULL AND created_by IS NOT NULL"
        " AND expires_at <= created_at + interval '15 minutes')",
    )
    op.create_index(
        "ix_agent_enrollment_tokens_package_pending",
        TABLE,
        ["expires_at"],
        postgresql_where=sa.text(
            "kind = 'package' AND consumed_at IS NULL AND revoked_at IS NULL"
            " AND expiry_recorded_at IS NULL"
        ),
    )


def downgrade() -> None:
    op.execute(
        f"UPDATE {TABLE} SET revoked_at = now()"  # noqa: S608
        " WHERE kind = 'package' AND revoked_at IS NULL AND use_count < max_uses"
    )
    op.drop_index("ix_agent_enrollment_tokens_package_pending", TABLE)
    op.drop_constraint("ck_agent_enrollment_tokens_package_scope", TABLE, type_="check")
    op.drop_constraint("ck_agent_enrollment_tokens_use_count_range", TABLE, type_="check")
    op.drop_column(TABLE, "expiry_recorded_at")
    op.drop_index("ix_agent_enrollment_tokens_reissued_from_id", TABLE)
    op.drop_column(TABLE, "reissued_from_id")
    op.drop_column(TABLE, "server_url")
    op.drop_column(TABLE, "label")
    op.drop_column(TABLE, "display_name")
    op.drop_column(TABLE, "expected_architecture")
    op.drop_index("ix_agent_enrollment_tokens_created_by_user_id", TABLE)
    op.drop_column(TABLE, "created_by_user_id")
    op.drop_column(TABLE, "created_by")
    op.drop_constraint("ck_agent_enrollment_tokens_kind", TABLE, type_="check")
    op.drop_column(TABLE, "kind")
