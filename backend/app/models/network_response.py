"""Fase 7G: historial de controles de red y redes protegidas (docs/fase-7g-architecture.md).

Las solicitudes siguen en `network_control_requests` (Fase 7A.6, ampliada en 7G.1). Aquí solo:

- `NetworkControlEvent`: una fila por transición o hecho relevante (solicitud, aprobación,
  envío, verificación, error, caducidad, reversión, conciliación). Es append-only: nunca se
  edita ni se borra, así el timeline de un control es evidencia verificable aunque el control
  cambie después. También alimenta el canal `containment` del Live SOC (ids crecientes).
- `NetworkControlApproval` (7G.2): cada decisión de una persona ligada al hash material que
  vio. Se anula (nunca se borra) si el alcance cambia o el aprobador deja de ser válido.
- `NetworkAdapter` (7G.4): adaptador de un firewall perimetral de un site. La credencial se
  guarda cifrada con la clave externa NETWORK_ADAPTER_KEY_FILE y nunca sale por la API.
- `NetworkProtectedRange`: redes que ningún control puede bloquear (gateway, DNS, DHCP,
  gestión, recuperación, servidor Sentra, enlaces del agente, redes críticas). Las declara un
  admin por site o globales; se suman a las que el servidor y el ejecutor calculan solos.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

PROTECTED_KINDS = (
    "gateway",
    "dns",
    "dhcp",
    "management",
    "recovery",
    "sentra_server",
    "agent_link",
    "critical",
)


class NetworkControlEvent(Base):
    __tablename__ = "network_control_events"
    __table_args__ = (
        Index("ix_network_control_events_control", "control_id", "id"),
        Index(
            "ix_network_control_events_incident",
            "incident_id",
            postgresql_where=text("incident_id IS NOT NULL"),
        ),
        Index(
            "ix_network_control_events_actor",
            "actor_user_id",
            postgresql_where=text("actor_user_id IS NOT NULL"),
        ),
        Index(
            "ix_network_control_events_execution",
            "execution_id",
            postgresql_where=text("execution_id IS NOT NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    control_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_control_requests.id", ondelete="CASCADE")
    )
    # Copia del id público: el evento se lee y se enlaza sin otra consulta.
    control_public_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(32))
    from_state: Mapped[str | None] = mapped_column(String(16))
    to_state: Mapped[str | None] = mapped_column(String(16))
    # "system", "agent:xxxxxxxx" o el nombre del usuario (copiado: sobrevive a la cuenta).
    actor: Mapped[str] = mapped_column(String(64))
    actor_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    summary: Mapped[str] = mapped_column(String(300))
    # Referencias verificables (ejecución, regla, hash material, verificación). Nunca
    # credenciales, firmas ni claves: no existe ningún campo de origen que las tenga.
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    execution_id: Mapped[int | None] = mapped_column(
        ForeignKey("response_executions.id", ondelete="SET NULL")
    )


class NetworkProtectedRange(Base):
    __tablename__ = "network_protected_ranges"
    __table_args__ = (
        CheckConstraint(
            "kind IN (" + ", ".join(f"'{k}'" for k in PROTECTED_KINDS) + ")",
            name="ck_network_protected_ranges_kind",
        ),
        Index(
            "ix_network_protected_ranges_site",
            "site_id",
            postgresql_where=text("site_id IS NOT NULL"),
        ),
        Index(
            "ix_network_protected_ranges_creator",
            "created_by_user_id",
            postgresql_where=text("created_by_user_id IS NOT NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    public_id: Mapped[uuid.UUID] = mapped_column(Uuid, unique=True, default=uuid.uuid4)
    # NULL = protegida en todos los sites.
    site_id: Mapped[int | None] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"))
    cidr: Mapped[str] = mapped_column(String(49))
    kind: Mapped[str] = mapped_column(String(24))
    label: Mapped[str] = mapped_column(String(200))
    created_by: Mapped[str] = mapped_column(String(64))
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class NetworkControlApproval(Base):
    __tablename__ = "network_control_approvals"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('approve', 'reject')", name="ck_network_control_approvals_decision"
        ),
        Index("ix_network_control_approvals_control", "control_id", "id"),
        Index(
            "ix_network_control_approvals_approver",
            "approver_user_id",
            postgresql_where=text("approver_user_id IS NOT NULL"),
        ),
        # Una persona cuenta como UN aprobador aunque repita la petición.
        Index(
            "uq_network_control_approvals_live",
            "control_id",
            "approver_user_id",
            unique=True,
            postgresql_where=text(
                "voided_at IS NULL AND approver_user_id IS NOT NULL AND decision = 'approve'"
            ),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    control_id: Mapped[int] = mapped_column(
        ForeignKey("network_control_requests.id", ondelete="CASCADE")
    )
    approver_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    approver: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(8))
    # Lo que la persona aprobó: si el contenido material cambia, la aprobación no vale.
    material_hash: Mapped[str] = mapped_column(String(64))
    material_version: Mapped[int] = mapped_column(Integer)
    note: Mapped[str | None] = mapped_column(String(1000))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    voided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # material_changed, approver_inactive, approver_lost_permission, expired
    void_reason: Mapped[str | None] = mapped_column(String(32))


class NetworkAdapter(Base):
    __tablename__ = "network_adapters"
    __table_args__ = (
        CheckConstraint("kind IN ('opnsense')", name="ck_network_adapters_kind"),
        CheckConstraint(
            "health IN ('untested', 'healthy', 'error')", name="ck_network_adapters_health"
        ),
        Index("ix_network_adapters_site", "site_id"),
        Index(
            "ix_network_adapters_enabled_by",
            "enabled_by_user_id",
            postgresql_where=text("enabled_by_user_id IS NOT NULL"),
        ),
        Index(
            "ix_network_adapters_created_by",
            "created_by_user_id",
            postgresql_where=text("created_by_user_id IS NOT NULL"),
        ),
        # Un site tiene como mucho UN adaptador habilitado: el control no elige a ciegas.
        Index(
            "uq_network_adapters_site_enabled",
            "site_id",
            unique=True,
            postgresql_where=text("enabled"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    public_id: Mapped[uuid.UUID] = mapped_column(Uuid, unique=True, default=uuid.uuid4)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(24))
    name: Mapped[str] = mapped_column(String(128))
    # Solo https y solo hosts de NETWORK_ADAPTER_ALLOWED_HOSTS (se comprueba al guardar y en
    # cada conexión).
    base_url: Mapped[str] = mapped_column(String(512))
    # Tabla/alias que un administrador creó en el firewall SOLO para Sentra: el adaptador
    # nunca crea ni modifica reglas, solo añade y quita direcciones de esa tabla.
    table_name: Mapped[str] = mapped_column(String(64))
    # CA propia del firewall (PEM) para validar TLS sin desactivar la verificación.
    ca_pem: Mapped[str | None] = mapped_column(Text)
    # Credencial cifrada (AES-256-GCM, AAD = adaptador + site) y clave usada.
    secret_blob: Mapped[str | None] = mapped_column(Text)
    secret_key_id: Mapped[str | None] = mapped_column(String(64))
    secret_set_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    health: Mapped[str] = mapped_column(String(16), default="untested")
    health_code: Mapped[str | None] = mapped_column(String(64))
    health_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    enabled_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    enabled_by: Mapped[str | None] = mapped_column(String(64))
    enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer, default=1)
