"""Tareas de un caso y solicitudes de control de red (Fase 7A.6, docs/case-operations.md).

Las dos cuelgan de un incidente existente (4K): no hay un motor de casos paralelo.

- Una TAREA es trabajo humano delegado dentro del caso (investigar un puerto, revisar una
  vulnerabilidad, verificar una corrección...). Asignar una tarea no ejecuta nada: la
  evidencia que se adjunta puede apuntar a una ejecución del Analyst Tool Engine o del
  Response Engine, pero esas se piden por su propio flujo con su vista previa y su permiso.
- Una SOLICITUD DE CONTROL DE RED describe una restricción (puerto, servicio, dirección,
  dominio, acceso a un sitio web, subida de ficheros) que alguien propone y un admin aprueba
  o rechaza. Sentra solo la aplicaría a través de un punto de control instalado que lo
  soporte; hoy no hay ninguno, así que la aprobación queda registrada con
  `enforcement_status = no_enforcement_point` y, si alguien la aplica fuera de Sentra, se
  registra como `applied_manually` con quién y cuándo. Nada se crea ni se aprueba desde el
  motor de riesgo ni desde una clasificación.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


TASK_KINDS = (
    "investigate_port",
    "verify_service",
    "review_vulnerability",
    "analyze_evidence",
    "investigate_script",
    "review_network_activity",
    "request_policy",
    "verify_remediation",
    "prepare_block_rule",
    "document_exception",
    "other",
)
TASK_STATUSES = ("open", "in_progress", "blocked", "done", "cancelled")
# Estados en los que la tarea sigue pendiente (contadores del caso y "mis tareas").
OPEN_TASK_STATUSES = ("open", "in_progress", "blocked")


class IncidentTask(Base):
    __tablename__ = "incident_tasks"
    __table_args__ = (
        CheckConstraint(_in("kind", TASK_KINDS), name="ck_incident_tasks_kind"),
        CheckConstraint(_in("status", TASK_STATUSES), name="ck_incident_tasks_status"),
        # Una tarea terminada siempre dice qué se encontró o se hizo.
        CheckConstraint(
            "status <> 'done' OR (result IS NOT NULL AND length(result) > 0)",
            name="ck_incident_tasks_done_result",
        ),
        Index("ix_incident_tasks_incident", "incident_id", "created_at"),
        # "Mis tareas": solo las pendientes, que son las que se consultan a menudo.
        Index(
            "ix_incident_tasks_assignee_open",
            "assignee_user_id",
            "status",
            postgresql_where=text("assignee_user_id IS NOT NULL"),
        ),
        Index(
            "ix_incident_tasks_creator",
            "created_by_user_id",
            postgresql_where=text("created_by_user_id IS NOT NULL"),
        ),
        Index("ix_incident_tasks_asset", "asset_id", postgresql_where=text("asset_id IS NOT NULL")),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    public_id: Mapped[uuid.UUID] = mapped_column(Uuid, unique=True, default=uuid.uuid4)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(200))
    # Texto plano no confiable (nunca HTML), como las notas del caso.
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="open")
    # Activo sobre el que trata la tarea (opcional; debe estar vinculado al caso).
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    assignee_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    # Nombre copiado: la tarea conserva a quién se asignó aunque cambie la cuenta.
    assignee: Mapped[str | None] = mapped_column(String(64))
    assigned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_by: Mapped[str] = mapped_column(String(64))
    # Referencias validadas en el servidor: [{"type", "id", "label", "added_by", "added_at"}].
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)
    result: Mapped[str | None] = mapped_column(Text)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_by: Mapped[str | None] = mapped_column(String(64))
    version: Mapped[int] = mapped_column(Integer, default=1)


LEGACY_CONTROL_TYPES = (
    "block_port",
    "block_service",
    "block_address",
    "block_domain",
    "restrict_site_access",
    "prevent_upload",
)
# Fase 7G.1: tipos del catálogo cerrado de controles (app/netresponse/catalog.py). Solo se
# crean por la API 7G (contract_version=2); la API 7A.6 sigue aceptando solo los anteriores.
CONTROL_TYPES_7G = (
    "endpoint_block_ip",
    "endpoint_block_flow",
    "perimeter_block_ip",
    "dns_block_domain",
    "vlan_quarantine",
    "manual_containment",
)
CONTROL_TYPES = LEGACY_CONTROL_TYPES + CONTROL_TYPES_7G
LEGACY_CONTROL_STATUSES = ("pending_approval", "approved", "rejected", "cancelled", "expired")
# Fase 7G.1: `status` resume la DECISIÓN para el código 7A.6 (contadores del caso, fusión de
# incidentes). `draft` = aún no enviada a aprobación; `closed` = aprobada pero ya terminada
# técnicamente (fallida, revertida o simulada). El estado técnico completo está en `state`.
CONTROL_STATUSES = (*LEGACY_CONTROL_STATUSES, "draft", "closed")
EXECUTION_MODES = ("manual", "dry_run", "managed")
# Máquina de estados 7G (app/netresponse/states.py). La decisión humana (pending_approval,
# approved, rejected) y el resultado técnico (applied, failed, unknown...) son estados
# distintos: una aprobación nunca se presenta como una regla aplicada.
CONTROL_STATES = (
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
# Estados en los que el control puede estar (o llegar a estar) aplicado en un ejecutor.
ACTIVE_CONTROL_STATES = (
    "approved",
    "queued",
    "applying",
    "verifying",
    "applied",
    "unknown",
    "reverting",
    "revert_failed",
)
# Qué pasó con una solicitud aprobada. `not_evaluated` mientras no está aprobada.
ENFORCEMENT_STATUSES = ("not_evaluated", "no_enforcement_point", "applied_manually")
OPEN_CONTROL_STATUSES = ("pending_approval", "approved")


class NetworkControlRequest(Base):
    __tablename__ = "network_control_requests"
    __table_args__ = (
        CheckConstraint(_in("control_type", CONTROL_TYPES), name="ck_network_controls_type"),
        CheckConstraint(_in("status", CONTROL_STATUSES), name="ck_network_controls_status"),
        CheckConstraint(_in("execution_mode", EXECUTION_MODES), name="ck_network_controls_mode"),
        CheckConstraint(_in("state", CONTROL_STATES), name="ck_network_controls_state"),
        CheckConstraint("contract_version IN (1, 2)", name="ck_network_controls_contract"),
        CheckConstraint(
            "contract_version = 1 OR executor_kind IS NOT NULL",
            name="ck_network_controls_v2_executor",
        ),
        CheckConstraint(
            _in("enforcement_status", ENFORCEMENT_STATUSES),
            name="ck_network_controls_enforcement",
        ),
        CheckConstraint(
            "direction IS NULL OR direction IN ('inbound', 'outbound', 'both')",
            name="ck_network_controls_direction",
        ),
        Index("ix_network_controls_incident", "incident_id", "created_at"),
        # Bandeja de aprobación y barrido de caducidad: solo las vivas.
        Index(
            "ix_network_controls_open",
            "status",
            "expires_at",
            postgresql_where=text("status IN ('pending_approval', 'approved')"),
        ),
        Index("ix_network_controls_task", "task_id", postgresql_where=text("task_id IS NOT NULL")),
        Index(
            "ix_network_controls_asset", "asset_id", postgresql_where=text("asset_id IS NOT NULL")
        ),
        Index("ix_network_controls_site", "site_id", postgresql_where=text("site_id IS NOT NULL")),
        Index(
            "ix_network_controls_requester",
            "requested_by_user_id",
            postgresql_where=text("requested_by_user_id IS NOT NULL"),
        ),
        Index(
            "ix_network_controls_decider",
            "decided_by_user_id",
            postgresql_where=text("decided_by_user_id IS NOT NULL"),
        ),
        Index(
            "ix_network_controls_applier",
            "applied_by_user_id",
            postgresql_where=text("applied_by_user_id IS NOT NULL"),
        ),
        # Fase 7G.1.
        Index(
            "ix_network_controls_reverter",
            "reverted_by_user_id",
            postgresql_where=text("reverted_by_user_id IS NOT NULL"),
        ),
        Index(
            "ix_network_controls_apply_exec",
            "apply_execution_id",
            postgresql_where=text("apply_execution_id IS NOT NULL"),
        ),
        Index(
            "ix_network_controls_revert_exec",
            "revert_execution_id",
            postgresql_where=text("revert_execution_id IS NOT NULL"),
        ),
        Index(
            "ix_network_control_requests_adapter",
            "adapter_id",
            postgresql_where=text("adapter_id IS NOT NULL"),
        ),
        Index(
            "ix_network_controls_v2_state",
            "state",
            "active_until",
            postgresql_where=text("contract_version = 2"),
        ),
        # Anti-duplicado: el mismo control material sobre el mismo ejecutor no puede estar
        # vivo dos veces (doble clic, dos analistas a la vez, un playbook repetido).
        Index(
            "uq_network_controls_active_key",
            "active_key",
            unique=True,
            postgresql_where=text(
                "active_key IS NOT NULL AND " + _in("state", ACTIVE_CONTROL_STATES)
            ),
        ),
        Index(
            "uq_network_controls_idempotency",
            "requested_by_user_id",
            "idempotency_key",
            unique=True,
            postgresql_where=text("idempotency_key IS NOT NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    public_id: Mapped[uuid.UUID] = mapped_column(Uuid, unique=True, default=uuid.uuid4)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"))
    task_id: Mapped[int | None] = mapped_column(
        ForeignKey("incident_tasks.id", ondelete="SET NULL")
    )
    control_type: Mapped[str] = mapped_column(String(32))
    # Objetivo ya validado y normalizado según el tipo (ver schemas/case_operations.py).
    target: Mapped[dict[str, Any]] = mapped_column(JSONB)
    direction: Mapped[str | None] = mapped_column(String(8))
    # Alcance: un activo, un site o, si ambos son NULL, toda la instalación.
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    site_id: Mapped[int | None] = mapped_column(ForeignKey("sites.id", ondelete="SET NULL"))
    # Etiqueta copiada del alcance para leer el historial aunque el activo se borre.
    scope_label: Mapped[str] = mapped_column(String(255))
    justification: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(24), default="pending_approval")
    enforcement_status: Mapped[str] = mapped_column(String(24), default="not_evaluated")
    # Puntos de control evaluados al aprobar y por qué no se puede aplicar (si es el caso).
    enforcement: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    requested_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    decided_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_by: Mapped[str | None] = mapped_column(String(64))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(String(1000))
    applied_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    applied_by: Mapped[str | None] = mapped_column(String(64))
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    applied_note: Mapped[str | None] = mapped_column(String(1000))
    version: Mapped[int] = mapped_column(Integer, default=1)

    # --- Fase 7G.1 (contrato v2, docs/fase-7g-architecture.md) -------------------------------
    # 1 = solicitud 7A.6 (solo registro y aplicación manual); 2 = solicitud 7G.
    contract_version: Mapped[int] = mapped_column(SmallInteger, default=1)
    # manual: instrucciones para el operador (nunca "managed" aunque alguien la aplique);
    # dry_run: validación y vista previa en el ejecutor SIN cambios; managed: ejecutor real.
    execution_mode: Mapped[str] = mapped_column(String(16), default="manual")
    state: Mapped[str] = mapped_column(String(16), default="pending_approval")
    # endpoint_agent, perimeter_adapter, dns_adapter o manual.
    executor_kind: Mapped[str | None] = mapped_column(String(24))
    risk_level: Mapped[str | None] = mapped_column(String(16))
    # Duración pedida del control aplicado; al vencer se revierte (TTL).
    duration_minutes: Mapped[int | None] = mapped_column(Integer)
    # SHA-256 del alcance material (tipo, objetivo, sentido, ejecutor, identidad, modo,
    # duración). Las aprobaciones se ligan a él: cambiar cualquiera de esos datos las anula.
    material_hash: Mapped[str | None] = mapped_column(String(64))
    material_version: Mapped[int] = mapped_column(Integer, default=1)
    # Qué motivó la solicitud (detection, ndr_anomaly, siem_event, alert, threat_indicator).
    source_type: Mapped[str | None] = mapped_column(String(24))
    source_public_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    source_label: Mapped[str | None] = mapped_column(String(255))
    # Identidad del ejecutor fijada al crear: si el activo cambia de agente (reasignado,
    # reenrolado) la solicitud no viaja sola al equipo nuevo.
    executor_agent_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    target_identity: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # Evaluación de direcciones protegidas en el servidor (el ejecutor repite la suya).
    protection: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    evidence_before: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    verification: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    queued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Hasta cuándo puede estar aplicado (aplicación + duración); el barrido revierte después.
    active_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revert_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reverted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reverted_by: Mapped[str | None] = mapped_column(String(64))
    reverted_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    revert_reason: Mapped[str | None] = mapped_column(String(500))
    apply_execution_id: Mapped[int | None] = mapped_column(
        ForeignKey("response_executions.id", ondelete="SET NULL")
    )
    revert_execution_id: Mapped[int | None] = mapped_column(
        ForeignKey("response_executions.id", ondelete="SET NULL")
    )
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    # 7G.2: aprobaciones exigidas al pedirlo (evidencia; un ajuste posterior no las rebaja).
    required_approvals: Mapped[int | None] = mapped_column(SmallInteger)
    # 7G.4: adaptador perimetral fijado al pedirlo (forma parte de la huella material).
    adapter_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_adapters.id", ondelete="SET NULL")
    )
    idempotency_key: Mapped[str | None] = mapped_column(String(64))
    active_key: Mapped[str | None] = mapped_column(String(200))
