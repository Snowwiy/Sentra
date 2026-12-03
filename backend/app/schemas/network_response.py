"""Contratos de la API de respuesta de red (Fase 7G, contrato de control v2).

Como en los casos (4K/7A.6): el cliente envía referencias (ids públicos), el objetivo con sus
claves exactas y texto del analista; el servidor valida y deriva todo lo demás (ejecutor,
riesgo, protección, huella material). Toda mutación lleva `version` (409 si otro usuario
cambió la solicitud). Ningún campo admite un comando, una regla en texto libre ni una URL.
"""

from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import Field, model_validator

from app.incidents.network_controls import ControlTargetError
from app.netresponse import catalog
from app.schemas.common import RequestModel, ResponseModel

Version = Annotated[int, Field(ge=1, le=2_147_483_647)]
ControlType7G = Literal[
    "endpoint_block_ip",
    "endpoint_block_flow",
    "perimeter_block_ip",
    "dns_block_domain",
    "vlan_quarantine",
    "manual_containment",
]
ExecutionMode = Literal["manual", "dry_run", "managed"]
ExecutorKind = Literal["endpoint_agent", "perimeter_adapter", "dns_adapter", "manual"]
ControlState = Literal[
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
]
SourceType = Literal["detection", "alert", "ndr_anomaly", "siem_event", "threat_match"]
ProtectedKind = Literal[
    "gateway",
    "dns",
    "dhcp",
    "management",
    "recovery",
    "sentra_server",
    "agent_link",
    "critical",
]
Direction = Literal["inbound", "outbound", "both"]


class ControlSourceIn(RequestModel):
    """Qué motivó la solicitud. Solo referencia: el servidor comprueba que existe."""

    type: SourceType
    id: UUID


class ControlSpec(RequestModel):
    control_type: ControlType7G
    execution_mode: ExecutionMode = "manual"
    target: dict[str, Any]
    direction: Direction | None = None
    asset_id: UUID | None = None
    site_id: UUID | None = None
    duration_minutes: int = Field(ge=5, le=1440)
    source: ControlSourceIn | None = None

    @model_validator(mode="after")
    def _normalize(self) -> "ControlSpec":
        try:
            self.target = catalog.normalize_target(self.control_type, self.target)
            self.direction = catalog.check_direction(  # type: ignore[assignment]
                self.control_type, self.direction
            )
            catalog.check_mode(self.control_type, self.execution_mode)
        except ControlTargetError as exc:
            raise ValueError(str(exc)) from exc
        capability = catalog.get_capability(self.control_type)
        if capability.requires_asset and self.asset_id is None:
            raise ValueError(f"{self.control_type} needs asset_id")
        if capability.requires_site and self.site_id is None and self.asset_id is None:
            raise ValueError(f"{self.control_type} needs site_id (or an asset of the site)")
        return self


class ControlCreate(ControlSpec):
    justification: str = Field(min_length=10, max_length=5000)
    # False: queda en borrador (no entra en la bandeja de aprobación hasta enviarla).
    submit: bool = True
    # Una por diálogo de la UI: repetir la misma petición devuelve la misma solicitud.
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=64)


class ControlPreviewIn(ControlSpec):
    pass


class ControlUpdate(RequestModel):
    """Cambio material (solo en draft o pending_approval): anula aprobaciones previas."""

    version: Version
    target: dict[str, Any] | None = None
    direction: Direction | None = None
    duration_minutes: int | None = Field(default=None, ge=5, le=1440)
    justification: str | None = Field(default=None, min_length=10, max_length=5000)


class ControlAction(RequestModel):
    version: Version
    note: str | None = Field(default=None, max_length=1000)


class ControlDecision(RequestModel):
    """Aprobar: la persona confirma la huella material que vio (no solo la versión)."""

    version: Version
    material_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    note: str | None = Field(default=None, max_length=1000)


class ControlReject(RequestModel):
    version: Version
    note: str = Field(min_length=3, max_length=1000)


class ControlRevert(RequestModel):
    version: Version
    note: str = Field(min_length=3, max_length=500)


class ManualReport(RequestModel):
    """Informe de una medida manual aplicada o retirada fuera de Sentra (con motivo)."""

    version: Version
    outcome: Literal["applied", "removed"]
    note: str = Field(min_length=3, max_length=1000)


class ProtectedRangeCreate(RequestModel):
    cidr: str = Field(min_length=2, max_length=49)
    kind: ProtectedKind
    label: str = Field(min_length=2, max_length=200)
    site_id: UUID | None = None


# --- Respuestas --------------------------------------------------------------------------------


class ExecutorAvailability(ResponseModel):
    executor: ExecutorKind
    available: bool
    # Motivo estable cuando no lo está (network_response_disabled, no_agent, helper_absent,
    # helper_disabled, capability_missing, signing_key_missing, no_adapter, unsupported...).
    reason: str | None
    detail: str


class CapabilityRead(ResponseModel):
    id: str
    name: str
    description: str
    effect: str
    limitations: list[str]
    risk_level: str
    executors: list[str]
    modes: list[str]
    operations: list[str]
    requires_asset: bool
    requires_site: bool
    directional: bool
    unsupported_reason: str | None
    availability: list[ExecutorAvailability]


class CapabilityCatalog(ResponseModel):
    contract_version: int
    enabled: bool
    max_duration_minutes: int
    capabilities: list[CapabilityRead]


class ProtectionMatch(ResponseModel):
    cidr: str
    kind: str
    label: str
    source: str


class ProtectionRead(ResponseModel):
    checked: bool
    blocked: bool
    matches: list[ProtectionMatch]
    checked_entries: int


class ControlPreview(ResponseModel):
    control_type: str
    execution_mode: str
    executor: str
    summary: str
    risk_level: str
    allowed: bool
    blockers: list[dict[str, str]]
    warnings: list[dict[str, str]]
    protection: ProtectionRead
    executor_availability: ExecutorAvailability
    effect: str
    limitations: list[str]
    material_hash: str
    required_approvals: int


class ControlRefRead(ResponseModel):
    type: str | None
    id: UUID | None
    label: str | None


class ControlEventRead(ResponseModel):
    id: int
    occurred_at: datetime
    kind: str
    from_state: str | None
    to_state: str | None
    actor: str
    summary: str
    details: dict[str, Any]
    execution_id: UUID | None


class ControlRead(ResponseModel):
    id: UUID
    incident_id: UUID
    incident_number: int
    control_type: str
    contract_version: int
    execution_mode: str
    executor_kind: str | None
    state: str
    status: str
    summary: str
    target: dict[str, Any]
    direction: str | None
    asset_id: UUID | None
    site_id: UUID | None
    scope_label: str
    risk_level: str | None
    duration_minutes: int | None
    justification: str
    material_hash: str | None
    material_version: int
    source: ControlRefRead
    target_identity: dict[str, Any] | None
    protection: dict[str, Any] | None
    evidence_before: dict[str, Any] | None
    verification: dict[str, Any] | None
    result: dict[str, Any] | None
    requested_by: str
    created_at: datetime
    updated_at: datetime
    queued_at: datetime | None
    verified_at: datetime | None
    active_until: datetime | None
    revert_requested_at: datetime | None
    reverted_at: datetime | None
    reverted_by: str | None
    revert_reason: str | None
    attempts: int
    version: int
    # 7G.2: plazo de decisión (pending) o de despacho (approved) y aprobaciones vigentes.
    expires_at: datetime | None
    required_approvals: int
    approvals: int
    enforcement_status: str
    applied_by: str | None
    applied_at: datetime | None
    # 7G.4: adaptador perimetral fijado al pedirlo.
    adapter_id: UUID | None = None


class ApprovalRead(ResponseModel):
    approver: str
    decision: str
    material_version: int
    note: str | None
    created_at: datetime
    voided_at: datetime | None
    void_reason: str | None


class ControlDetail(ControlRead):
    events: list[ControlEventRead]
    decisions: list[ApprovalRead]


class ControlList(ResponseModel):
    items: list[ControlRead]
    total: int


class ProtectedRangeRead(ResponseModel):
    id: UUID
    cidr: str
    kind: str
    label: str
    site_id: UUID | None
    created_by: str
    created_at: datetime


class ProtectedRangeList(ResponseModel):
    items: list[ProtectedRangeRead]


# --- Fase 7G.4: adaptadores perimetrales ------------------------------------------------------

# Nombre de alias/tabla: letras, dígitos y guion bajo (formato de alias de OPNsense). Nunca
# una ruta ni nada que se interprete en la URL.
TABLE_NAME = r"^[A-Za-z][A-Za-z0-9_]{0,31}$"


class AdapterCreate(RequestModel):
    site_id: UUID
    kind: Literal["opnsense"]
    name: str = Field(min_length=1, max_length=128)
    base_url: str = Field(min_length=9, max_length=512)
    table_name: str = Field(pattern=TABLE_NAME)
    ca_pem: str | None = Field(default=None, max_length=16384)


class AdapterUpdate(RequestModel):
    version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=128)
    base_url: str | None = Field(default=None, min_length=9, max_length=512)
    table_name: str | None = Field(default=None, pattern=TABLE_NAME)
    ca_pem: str | None = Field(default=None, max_length=16384)
    clear_ca: bool = False


class AdapterCredential(RequestModel):
    version: int = Field(ge=1)
    # OPNsense: clave y secreto de API. Se cifran en el acto y nunca se devuelven.
    key: str = Field(min_length=8, max_length=256)
    secret: str = Field(min_length=8, max_length=256)


class AdapterAction(RequestModel):
    version: int = Field(ge=1)


class AdapterKindRead(ResponseModel):
    kind: str
    name: str
    support: Literal["experimental", "unsupported"]
    detail: str
    can_verify: bool


class AdapterRead(ResponseModel):
    id: UUID
    site_id: UUID
    site_name: str
    kind: str
    support: str
    name: str
    base_url: str
    table_name: str
    has_ca: bool
    # Nunca la credencial: solo si existe, con qué clave está cifrada y cuándo se cambió.
    has_credential: bool
    credential_key_id: str | None
    credential_set_at: datetime | None
    enabled: bool
    health: str
    health_code: str | None
    health_checked_at: datetime | None
    enabled_by: str | None
    enabled_at: datetime | None
    created_by: str
    created_at: datetime
    updated_at: datetime
    version: int
    live_controls: int


class AdapterList(ResponseModel):
    items: list[AdapterRead]
    kinds: list[AdapterKindRead]


# --- Fase 7G.5: propuestas SOAR de contención --------------------------------------------------

ScenarioName = Literal[
    "ioc_ip",
    "persistent_comms",
    "endpoint_compromise",
    "dns_anomaly",
    "siem_high_priority",
    "ndr_correlated",
    "unauthorized_access",
]


class ProposalRead(ResponseModel):
    proposal_id: str
    scenario: str
    title: str
    rationale: str
    control_type: str
    target: dict[str, Any]
    direction: str | None
    asset_id: UUID | None
    site_id: UUID | None
    source: ControlRefRead | None
    caveats: list[str]


class ProposalList(ResponseModel):
    scenario: str
    scenario_name: str
    items: list[ProposalRead]


class DraftsRequest(RequestModel):
    scenario: ScenarioName
    # managed: se intenta con ejecutor gestionado y, si no hay ninguno disponible, se deja
    # como plan manual. Nunca se envía a aprobación ni se aplica desde aquí.
    execution_mode: Literal["manual", "managed"] = "manual"
    duration_minutes: int = Field(default=60, ge=5, le=1440)
    # Subconjunto de propuestas elegido en la consola (vacío = todas).
    proposal_ids: list[str] = Field(default_factory=list, max_length=20)


class DraftOutcome(ResponseModel):
    proposal_id: str
    control_id: UUID | None
    execution_mode: str | None
    skipped: str | None


class DraftsResult(ResponseModel):
    scenario: str
    created: int
    items: list[DraftOutcome]
