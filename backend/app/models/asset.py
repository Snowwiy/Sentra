import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.discovery.device_types import ClassificationConfidence
from app.models.site import DEFAULT_SITE_SQL


class AssetStatus(enum.StrEnum):
    ONLINE = "online"
    OFFLINE = "offline"
    UNKNOWN = "unknown"


class AssetCriticality(enum.StrEnum):
    """Importancia del activo para el negocio (Fase 4I, mínimo viable).

    La fija un administrador; el Risk Engine la usa como modificador acotado del riesgo
    (app/risk/config.py). No es un inventario organizacional: propietario, función o
    entorno llegarán con Asset Context (Fase 4L).
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class MonitoringMethod(enum.StrEnum):
    """How Sentra knows about an asset (the DISCOVERED → MONITORED → MANAGED path)."""

    # Found on the network by discovery; only what is observable from the network is known.
    DISCOVERED = "discovered"
    # Monitored remotely without an agent (WinRM/WMI, SSH, SNMP). Reserved: the adapters
    # are prepared (app/agentless) but none collects yet.
    AGENTLESS = "agentless"
    # Runs the Sentra agent (MANAGED). Every asset created before hybrid monitoring.
    AGENT = "agent"


def _enum(enum_cls: type[enum.Enum], name: str) -> Enum:
    return Enum(enum_cls, name=name, values_callable=lambda members: [m.value for m in members])


class Asset(Base):
    """A host known to Sentra: through its agent, through network discovery, or both.

    Agent assets (`monitoring_method = agent`) have an `agent_id` and the host fields the
    agent reports. Discovered assets have none of those (null) and only network facts. When
    an agent is installed on a discovered host, both records converge into the agent's asset
    (services/reconciliation.py), keeping the discovery history.
    """

    __tablename__ = "assets"
    __table_args__ = (
        # Discovery and reconciliation look assets up by address.
        Index("ix_assets_primary_ip", "primary_ip"),
        Index("ix_assets_mac_address", "mac_address"),
        # Fase 5C.1: sugerencias de duplicados (misma identidad de máquina o mismo nombre).
        Index("ix_assets_machine_id_hash", "machine_id_hash"),
        Index("ix_assets_hostname_lower", text("lower(hostname)")),
        # Fase 5F: la identidad de red depende del site (misma IP privada en dos sites = dos
        # activos). Discovery y la reconciliación buscan por (site, IP); sirve también de
        # índice de la clave foránea.
        Index("ix_assets_site_ip", "site_id", "primary_ip"),
        # Corrección 6C: una etiqueta vacía no es una etiqueta (sin ella se usa el nombre
        # automático); el servicio ya la normaliza, esto es defensa en profundidad.
        CheckConstraint(
            "custom_label IS NULL OR length(btrim(custom_label)) > 0",
            name="ck_assets_custom_label_not_blank",
        ),
    )

    # Internal surrogate key; never exposed through the API.
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    public_id: Mapped[uuid.UUID] = mapped_column(Uuid, unique=True, default=uuid.uuid4)
    # Identity generated and kept by the agent itself. Null for assets without an agent.
    agent_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, unique=True)
    monitoring_method: Mapped[MonitoringMethod] = mapped_column(
        _enum(MonitoringMethod, "asset_monitoring_method"),
        default=MonitoringMethod.AGENT,
        server_default=MonitoringMethod.AGENT.value,
    )

    # Fase 5F: site al que pertenece. Por defecto (función de la base de datos) el site local,
    # así todo lo anterior a 5F y los agentes sin site explícito siguen donde estaban. Solo un
    # admin lo cambia de forma explícita y auditada (POST /assets/{id}/site): nunca se mueve
    # solo ni se fusiona con activos de otro site.
    site_id: Mapped[int] = mapped_column(
        ForeignKey("sites.id", ondelete="RESTRICT"), server_default=text(DEFAULT_SITE_SQL)
    )

    # SHA-256 of the agent's bearer token (see core/security.py). Null means the agent has no
    # valid credential and must enroll again.
    agent_token_hash: Mapped[str | None] = mapped_column(String(64))
    # When the current token was issued. Groundwork for rotation (e.g. force re-enrollment of
    # tokens older than N days); not enforced yet.
    agent_token_issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Set by an operator to cut this agent off (stolen laptop, decommissioned host). While set,
    # the agent has no valid token and re-enrollment is refused, even with the enrollment key.
    agent_token_revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Fase 7D.1 (H01): rotación con la credencial vigente. La credencial nueva queda
    # "pendiente" y la anterior sigue valiendo hasta el primer uso de la nueva (mismo patrón
    # que los sensores): si la respuesta de la rotación se pierde, el agente no se queda sin
    # identidad ni necesita una recuperación.
    agent_token_pending_hash: Mapped[str | None] = mapped_column(String(64))
    agent_token_pending_issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Cómo se emitió la credencial vigente: enrollment_token, legacy_key, recovery o rotation.
    # Inventario para retirar la clave compartida legacy (null = anterior a 7D.1).
    agent_credential_source: Mapped[str | None] = mapped_column(String(16))
    # Rotación pedida por el servidor (transporte inseguro detectado) o por un admin. El
    # heartbeat se lo indica al agente (rotate_credential) hasta que use la credencial nueva.
    agent_rotation_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    agent_rotation_reason: Mapped[str | None] = mapped_column(String(32))
    # Fase 7D.1 (H04): transporte del último heartbeat (https, http_loopback, http_remote) y
    # última vez que la credencial viajó sin cifrar por la red (inventario de migración).
    agent_transport: Mapped[str | None] = mapped_column(String(16))
    agent_transport_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    agent_insecure_transport_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Reported by the agent; null (unknown) for assets only seen on the network.
    hostname: Mapped[str | None] = mapped_column(String(255))
    os_name: Mapped[str | None] = mapped_column(String(64))
    os_version: Mapped[str | None] = mapped_column(String(128))
    architecture: Mapped[str | None] = mapped_column(String(32))
    # Validated as IPv4/IPv6 at the API boundary; 45 chars fits the longest IPv6 text form.
    primary_ip: Mapped[str] = mapped_column(String(45))
    agent_version: Mapped[str | None] = mapped_column(String(64))
    # Método de instalación informado por el agente (p. ej. "windows_service"); null si el
    # agente no lo informa (versiones anteriores, ejecución manual).
    agent_installation_method: Mapped[str | None] = mapped_column(String(32))

    # --- Network view (discovery). Null until the asset is seen by a discovery run. ---------
    # Unicast MAC (aa:bb:cc:dd:ee:ff), only known on the server's own L2 segment.
    mac_address: Mapped[str | None] = mapped_column(String(17))
    reverse_dns: Mapped[str | None] = mapped_column(String(255))
    # Fabricante de la tarjeta de red según el prefijo de la MAC (OUI, DISCOVERY_OUI_FILE).
    # Es el "network_adapter_vendor": NO tiene por qué ser el fabricante del dispositivo
    # (un adaptador Realtek en una consola), que va en device_vendor.
    vendor: Mapped[str | None] = mapped_column(String(128))
    # --- Identificación (Fase 4E, app/discovery/classify.py). Se recalcula con cada dato
    # nuevo (discovery, agente, fusión); nunca se escribe a mano. -------------------------
    # Tipo (app/discovery/device_types.DeviceType) y resumen del porqué; null = desconocido.
    device_type: Mapped[str | None] = mapped_column(String(32))
    device_type_reason: Mapped[str | None] = mapped_column(String(255))
    # Nombre resuelto por prioridad (agente > DNS inverso > mDNS > NetBIOS > UPnP >
    # fabricante+modelo) y de qué fuente salió. Null si nada lo nombra: la UI muestra un
    # texto de reserva ("Dispositivo desconocido") con la IP aparte.
    device_name: Mapped[str | None] = mapped_column(String(255))
    name_source: Mapped[str | None] = mapped_column(String(16))
    device_vendor: Mapped[str | None] = mapped_column(String(128))
    device_model: Mapped[str | None] = mapped_column(String(128))
    # SO deducido desde la red, sin versión. Solo activos sin agente: con agente manda
    # os_name/os_version.
    probable_os: Mapped[str | None] = mapped_column(String(64))
    classification_confidence: Mapped[ClassificationConfidence | None] = mapped_column(
        _enum(ClassificationConfidence, "classification_confidence")
    )
    # [{"source": "...", "value": "..."}]: por qué se concluyó lo anterior.
    classification_evidence: Mapped[list[dict[str, str]] | None] = mapped_column(JSONB)
    # Últimos datos de identidad observados en la red (mDNS, NetBIOS, SSDP/UPnP, gateway),
    # guardados en bruto para poder recalcular la identificación sin volver a escanear.
    # Corrección 6C: también la hora de cada dato (`seen_at`) y la confirmación directa del
    # DNS inverso (`reverse_dns_confirmed`).
    identity_observations: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # Corrección 6C: todos los nombres observados con procedencia y clase (agent, device,
    # dhcp, dns, generic), el elegido incluido. Lo escribe solo el motor de identificación.
    observed_names: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB)
    # --- Etiqueta personalizada (Corrección 6C) -------------------------------------------
    # Nombre visible que pone una persona ("Alexa Sala"). Independiente de device_name,
    # hostname y reverse_dns: ni el discovery, ni el agente, ni el motor de identificación la
    # escriben nunca; solo PATCH /assets/{id}/label (assets:manage, auditado).
    custom_label: Mapped[str | None] = mapped_column(String(64))
    # Concurrencia optimista de la etiqueta. Contador propio: lifecycle_version y la versión
    # del contexto cambian por otros motivos y darían 409 a una edición que no choca con nada.
    custom_label_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    custom_label_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    custom_label_updated_by: Mapped[str | None] = mapped_column(String(64))
    # --- Tipo manual (Fase 7A.4) ------------------------------------------------------------
    # Tipo que fija una persona (admin) cuando la identificación automática no acierta o no
    # llega. Manda sobre la inferencia (classify.MANUAL) sin borrar sus evidencias. Comparte
    # custom_label_version como token de concurrencia de "lo que la persona escribió".
    manual_device_type: Mapped[str | None] = mapped_column(String(32))
    manual_device_type_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    manual_device_type_by: Mapped[str | None] = mapped_column(String(64))
    # How discovery saw it: any of "icmp", "tcp", "arp".
    discovery_sources: Mapped[list[str] | None] = mapped_column(JSONB)
    # Allowed network (CIDR) of the run that last saw it.
    discovery_network: Mapped[str | None] = mapped_column(String(64))
    discovered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_network_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    network_status: Mapped[AssetStatus | None] = mapped_column(
        Enum(
            AssetStatus,
            name="asset_status",
            values_callable=lambda members: [member.value for member in members],
            create_type=False,
        )
    )
    # Consecutive complete discovery runs that did not see it (offline after N).
    network_misses: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # Set by the first port scan of the asset: later scans report changes against it.
    exposure_baseline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Fase 4I: criticidad para el Risk Engine. "medium" por defecto: un activo sin
    # clasificar no se trata ni como prescindible ni como crítico. Solo admin la cambia
    # (PATCH /assets/{id}/criticality, auditado como asset_criticality_changed).
    criticality: Mapped[AssetCriticality] = mapped_column(
        _enum(AssetCriticality, "asset_criticality"),
        default=AssetCriticality.MEDIUM,
        server_default=AssetCriticality.MEDIUM.value,
    )

    # --- Lifecycle (Fase 5C.1, docs/agent-asset-lifecycle.md) ------------------------------
    # Archivado: el activo conserva todo su historial pero no aparece por defecto ni cuenta en
    # el resumen actual. Nunca se archiva solo: lo decide un admin (o una reconciliación).
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archived_by: Mapped[str | None] = mapped_column(String(64))
    archive_reason: Mapped[str | None] = mapped_column(String(500))
    # Concurrencia optimista de archivar/restaurar/borrar/reconciliar. No sirve updated_at:
    # cambia con cada heartbeat y la UI recibiría 409 sin que nadie tocara el ciclo de vida.
    lifecycle_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # True desde que el activo tuvo agente, aunque luego lo pierda (reconciliación). Un activo
    # que fue Managed tiene historial de agente y nunca se borra físicamente desde la UI.
    ever_managed: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    # Identidad estable de la máquina derivada en el agente (HMAC-SHA256 de /etc/machine-id
    # o MachineGuid con una clave fija de Sentra): permite reconocer una reinstalación sin
    # que el identificador real salga del equipo. No es un secreto ni sirve para autenticar,
    # pero tampoco se expone en la API: solo se compara.
    machine_id_hash: Mapped[str | None] = mapped_column(String(64))
    # Estado de las fuentes de eventos informado por el agente ({"journal": "active",
    # "auditd": "unavailable", ...}) y cuándo llegó. Null: agente que no lo informa.
    event_coverage: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    event_coverage_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Fase 5D: tipos de comando de Response que el agente declara saber ejecutar (lista
    # allowlisted, ver app/response/catalog.py) y cuándo lo declaró. Null: agente anterior a
    # 5D, que no recibe acciones de agente (la UI no muestra botones que no podría ejecutar).
    agent_capabilities: Mapped[list[str] | None] = mapped_column(JSONB)
    agent_capabilities_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Fase 6E.3: estado de la telemetría avanzada del agente 0.5.0 (cola, descartes, estado
    # de cada colector) y cuándo llegó. Null: agente que no envía actividad.
    telemetry_status: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    telemetry_status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Fase 6E.7: estado del helper de aislamiento según el último heartbeat del agente 0.5.0
    # ({"helper", "state", "session_id", "expires_at", "method", "verified", "error_code"}).
    isolation_status: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    isolation_status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Fase 7G.3: estado del helper sentra-netcontrol y de sus reglas (heartbeat del agente).
    netcontrol_status: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    netcontrol_status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Last status set by agent activity. Staleness (offline) is resolved at read time.
    status: Mapped[AssetStatus] = mapped_column(
        Enum(
            AssetStatus,
            name="asset_status",
            values_callable=lambda members: [member.value for member in members],
        ),
        default=AssetStatus.UNKNOWN,
    )
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    @property
    def is_managed(self) -> bool:
        return self.agent_id is not None

    @property
    def is_archived(self) -> bool:
        return self.archived_at is not None

    @property
    def automatic_name(self) -> str:
        """Nombre sin la etiqueta personalizada: resuelto, hostname, DNS inverso o la IP."""
        return self.device_name or self.hostname or self.reverse_dns or self.primary_ip

    @property
    def display_name(self) -> str:
        """Etiqueta personalizada y, sin ella, el nombre automático (automatic_name).

        Se usa en alertas, eventos, informes y CLI, donde un identificador concreto es más
        útil que "Dispositivo desconocido"; ese texto de reserva solo lo pone la UI. Las
        consultas SQL que necesitan el mismo nombre usan display_name_expr (mismo orden).
        """
        return self.custom_label or self.automatic_name

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
