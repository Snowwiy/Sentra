"""Catálogo cerrado de acciones de Response (Fase 5D).

Es una allowlist en código: una acción existe solo si está en ACTIONS, con su modelo de
parámetros (extra=forbid) y su handler ya implementado. No hay forma de registrar acciones
desde la API ni de pasar un comando, script, ruta de ejecutable o plantilla: ningún modelo
de parámetros tiene un campo así (test_response.py lo comprueba sobre todo el catálogo). La
única ruta que existe es la de `forensic_file_metadata` (Fase 6E.6): lee metadatos de un
fichero, nunca lo ejecuta ni lo devuelve, y el agente la valida contra su lista local.

Fase 6E: acciones forenses de solo lectura (siempre dentro de una investigación) y
`isolate_host`/`release_isolation`, que solo salen del flujo de aislamiento con su sesión
(services/isolation_service.py). Las de mayor riesgo que siguen sin existir (matar procesos,
bloquear direcciones) están listadas como `not_implemented`, sin handler: el motor las rechaza
siempre (nunca hay un stub que pueda ejecutarse).
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator

from app.core.permissions import ROLE_PERMISSIONS, Permission, Role
from app.core.platforms import is_macos
from app.models.incident import IncidentLevel
from app.response import handlers
from app.schemas.common import RequestModel

RiskLevel = Literal["low", "medium", "high", "critical"]
RISK_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}
Scope = Literal["server", "agent"]
TargetType = Literal["asset", "incident"]
Availability = Literal["available", "not_implemented"]
Platform = Literal["windows", "linux", "macos"]

# Tipos de comando que un agente puede declarar como capacidad (y los únicos que el servidor
# encola). El agente tiene su propia allowlist idéntica y rechaza cualquier otro tipo.
AGENT_COMMAND_TYPES = frozenset(
    {
        "collect_inventory",
        "collect_processes",
        "collect_events",
        "collect_telemetry",
        "collect_diagnostics",
        # Fase 6E.6: recogida forense de solo lectura.
        "forensic_processes",
        "forensic_connections",
        "forensic_services",
        "forensic_scheduled_tasks",
        "forensic_persistence",
        "forensic_sessions",
        "forensic_network_config",
        "forensic_firewall_state",
        "forensic_file_metadata",
        # Fase 6E.7: aislamiento (solo si el helper local está instalado, habilitado y sano).
        "isolate_host",
        "release_isolation",
        # Fase 7G.3: controles de red del equipo (sobre firmado para el helper sentra-netcontrol).
        "netcontrol_apply",
        "netcontrol_revert",
    }
)
FORENSIC_ACTIONS = frozenset(t for t in AGENT_COMMAND_TYPES if t.startswith("forensic_"))


class NoParams(RequestModel):
    """Acción sin parámetros: cualquier campo enviado se rechaza (422)."""


class LookbackParams(RequestModel):
    # Ventana hacia atrás, acotada para que una petición no recorra meses de señales.
    hours: int = Field(default=24, ge=1, le=168)


class OpenIncidentParams(RequestModel):
    # Texto plano acotado (la UI lo muestra escapado, nunca como HTML).
    title: str | None = Field(default=None, min_length=3, max_length=200)
    severity: IncidentLevel = IncidentLevel.MEDIUM
    priority: IncidentLevel = IncidentLevel.MEDIUM


class IncidentNoteParams(RequestModel):
    body: str = Field(min_length=1, max_length=4000)


class ArchiveParams(RequestModel):
    reason: str = Field(min_length=3, max_length=500)


class FileMetadataParams(RequestModel):
    """Ruta absoluta local de UN fichero. Solo forma: el agente la valida otra vez contra
    `forensics.allowed_roots` de su configuración local, que el servidor no puede ampliar."""

    path: str = Field(min_length=2, max_length=1024)
    hash: bool = False

    @field_validator("path")
    @classmethod
    def _local_absolute(cls, value: str) -> str:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("path contains control characters")
        if value.startswith(("\\\\", "//")):
            raise ValueError("network paths are not allowed")
        windows = len(value) > 2 and value[0].isalpha() and value[1] == ":" and value[2] in "\\/"
        if not windows and not value.startswith("/"):
            raise ValueError("path must be absolute")
        if ":" in value[2:]:
            raise ValueError("alternate data streams are not allowed")
        if ".." in value.replace("\\", "/").split("/"):
            raise ValueError("path must not contain '..'")
        return value


class IsolateParams(RequestModel):
    # Los fija el servicio de aislamiento, nunca el operador: el helper local calcula qué se
    # permite y nunca usa direcciones que vengan del servidor.
    session_id: UUID
    expires_at: AwareDatetime


class ReleaseParams(RequestModel):
    session_id: UUID


class PrepareContainmentParams(RequestModel):
    """Fase 7G.5: escenario fijo del playbook (sin variables ni plantillas)."""

    scenario: Literal[
        "ioc_ip",
        "persistent_comms",
        "endpoint_compromise",
        "dns_anomaly",
        "siem_high_priority",
        "ndr_correlated",
        "unauthorized_access",
    ]
    execution_mode: Literal["manual", "managed"] = "manual"
    duration_minutes: int = Field(default=60, ge=5, le=1440)


class NetControlParams(RequestModel):
    """Los fija el ejecutor 7G (app/netresponse/endpoint.py), nunca un operador.

    El sobre ya está firmado: el agente lo pasa tal cual y el helper lo valida (firma,
    claves exactas, caducidad, anti-replay, política local). Aquí solo se acota su tamaño.
    """

    envelope: dict[str, Any] = Field(max_length=24)
    signature: str = Field(min_length=40, max_length=64, pattern=r"^[A-Za-z0-9+/=]+$")


@dataclass(frozen=True)
class ActionDefinition:
    id: str
    name: str
    description: str
    category: str
    scope: Scope
    target_type: TargetType
    risk_level: RiskLevel
    # Permisos de dominio además de response:execute (y response:manage si es MEDIUM+).
    permissions: tuple[Permission, ...]
    expected_effect: str
    params_model: type[RequestModel] = NoParams
    destructive: bool = False
    requires_confirmation: bool = False
    # Agente: tipo de comando (= capacidad exigida) y plataformas soportadas.
    agent_command: str | None = None
    supported_platforms: frozenset[str] = field(default_factory=frozenset)
    # Plazo total de la ejecución (servidor: tope; agente: lease de cada entrega).
    timeout_seconds: int = 60
    # Entregas máximas de un comando (1 = sin reintento). Solo >1 si es idempotente.
    max_deliveries: int = 1
    idempotent: bool = True
    # Permitida sobre activos archivados (solo lecturas de evidencia).
    allow_archived: bool = False
    availability: Availability = "available"
    handler: Callable[[handlers.ActionContext], handlers.ActionResult] | None = None
    # Comprobación previa específica de la acción (mismos bloqueos en preview y ejecución).
    precheck: Callable[[handlers.ActionContext], list[handlers.Issue]] | None = None

    @property
    def requires_agent(self) -> bool:
        return self.scope == "agent"

    @property
    def required_permissions(self) -> frozenset[Permission]:
        """Todo lo que exige ejecutarla. MEDIUM o más: además response:manage (admin)."""
        needed = {Permission.RESPONSE_EXECUTE, *self.permissions}
        if RISK_RANK[self.risk_level] >= RISK_RANK["medium"]:
            needed.add(Permission.RESPONSE_MANAGE)
        return frozenset(needed)

    @property
    def required_role(self) -> str:
        return minimum_role(self.required_permissions)

    @property
    def available(self) -> bool:
        return self.availability == "available" and self.handler is not None


def minimum_role(needed: frozenset[Permission]) -> str:
    """Rol de menor privilegio que tiene todos esos permisos (informativo para la UI)."""
    for role in (Role.VIEWER, Role.ANALYST, Role.ADMIN):
        if needed <= ROLE_PERMISSIONS[role]:
            return role.value
    return Role.ADMIN.value


_AGENT_PLATFORMS = frozenset({"windows", "linux", "macos"})
_READ = Permission.MONITORING_READ


def _agent_action(
    action_id: str, name: str, description: str, effect: str, timeout: int = 300
) -> ActionDefinition:
    # Recolección de solo lectura en el endpoint: idempotente, así que se puede reentregar
    # una vez si el agente no devolvió resultado dentro del lease (reinicio, corte de red).
    return ActionDefinition(
        id=action_id,
        name=name,
        description=description,
        category="collection",
        scope="agent",
        target_type="asset",
        risk_level="low",
        permissions=(_READ,),
        expected_effect=effect,
        agent_command=action_id,
        supported_platforms=_AGENT_PLATFORMS,
        timeout_seconds=timeout,
        max_deliveries=2,
        handler=handlers.agent_dispatch,
    )


def _forensic_action(
    action_id: str, name: str, description: str, effect: str, *, platforms: frozenset[str]
) -> ActionDefinition:
    # Solo lectura y sin parámetros: se puede reentregar una vez. La evidencia se guarda
    # como artefacto de la investigación (services/forensics_service.py), no en el resultado.
    return ActionDefinition(
        id=action_id,
        name=name,
        description=description,
        category="forensic",
        scope="agent",
        target_type="asset",
        risk_level="low",
        permissions=(_READ, Permission.FORENSICS_ACQUIRE),
        expected_effect=effect,
        agent_command=action_id,
        supported_platforms=platforms,
        timeout_seconds=300,
        max_deliveries=2,
        allow_archived=False,
        handler=handlers.agent_dispatch,
        precheck=handlers.check_investigation,
    )


_POSIX_WINDOWS = frozenset({"windows", "linux"})
_FORENSIC = (
    ("forensic_processes", "Procesos (forense)", "Lista completa de procesos con padre,"
     " usuario, ruta, línea de comando redactada y hash si está disponible.", _AGENT_PLATFORMS),
    ("forensic_connections", "Conexiones (forense)", "Conexiones TCP/UDP y puertos en escucha"
     " con el proceso propietario.", _AGENT_PLATFORMS),
    ("forensic_services", "Servicios (forense)", "Servicios del sistema con tipo de inicio,"
     " estado, cuenta y ejecutable.", _AGENT_PLATFORMS),
    ("forensic_scheduled_tasks", "Tareas programadas (forense)", "Tareas programadas y"
     " entradas de cron/timers con su acción.", _POSIX_WINDOWS),
    ("forensic_persistence", "Persistencia (forense)", "Claves Run, carpetas de inicio,"
     " unidades systemd, cron y LaunchAgents/LaunchDaemons.", _AGENT_PLATFORMS),
    ("forensic_sessions", "Sesiones (forense)", "Sesiones de usuario abiertas en el equipo.",
     _AGENT_PLATFORMS),
    ("forensic_network_config", "Configuración de red (forense)", "Interfaces, direcciones,"
     " rutas, DNS y estadísticas de red.", _AGENT_PLATFORMS),
    ("forensic_firewall_state", "Estado del firewall (forense)", "Perfiles y estado del"
     " firewall local (sin cambiar nada).", _AGENT_PLATFORMS),
)  # fmt: skip

ACTIONS: dict[str, ActionDefinition] = {
    action.id: action
    for action in (
        # --- Agente: recolección de solo lectura ------------------------------------------------
        _agent_action(
            "collect_inventory",
            "Recolectar inventario",
            "Pide al agente un inventario completo ahora: interfaces, conexiones y puertos en"
            " escucha, servicios, software, cuentas y red.",
            "El agente envía un inventario nuevo por el canal normal de inventario.",
        ),
        _agent_action(
            "collect_processes",
            "Recolectar procesos",
            "Pide al agente una instantánea de procesos ahora.",
            "El agente envía una instantánea de procesos por el canal normal.",
        ),
        _agent_action(
            "collect_events",
            "Recolectar eventos",
            "Pide al agente que envíe ya los eventos pendientes de su fuente (Visor de eventos"
            " en Windows, journal en Linux, Unified Logging en macOS).",
            "El agente envía los eventos pendientes por el canal normal de eventos.",
        ),
        _agent_action(
            "collect_telemetry",
            "Recolectar telemetría",
            "Pide al agente una muestra de CPU, RAM, disco y uptime ahora.",
            "El agente envía una muestra de telemetría.",
        ),
        _agent_action(
            "collect_diagnostics",
            "Diagnóstico del agente",
            "Pide al agente su estado: versión, plataforma, intervalos, buffer y cobertura de"
            " eventos. Nunca incluye tokens, claves ni rutas de credenciales.",
            "El agente devuelve un diagnóstico estructurado; no cambia nada en el equipo.",
            timeout=120,
        ),
        # --- Agente: recogida forense (Fase 6E.6) ----------------------------------------------
        *(
            _forensic_action(
                action_id,
                name,
                description,
                "Solo lectura: el agente devuelve un artefacto con SHA-256 que se guarda en la"
                " investigación.",
                platforms=platforms,
            )
            for action_id, name, description, platforms in _FORENSIC
        ),
        ActionDefinition(
            id="forensic_file_metadata",
            name="Metadatos de fichero (forense)",
            description="Tamaño, fechas, propietario, firma y (opcional) SHA-256 de UN fichero"
            " dentro de las rutas permitidas en la configuración local del agente. Nunca"
            " devuelve el contenido del fichero.",
            category="forensic",
            scope="agent",
            target_type="asset",
            risk_level="medium",
            permissions=(_READ, Permission.FORENSICS_ACQUIRE),
            params_model=FileMetadataParams,
            requires_confirmation=True,
            expected_effect="Solo lectura de metadatos; el agente rechaza rutas fuera de su"
            " lista local de rutas permitidas.",
            agent_command="forensic_file_metadata",
            supported_platforms=_AGENT_PLATFORMS,
            timeout_seconds=300,
            max_deliveries=2,
            handler=handlers.agent_dispatch,
            precheck=handlers.check_file_path,
        ),
        # --- Servidor: reevaluaciones y lecturas ------------------------------------------------
        ActionDefinition(
            id="recalculate_risk",
            name="Recalcular riesgo",
            description="Recalcula ya el riesgo del activo con los datos actuales.",
            category="analysis",
            scope="server",
            target_type="asset",
            risk_level="low",
            permissions=(_READ,),
            expected_effect="Se recalcula la puntuación de riesgo del activo (puede cambiar su"
            " nivel y abrir o cerrar la alerta de riesgo según las reglas existentes).",
            handler=handlers.recalculate_risk,
        ),
        ActionDefinition(
            id="reevaluate_detections",
            name="Reevaluar detecciones",
            description="Vuelve a poner en cola las señales recientes del activo para el motor"
            " de detección (idempotente: lo ya detectado no se duplica).",
            category="analysis",
            scope="server",
            target_type="asset",
            risk_level="low",
            permissions=(_READ, Permission.DETECTIONS_MANAGE),
            params_model=LookbackParams,
            expected_effect="Las señales de la ventana indicada se reevalúan en la próxima"
            " vuelta del motor de detección.",
            handler=handlers.reevaluate_detections,
        ),
        ActionDefinition(
            id="refresh_threat_context",
            name="Refrescar contexto de amenazas",
            description="Encola la repriorización de las vulnerabilidades del activo con la"
            " inteligencia KEV/EPSS ya importada (no descarga nada).",
            category="analysis",
            scope="server",
            target_type="asset",
            risk_level="low",
            permissions=(_READ, Permission.VULNERABILITIES_READ, Permission.THREAT_INTEL_READ),
            expected_effect="La prioridad de sus findings se recalcula en la próxima vuelta del"
            " motor de vulnerabilidades.",
            handler=handlers.refresh_threat_context,
        ),
        ActionDefinition(
            id="reevaluate_vulnerabilities",
            name="Reevaluar vulnerabilidades",
            description="Evalúa ya las vulnerabilidades del activo contra el catálogo local."
            " Igual que la reevaluación existente, es solo para admin.",
            category="analysis",
            scope="server",
            target_type="asset",
            risk_level="low",
            permissions=(_READ, Permission.VULNERABILITIES_ADMIN),
            expected_effect="Se crean, actualizan o resuelven findings según el inventario y el"
            " catálogo actuales.",
            timeout_seconds=120,
            handler=handlers.reevaluate_vulnerabilities,
        ),
        ActionDefinition(
            id="start_discovery",
            name="Escanear la IP del activo",
            description="Lanza un discovery de la IP principal del activo (un solo host),"
            " siempre dentro de la allowlist de redes del servidor.",
            category="analysis",
            scope="server",
            target_type="asset",
            risk_level="low",
            permissions=(_READ, Permission.DISCOVERY_RUN),
            expected_effect="Se encola un discovery de un host; sondea la red desde el servidor"
            " (ICMP/TCP) igual que un discovery manual.",
            idempotent=False,
            precheck=handlers.check_discovery,
            handler=handlers.start_discovery,
        ),
        ActionDefinition(
            id="collect_timeline",
            name="Construir timeline",
            description="Reúne en orden cronológico detecciones, alertas, cambios y eventos"
            " relevantes del activo en la ventana indicada (solo lectura).",
            category="evidence",
            scope="server",
            target_type="asset",
            risk_level="low",
            permissions=(_READ,),
            params_model=LookbackParams,
            expected_effect="Solo lectura: el resultado queda guardado como evidencia de la"
            " ejecución.",
            allow_archived=True,
            handler=handlers.collect_timeline,
        ),
        ActionDefinition(
            id="collect_ndr_context",
            name="Contexto de red (NDR)",
            description="Anomalías NDR del activo, resumen de sus flujos con los interlocutores"
            " de más volumen y nombres DNS/SNI consultados en la ventana (solo lectura).",
            category="evidence",
            scope="server",
            target_type="asset",
            risk_level="low",
            # Flujos y nombres consultados son evidencia NDR: mismo permiso que su pestaña.
            permissions=(_READ, Permission.NDR_READ, Permission.NDR_EVIDENCE),
            params_model=LookbackParams,
            expected_effect="Solo lectura: el resultado queda guardado como evidencia de la"
            " ejecución.",
            allow_archived=True,
            handler=handlers.collect_ndr_context,
        ),
        ActionDefinition(
            id="collect_response_bundle",
            name="Resumen de respuesta",
            description="Resumen de evidencia del activo: estado, agente, riesgo, detecciones,"
            " alertas, vulnerabilidades, amenazas e incidentes abiertos (solo lectura).",
            category="evidence",
            scope="server",
            target_type="asset",
            risk_level="low",
            permissions=(_READ,),
            expected_effect="Solo lectura: el resumen queda guardado como evidencia.",
            allow_archived=True,
            handler=handlers.collect_response_bundle,
        ),
        # --- Servidor: mutaciones internas controladas (MEDIUM, admin + confirmación) -----------
        ActionDefinition(
            id="open_incident",
            name="Abrir incidente",
            description="Abre un incidente con el activo (o desde la detección de contexto)."
            " Si la detección ya está en un caso activo, devuelve ese caso.",
            category="case",
            scope="server",
            target_type="asset",
            risk_level="medium",
            permissions=(_READ, Permission.INCIDENTS_MANAGE),
            params_model=OpenIncidentParams,
            requires_confirmation=True,
            expected_effect="Se crea un incidente (o se reutiliza el activo existente de esa"
            " detección); queda en la auditoría y en el timeline del caso.",
            idempotent=False,
            handler=handlers.open_incident,
        ),
        ActionDefinition(
            id="add_incident_note",
            name="Añadir nota al incidente",
            description="Añade una nota de texto plano al incidente (append-only).",
            category="case",
            scope="server",
            target_type="incident",
            risk_level="medium",
            permissions=(Permission.INCIDENTS_READ, Permission.INCIDENTS_MANAGE),
            params_model=IncidentNoteParams,
            requires_confirmation=True,
            expected_effect="Se añade una nota al caso; las notas no se editan ni se borran.",
            idempotent=False,
            precheck=handlers.check_incident_open,
            handler=handlers.add_incident_note,
        ),
        ActionDefinition(
            id="archive_asset",
            name="Archivar activo",
            description="Archiva el activo con la misma política del ciclo de vida (5C.1):"
            " exige que su agente no tenga credencial activa. Reversible con Restaurar.",
            category="lifecycle",
            scope="server",
            target_type="asset",
            risk_level="medium",
            permissions=(_READ, Permission.ASSETS_MANAGE),
            params_model=ArchiveParams,
            requires_confirmation=True,
            expected_effect="El activo deja de verse por defecto y de contar en el resumen;"
            " conserva todo su historial. Las acciones de agente pendientes se cancelan.",
            idempotent=False,
            precheck=handlers.check_archivable,
            handler=handlers.archive_asset,
        ),
        # --- Futuras: visibles, nunca ejecutables en 5D -----------------------------------------
        # --- Aislamiento (Fase 6E.7): solo desde el flujo de aislamiento ------------------------
        ActionDefinition(
            id="isolate_host",
            name="Aislar equipo de la red",
            description="Bloquea el tráfico del equipo salvo el servidor Sentra y lo esencial"
            " (calculado por el helper local), con caducidad y reversión local. Solo desde el"
            " flujo de aislamiento: confirmación con el nombre del equipo y duración máxima.",
            category="containment",
            scope="agent",
            target_type="asset",
            risk_level="critical",
            permissions=(Permission.CONTAINMENT_ISOLATE,),
            params_model=IsolateParams,
            expected_effect="El helper de aislamiento aplica reglas propias de firewall y las"
            " verifica; se revierten solas al caducar aunque el servidor no responda.",
            agent_command="isolate_host",
            supported_platforms=_POSIX_WINDOWS,
            destructive=True,
            requires_confirmation=True,
            timeout_seconds=120,
            idempotent=False,
            handler=handlers.agent_dispatch,
            precheck=handlers.check_isolation_session,
        ),
        ActionDefinition(
            id="release_isolation",
            name="Levantar aislamiento",
            description="Pide al helper local que borre sus reglas de aislamiento y lo"
            " verifique. Solo desde el flujo de aislamiento.",
            category="containment",
            scope="agent",
            target_type="asset",
            risk_level="high",
            permissions=(Permission.CONTAINMENT_RELEASE,),
            params_model=ReleaseParams,
            expected_effect="El equipo recupera la red; las reglas del usuario no se tocan.",
            agent_command="release_isolation",
            supported_platforms=_POSIX_WINDOWS,
            requires_confirmation=True,
            timeout_seconds=120,
            # Repetir una liberación es inocuo: el helper responde restored si no hay reglas.
            max_deliveries=2,
            handler=handlers.agent_dispatch,
            precheck=handlers.check_isolation_session,
        ),
        # --- Fase 7G.5: SOAR de contención (solo borradores) ------------------------------------
        ActionDefinition(
            id="prepare_network_containment",
            name="Preparar contención de red",
            description="Convierte la evidencia del caso en BORRADORES de controles de red"
            " (escenario fijo del playbook). No envía a aprobación ni aplica nada.",
            # "case" y no "containment": solo crea borradores en el caso (los pasos de
            # contención real están prohibidos en los playbooks).
            category="case",
            scope="server",
            target_type="asset",
            risk_level="low",
            permissions=(_READ, Permission.NETWORK_CONTROLS_REQUEST),
            params_model=PrepareContainmentParams,
            expected_effect="Borradores en el caso para que una persona los revise, los envíe"
            " y otras dos los aprueben. Ningún cambio en la red.",
            handler=handlers.prepare_network_containment,
            precheck=handlers.check_incident_context,
        ),
        # --- Fase 7G.3: controles de red del equipo, solo desde la respuesta de red 7G --------
        ActionDefinition(
            id="netcontrol_apply",
            name="Aplicar control de red en el equipo",
            description="Bloqueo de una IP o de una comunicación concreta en el firewall del"
            " equipo, con caducidad. Solo desde un control de red 7G aprobado (aprobación dual"
            " y revalidación); nunca como ejecución suelta.",
            category="containment",
            scope="agent",
            target_type="asset",
            risk_level="high",
            permissions=(Permission.NETWORK_CONTROLS_EXECUTE,),
            params_model=NetControlParams,
            expected_effect="El helper sentra-netcontrol valida la orden firmada y su política"
            " local, añade una regla propia de Sentra y la lee de vuelta.",
            agent_command="netcontrol_apply",
            supported_platforms=_POSIX_WINDOWS,
            destructive=True,
            requires_confirmation=True,
            timeout_seconds=180,
            idempotent=False,
            handler=handlers.agent_dispatch,
            precheck=handlers.check_netcontrol_origin,
        ),
        ActionDefinition(
            id="netcontrol_revert",
            name="Retirar control de red del equipo",
            description="Retira la regla propia de Sentra de un control de red 7G y comprueba"
            " que ya no está. Solo desde la respuesta de red 7G.",
            category="containment",
            scope="agent",
            target_type="asset",
            risk_level="high",
            permissions=(Permission.NETWORK_CONTROLS_EXECUTE,),
            params_model=NetControlParams,
            expected_effect="El equipo recupera la comunicación; las reglas ajenas no se tocan.",
            agent_command="netcontrol_revert",
            supported_platforms=_POSIX_WINDOWS,
            requires_confirmation=True,
            timeout_seconds=180,
            idempotent=False,
            handler=handlers.agent_dispatch,
            precheck=handlers.check_netcontrol_origin,
        ),
        ActionDefinition(
            id="kill_process",
            name="Terminar proceso",
            description="Reservada. No existe en 5D: terminar procesos arbitrarios no está"
            " permitido.",
            category="containment",
            scope="agent",
            target_type="asset",
            risk_level="high",
            permissions=(Permission.RESPONSE_MANAGE,),
            expected_effect="No disponible.",
            destructive=True,
            requires_confirmation=True,
            idempotent=False,
            availability="not_implemented",
        ),
        ActionDefinition(
            id="block_network_address",
            name="Bloquear dirección de red",
            description="Reservada. Los bloqueos de red se piden como control de red 7G"
            " (aprobación, firma, verificación y reversión), no como acción suelta.",
            category="containment",
            scope="agent",
            target_type="asset",
            risk_level="high",
            permissions=(Permission.RESPONSE_MANAGE,),
            expected_effect="No disponible.",
            destructive=True,
            requires_confirmation=True,
            idempotent=False,
            availability="not_implemented",
        ),
    )
}


def get_action(action_id: str) -> ActionDefinition | None:
    return ACTIONS.get(action_id)


def asset_platform(os_name: str | None) -> str | None:
    """Plataforma del activo según el SO de su agente ("windows", "linux", "macos" o None)."""
    name = (os_name or "").strip().lower()
    if name.startswith("windows"):
        return "windows"
    if name.startswith("linux"):
        return "linux"
    if is_macos(name):
        return "macos"
    return None
