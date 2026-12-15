import ipaddress
import os
import re
from datetime import datetime
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.discovery.ports import parse_ports
from app.discovery.targets import DiscoveryScope


def parse_name_list(value: str) -> list[str]:
    """Comma separated names, blanks dropped."""
    return [item.strip() for item in value.split(",") if item.strip()]


AINetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
_LAN_RANGES: tuple[AINetwork, ...] = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def parse_ai_local_networks(value: str) -> tuple[AINetwork, ...]:
    """'192.168.1.0/24,fd00::/64' -> redes donde se autoriza un servidor de IA local.

    Solo se aceptan subredes de RFC 1918 o ULA (fc00::/7). Se rechazan Internet, link-local
    (incluye 169.254.169.254, metadatos de nube), CGNAT y rangos como 0.0.0.0/0: autorizar
    uno de esos convertiría un destino externo en "local" y saltaría AI_ALLOW_EXTERNAL.
    """
    networks: list[AINetwork] = []
    for item in parse_name_list(value):
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f"AI_LOCAL_NETWORKS has an invalid network: {item!r}") from None
        # Lista cerrada de rangos de LAN en vez de `is_private`, que también incluye rangos
        # reservados (0.0.0.0/8, documentación, benchmarking) que no son una LAN real.
        if not any(
            network.version == lan.version and network.subnet_of(lan)  # type: ignore[arg-type]
            for lan in _LAN_RANGES
        ):
            raise ValueError(f"AI_LOCAL_NETWORKS only accepts private LAN networks, got {item!r}")
        networks.append(network)
    return tuple(networks)


def parse_lan_networks(value: str, setting: str) -> tuple[AINetwork, ...]:
    """Redes de LAN (RFC 1918 o ULA) autorizadas en `setting`. Rechaza Internet, link-local
    (metadatos de nube), CGNAT y rangos amplios: autorizar uno de ellos abriría un SSRF."""
    networks: list[AINetwork] = []
    for item in parse_name_list(value):
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f"{setting} has an invalid network: {item!r}") from None
        if not any(
            network.version == lan.version and network.subnet_of(lan)  # type: ignore[arg-type]
            for lan in _LAN_RANGES
        ):
            raise ValueError(f"{setting} only accepts private LAN networks, got {item!r}")
        networks.append(network)
    return tuple(networks)


def parse_source_urls(value: str, setting: str = "THREAT_INTEL_SOURCE_URLS") -> dict[str, str]:
    """'cisa-kev=https://espejo/kev.json,first-epss=https://...' -> {fuente: URL}.

    Solo el servidor fija a dónde se conecta cada fuente (Fase 5C): la API nunca acepta una
    URL del navegador. La política SSRF completa se aplica igualmente al descargar.
    """
    urls: dict[str, str] = {}
    for item in parse_name_list(value):
        key, separator, url = item.partition("=")
        key, url = key.strip(), url.strip()
        if not separator or not re.match(r"^[a-z0-9][a-z0-9._-]{1,63}$", key):
            raise ValueError(f"{setting} expects source=url, got {key!r}")
        if not url.lower().startswith(("https://", "http://")):
            raise ValueError(f"{setting} needs an http(s) URL for {key!r}")
        urls[key] = url
    return urls


def parse_networks(value: str, setting: str) -> tuple[AINetwork, ...]:
    """'127.0.0.1,10.0.0.0/24' -> redes. Rechaza comodines y redes /0 (Fase 4M).

    Se usa para TRUSTED_PROXIES y METRICS_ALLOWED_NETWORKS: confiar en "todo Internet" es
    exactamente el error que estas listas existen para evitar, así que nunca se acepta.
    """
    networks: list[AINetwork] = []
    for item in parse_name_list(value):
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f"{setting} has an invalid address or network: {item!r}") from None
        if network.prefixlen == 0:
            raise ValueError(f"{setting} must not trust every address ({item!r})")
        networks.append(network)
    return tuple(networks)


def parse_model_directories(value: str) -> tuple[str, ...]:
    """'D:\\Models;E:\\IA' -> raíces autorizadas para importar modelos locales (Fase 4J.2).

    Separador ';' (como PATH en Windows) porque las rutas de Windows llevan ':'. Solo rutas
    absolutas: una relativa dependería del directorio de arranque de la API y podría acabar
    autorizando una carpeta distinta de la que el admin cree.
    """
    roots: list[str] = []
    for item in value.replace("\n", ";").split(";"):
        item = item.strip()
        if not item:
            continue
        if "\x00" in item or not os.path.isabs(item):
            raise ValueError(f"AI_MODEL_DIRECTORIES only accepts absolute paths, got {item!r}")
        roots.append(item)
    return tuple(roots)


def parse_performance_thresholds(value: str) -> tuple[float, float, float]:
    """'30,15,7' -> tokens/s mínimos de Excellent, Good y Usable (por debajo: Slow)."""
    try:
        parts = tuple(float(part.strip()) for part in value.split(","))
    except ValueError:
        raise ValueError("AI_PERFORMANCE_THRESHOLDS must be three numbers, e.g. 30,15,7") from None
    if len(parts) != 3 or not parts[0] > parts[1] > parts[2] > 0:
        raise ValueError("AI_PERFORMANCE_THRESHOLDS must be three decreasing positive numbers")
    return parts[0], parts[1], parts[2]


def parse_risk_thresholds(value: str) -> tuple[int, int, int, int]:
    """'20,40,60,80' -> límites inferiores de low, medium, high y critical."""
    try:
        parts = tuple(int(part.strip()) for part in value.split(","))
    except ValueError:
        raise ValueError("RISK_LEVEL_THRESHOLDS must be four integers, e.g. 20,40,60,80") from None
    if len(parts) != 4 or not 0 < parts[0] < parts[1] < parts[2] < parts[3] <= 100:
        raise ValueError("RISK_LEVEL_THRESHOLDS must be four increasing integers between 1 and 100")
    return parts[0], parts[1], parts[2], parts[3]


def parse_critical_events(value: str) -> list[tuple[str, int]]:
    """`Provider:EventID,...` into (provider, event id) pairs. Raises ValueError."""
    events = []
    for item in parse_name_list(value):
        provider, separator, code = item.rpartition(":")
        if not separator or not provider.strip() or not code.strip().isdigit():
            raise ValueError(f"expected Provider:EventID, got {item!r}")
        events.append((provider.strip(), int(code)))
    return events


class Settings(BaseSettings):
    """Application settings. Every value comes from environment variables or a `.env` file."""

    # hide_input_in_errors: un valor inválido nunca se copia al mensaje de error (podría ser
    # DATABASE_URL con la contraseña o una clave), solo el nombre del campo y el motivo.
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"), extra="ignore", hide_input_in_errors=True
    )

    app_name: str = "Sentra API"
    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"

    database_url: str = Field(description="SQLAlchemy URL, e.g. postgresql+psycopg://...")
    test_database_url: str | None = None

    # Largest accepted request body. Real inventories are well under 1 MB; the limit leaves
    # room for the inventory caps while stopping memory exhaustion by huge uploads.
    max_request_bytes: int = Field(default=4 * 1024 * 1024, ge=1024)

    # Comma separated list of origins allowed to call the API from a browser.
    cors_origins: str = ""

    # Shared secret agents must present to register. Unset means registration is disabled
    # (fail closed): an open registration endpoint would let anyone inject fake assets.
    agent_enrollment_key: SecretStr | None = Field(default=None, min_length=24)

    # Fase 7D.1 (H01): retirada progresiva de la clave compartida legacy. Desde 7D.1 ya no
    # puede sustituir la credencial de ningún agente existente (solo da de alta identidades
    # nuevas). Con una fecha (ISO 8601 con zona), a partir de ella deja de aceptarse también
    # para altas nuevas, sin tener que borrarla del .env el mismo día. Vacío: sin fecha.
    agent_enrollment_key_expires_at: datetime | None = None

    # One-time enrollment tokens (recommended over the shared key): lifetime when created
    # without an explicit one. See services/enrollment_token_service.py.
    enrollment_token_ttl_minutes: int = Field(default=15, ge=1, le=1440)
    # Fase 7D.1 (H01): vigencia por defecto de una autorización de recuperación de agente
    # (un solo uso, ligada a un activo). Corta a propósito: se emite cuando el operador ya
    # está delante del equipo que hay que recuperar.
    agent_recovery_token_ttl_minutes: int = Field(default=15, ge=1, le=60)

    # Key for the administration API (X-Admin-Key): creating, listing and revoking
    # enrollment tokens. Unset (the default) disables those endpoints; the CLI keeps working.
    # Desde la Fase 4G es un mecanismo LEGACY para automatización servidor a servidor: el
    # dashboard usa login y roles, y el navegador nunca recibe ni envía esta clave.
    admin_api_key: SecretStr | None = Field(default=None, min_length=24)

    # --- Fase 4G: login del dashboard, sesiones y RBAC (ver docs/authentication.md) ---
    # Caducidad absoluta de una sesión y caducidad por inactividad.
    session_ttl_hours: int = Field(default=12, ge=1, le=168)
    session_idle_minutes: int = Field(default=60, ge=5, le=1440)
    # Atributo Secure de la cookie de sesión. Sin valor: activo solo con
    # ENVIRONMENT=production. Con Secure el navegador solo la envía por HTTPS, así que en
    # producción la API tiene que servirse por HTTPS (reverse proxy); HTTP en la LAN es solo
    # para desarrollo y no protege las contraseñas ni la cookie frente a quien escuche la red.
    session_cookie_secure: bool | None = None
    # strict: el navegador no envía la cookie en peticiones iniciadas desde otro sitio
    # (primera barrera contra CSRF; la segunda es el token X-CSRF-Token).
    session_cookie_samesite: Literal["strict", "lax"] = "strict"
    # Login: fallos por usuario+dirección, intentos por dirección y fallos por usuario
    # (cualquier dirección) dentro de la ventana. Ver services/auth_service.py.
    login_rate_window_minutes: int = Field(default=15, ge=1, le=1440)
    login_max_failures_per_user_ip: int = Field(default=5, ge=1, le=1000)
    login_max_attempts_per_ip: int = Field(default=30, ge=1, le=10_000)
    login_max_failures_per_user: int = Field(default=50, ge=1, le=100_000)
    # POST /agents/register por dirección y minuto. No afecta a heartbeat/telemetría.
    agent_register_max_per_minute: int = Field(default=30, ge=1, le=10_000)

    # --- Fase 7D.2 (H06): cuotas de ingesta por identidad de agente autenticada ---------
    # Ver core/ingest_quota.py y docs/fase-7d2.md. Cubos de tokens (tasa + ráfaga) por agent_id
    # ya autenticado (nunca por IP ni por lo que diga el cuerpo sin credencial) y un límite
    # global que protege al backend. 429 con Retry-After antes de cualquier escritura.
    # Con RATE_LIMIT_BACKEND=database los cubos viven en PostgreSQL (compartidos entre
    # workers); con memory, en el proceso (desarrollo, un único worker).
    # Los valores por defecto son holgados: un agente sano (heartbeat y telemetría cada 30 s,
    # eventos cada 60 s, inventario cada 15 min) usa menos del 5 % de cada cupo.
    agent_quota_enabled: bool = True
    # Peticiones por agente y minuto, por CLASE de ruta (control, telemetry, events,
    # inventory, processes, activity): un vaciado del buffer de telemetría no deja sin cupo a
    # los eventos ni al heartbeat. 0 = sin límite de peticiones.
    agent_quota_requests_per_minute: int = Field(default=120, ge=0, le=100_000)
    # Eventos por agente y minuto (/events y /agents/activity juntos). 0 = sin límite.
    agent_quota_events_per_minute: int = Field(default=6_000, ge=0, le=10_000_000)
    # Bytes de cuerpo por agente y minuto (sin contar heartbeat ni comandos). 0 = sin límite.
    agent_quota_bytes_per_minute: int = Field(default=16 * 1024 * 1024, ge=0, le=2**40)
    # Ráfaga: minutos de cupo acumulables. Absorbe el reenvío del buffer tras una caída.
    agent_quota_burst_minutes: float = Field(default=3.0, ge=1.0, le=60.0)
    # Peticiones simultáneas de un mismo agente POR WORKER (en memoria del proceso).
    agent_quota_max_concurrent: int = Field(default=4, ge=1, le=1_000)
    # Límite global de ingesta de todos los agentes juntos (compartido entre workers con
    # RATE_LIMIT_BACKEND=database). Heartbeat y comandos no cuentan: limitarlos marcaría
    # equipos sanos como offline. 0 = sin límite en esa dimensión.
    ingest_global_requests_per_minute: int = Field(default=6_000, ge=0, le=10_000_000)
    ingest_global_events_per_minute: int = Field(default=200_000, ge=0, le=100_000_000)
    ingest_global_bytes_per_minute: int = Field(default=512 * 1024 * 1024, ge=0, le=2**44)
    ingest_global_burst_minutes: float = Field(default=1.0, ge=1.0, le=60.0)
    # Peticiones de ingesta simultáneas POR WORKER (protege hilos y pool de conexiones).
    ingest_max_concurrent: int = Field(default=32, ge=1, le=10_000)
    # Nombres de host aceptados en la cabecera Host (TrustedHostMiddleware), separados por
    # coma, p. ej. "sentra.lan,192.168.50.201,localhost". Vacío: sin comprobación (LAN de
    # desarrollo). Recomendado en producción contra DNS rebinding y cabeceras Host falsas.
    allowed_hosts: str = ""

    # URL agents use to reach this server, shown in the dashboard's install command
    # (e.g. http://192.168.50.201:8000). Unset: suggested from this machine's addresses.
    agent_server_url: str | None = Field(
        default=None, pattern=r"^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._~/-]*)?$"
    )

    # Paquetes de enrolamiento por equipo: carpeta LOCAL con los artefactos oficiales del
    # agente tal como los deja el build (sentra-agent-<versión>-<plataforma>-<arch>.* y su
    # .sha256). Si está vacía o sin definir, el paquete lleva solo la configuración, el
    # manifiesto y las instrucciones, y el instalador se obtiene del canal de distribución.
    # Es una ruta del servidor fijada por el operador, nunca una URL: el servidor no descarga
    # binarios de ninguna parte (sin SSRF ni binarios de origen arbitrario).
    agent_artifacts_dir: str | None = None

    # An asset is reported offline when it has not been seen for this many seconds.
    heartbeat_timeout_seconds: int = Field(default=90, gt=0)

    # Alert rules. CPU and RAM must stay above the threshold for `alert_sustained_samples`
    # consecutive samples so short spikes do not page anyone; disk alerts on a single sample
    # because disk usage does not spike and fills steadily.
    alert_cpu_percent: float = Field(default=90, gt=0, le=100)
    alert_ram_percent: float = Field(default=90, gt=0, le=100)
    alert_disk_percent: float = Field(default=90, gt=0, le=100)
    alert_sustained_samples: int = Field(default=3, ge=1, le=100)

    # Services whose stop is worth an alert (comma separated service names, case
    # insensitive; empty disables the rule). Defaults: Event Log, Defender, Windows Firewall,
    # the services an attacker stops first. Evaluated on every inventory snapshot.
    alert_watched_services: str = "EventLog,WinDefend,mpssvc"
    # Host events that open an alert by themselves, as Provider:EventID (comma separated).
    # Defaults: unexpected reboot (Kernel-Power 41), unexpected shutdown (6008), Security
    # and System log cleared (1102, 104).
    alert_critical_events: str = (
        "Microsoft-Windows-Kernel-Power:41,EventLog:6008,"
        "Microsoft-Windows-Eventlog:1102,Microsoft-Windows-Eventlog:104"
    )
    # Burst of error/critical host events: at least COUNT within MINUTES on one asset.
    alert_event_burst_count: int = Field(default=10, ge=2, le=10_000)
    alert_event_burst_minutes: int = Field(default=10, ge=1, le=1440)
    # Event-based alerts (critical event, burst, admin change) have no condition that
    # clears: they resolve once nothing new fired for this long.
    alert_event_quiet_minutes: int = Field(default=60, ge=1, le=10_080)

    # Background jobs (offline detection). Disabled in tests, which drive jobs explicitly.
    background_jobs_enabled: bool = True
    offline_sweep_interval_seconds: int = Field(default=30, ge=5)

    # Data retention in days. Unset (the default) keeps everything: deleting monitoring
    # history is the operator's decision. See services/retention_service.py.
    telemetry_retention_days: int | None = Field(default=None, ge=1)
    event_retention_days: int | None = Field(default=None, ge=1)
    # Inventory change history, and resolved alerts (active alerts are never deleted).
    change_retention_days: int | None = Field(default=None, ge=1)
    alert_retention_days: int | None = Field(default=None, ge=1)
    retention_sweep_interval_seconds: int = Field(default=3600, ge=60)

    # --- Agentless network discovery (app/discovery). Off unless networks are listed. ---
    # Comma separated CIDRs/addresses Sentra may probe, e.g. "192.168.1.0/24,10.0.10.0/24".
    # Empty (the default) disables discovery entirely. Public Internet space is refused
    # unless DISCOVERY_ALLOW_PUBLIC_NETWORKS=true; 0.0.0.0/0 is always refused.
    discovery_allowed_networks: str = ""
    # Addresses/networks never probed, even inside an allowed network.
    discovery_excluded: str = ""
    discovery_allow_public_networks: bool = False
    # Largest network accepted (addresses), so a /8 typo is refused, not scanned.
    discovery_max_hosts_per_network: int = Field(default=1024, ge=1, le=65_536)
    # Port profiles (minimal, common, windows, printers, web) and/or ports and ranges.
    discovery_ports: str = "common"
    discovery_timeout_ms: int = Field(default=800, ge=50, le=10_000)
    # Probes in flight at once, and started per second, for the whole server.
    discovery_concurrency: int = Field(default=64, ge=1, le=256)
    discovery_max_probes_per_second: int = Field(default=200, ge=1, le=5000)
    discovery_icmp: bool = True
    discovery_reverse_dns: bool = True
    # Sondas de nombre de hosts vivos: mDNS, NetBIOS y SSDP/UPnP (app/discovery/names.py).
    discovery_identify: bool = True
    # Fase 7A.4: huellas de servicio de hosts vivos (servicios DNS-SD y modelo, cabecera
    # Server y título HTTP, sujeto del certificado TLS), solo en puertos ya abiertos del scan y
    # dentro de DISCOVERY_ALLOWED_NETWORKS. false = solo las sondas de nombre de la Fase 4E.
    discovery_fingerprint: bool = True
    # Ficheros OUI del IEEE (oui.csv, mam.csv, oui36.csv) separados por coma, para resolver
    # el fabricante de la NIC sin consultar Internet. Vacío: fabricante desconocido.
    discovery_oui_file: str = ""
    # Periodic runs over every allowed network; unset = manual only (CLI `discover`).
    discovery_interval_minutes: int | None = Field(default=None, ge=5, le=10_080)
    # A run is stopped (results kept as partial) after this long.
    discovery_job_timeout_minutes: int = Field(default=30, ge=1, le=1440)
    # Complete runs without seeing a host before it is reported offline/disappeared.
    discovery_offline_after_misses: int = Field(default=3, ge=1, le=100)
    # Fase 6A: días que se conservan las observaciones de discovery (evidencia por job y
    # dirección). Vacío = sin purga, como el resto de retenciones (opt-in); recomendado 90.
    discovery_observation_retention_days: int | None = Field(default=None, ge=1, le=36_500)

    # --- Fase 4H: motor de detección y correlación (ver docs/detection-engine.md) ---
    # Desactivarlo deja de crear señales y detecciones; la ingesta sigue igual.
    detection_enabled: bool = True
    # Cada cuánto el job interno evalúa las señales pendientes (latencia de una detección).
    detection_eval_interval_seconds: int = Field(default=5, ge=1, le=3600)
    # AUTH-001: fallos de logon de la misma cuenta en el mismo activo dentro de la ventana.
    detection_auth_failure_threshold: int = Field(default=5, ge=2, le=10_000)
    detection_auth_failure_window_minutes: int = Field(default=5, ge=1, le=1440)
    # Correlaciones de secuencia corta (CORR-001 fallos -> éxito, CORR-002 PowerShell ->
    # persistencia) y de cambios administrativos (CORR-003 exposición, CORR-004 cuenta nueva).
    detection_correlation_window_minutes: int = Field(default=15, ge=1, le=1440)
    detection_change_window_minutes: int = Field(default=60, ge=1, le=1440)
    # Patrones repetitivos (caídas del mismo servicio, apagados inesperados).
    detection_repeat_threshold: int = Field(default=3, ge=2, le=1000)
    detection_repeat_window_minutes: int = Field(default=1440, ge=1, le=10_080)
    # Eventos más antiguos no generan señales: el primer envío de un agente recién instalado
    # (o un backlog muy viejo) no debe convertir el pasado en detecciones nuevas.
    detection_max_event_age_hours: int = Field(default=24, ge=1, le=720)
    # Las señales son estado temporal para correlacionar; la evidencia útil queda copiada.
    detection_signal_retention_hours: int = Field(default=48, ge=1, le=2160)
    # Servicios de control de seguridad vigilados por DEF-003 (Windows y Linux).
    detection_security_services: str = "WinDefend,mpssvc,EventLog,wscsvc,Sense,auditd,firewalld,ufw"
    # Detecciones con esta severidad o más abren una alerta security_detection; "off" nunca.
    detection_alert_min_severity: Literal["medium", "high", "critical", "off"] = "high"
    # Reglas desactivadas por id (p. ej. "PROC-001,NET-004"); un id desconocido impide arrancar.
    detection_disabled_rules: str = ""
    # Detecciones RESUELTAS más antiguas se borran (con su evidencia). Las abiertas o
    # reconocidas nunca. Sin valor (por defecto) no se borra nada.
    detection_retention_days: int | None = Field(default=None, ge=1)

    # --- Fase 5A: reglas personalizadas y Sigma (ver docs/custom-detection-rules.md) ---
    # Confianza de una regla Sigma importada (Sigma no la define). Conservadora por defecto:
    # una regla de terceros no prueba nada en este entorno hasta que alguien la revisa.
    sigma_default_confidence: Literal["low", "medium"] = "low"
    # Prueba contra datos históricos (solo admin): rango máximo, filas examinadas, tiempo y
    # pruebas por minuto y usuario. Protegen la base de datos de un escaneo sin límite.
    rule_test_max_hours: int = Field(default=72, ge=1, le=720)
    rule_test_max_rows: int = Field(default=20_000, ge=100, le=200_000)
    rule_test_timeout_seconds: int = Field(default=10, ge=1, le=60)
    rule_test_per_minute: int = Field(default=6, ge=1, le=120)

    # --- Fase 4I: Risk Engine (ver docs/risk-engine.md) ---
    # Desactivarlo detiene el job de riesgo; las lecturas muestran el último valor calculado.
    risk_enabled: bool = True
    # Cada cuánto el job procesa la cola de recálculo (latencia tras una detección).
    risk_eval_interval_seconds: int = Field(default=15, ge=1, le=3600)
    # Cada cuánto se recalculan los activos con riesgo > 0 para aplicar el decay temporal.
    risk_decay_interval_minutes: int = Field(default=15, ge=1, le=1440)
    # Todo activo se recalcula al menos con esta frecuencia (cubre cambios sin aviso).
    risk_full_refresh_hours: int = Field(default=6, ge=1, le=168)
    # Activos por lote (una transacción por lote; cada activo en su SAVEPOINT).
    risk_batch_size: int = Field(default=100, ge=1, le=1000)
    # Límites inferiores de low, medium, high y critical (0-100, estrictamente crecientes).
    risk_level_thresholds: str = "20,40,60,80"
    # Decay: semivida de la actividad (last_seen de la detección) y de una detección
    # resuelta (desde resolved_at); pasada la memoria, una resuelta deja de contar.
    risk_activity_half_life_hours: float = Field(default=24, gt=0, le=720)
    risk_resolved_half_life_hours: float = Field(default=12, gt=0, le=720)
    risk_resolved_memory_hours: int = Field(default=72, ge=1, le=2160)
    # Peso mínimo de una detección NO resuelta por antigüedad: sin resolver sigue contando.
    risk_active_floor: float = Field(default=0.25, ge=0, le=1)
    # Un puerto sensible abierto hace menos de esto pesa más (cambio reciente de exposición).
    risk_exposure_recent_hours: int = Field(default=24, ge=1, le=720)
    # Snapshot de historial cuando el score cambia al menos esto, o cada intervalo si cambió.
    risk_snapshot_min_delta: int = Field(default=5, ge=1, le=100)
    risk_snapshot_interval_minutes: int = Field(default=60, ge=1, le=10_080)
    # Datos del agente más antiguos que esto restan confianza (evaluación incompleta).
    risk_stale_data_hours: int = Field(default=24, ge=1, le=720)
    # Alerta risk_critical al cruzar hacia critical, como mucho una por activo y cooldown.
    risk_alert_enabled: bool = True
    risk_alert_cooldown_hours: int = Field(default=6, ge=0, le=720)
    # Snapshots de riesgo más antiguos se borran. Sin valor (por defecto) no se borra nada.
    risk_history_retention_days: int | None = Field(default=None, ge=1)

    # --- Fase 5B: Vulnerability & Exposure Management (ver docs/vulnerability-management.md) ---
    # Desactivarlo detiene la evaluación automática; los findings guardados se siguen viendo
    # y gestionando. Sin catálogo importado no hay nada que evaluar (no se descarga ninguno).
    vuln_enabled: bool = True
    # Cada cuánto el job atiende la cola de activos pendientes (inventario, SO, puertos,
    # contexto o catálogo cambiados). Nunca en cada heartbeat.
    vuln_eval_interval_seconds: int = Field(default=30, ge=5, le=3600)
    # Reevaluación completa de cada activo aunque no cambie nada (caducidad de riesgos
    # aceptados, evidencia antigua, exposición).
    vuln_full_refresh_hours: int = Field(default=24, ge=1, le=720)
    vuln_batch_size: int = Field(default=50, ge=1, le=1000)
    # Inventario más antiguo que esto: la evidencia se marca como antigua (no se resuelve).
    vuln_stale_inventory_hours: int = Field(default=72, ge=1, le=8760)
    # Capturas COMPLETAS consecutivas sin el componente antes de resolver por desinstalación.
    vuln_missing_threshold: int = Field(default=2, ge=1, le=10)
    # Catálogo local: tamaño máximo del fichero (la API además está limitada por
    # MAX_REQUEST_BYTES; los catálogos grandes se importan por CLI, por lotes) y registros.
    vuln_catalog_max_mb: int = Field(default=64, ge=1, le=2048)
    vuln_catalog_max_records: int = Field(default=200_000, ge=1, le=2_000_000)
    # Registros por transacción en la importación por CLI.
    vuln_import_batch_size: int = Field(default=1000, ge=50, le=20_000)
    # Alertas internas solo por cambios relevantes (crítica confirmada, alta confirmada con
    # el servicio expuesto, reaparición, pasa a estar expuesta); las potenciales nunca.
    vuln_alert_enabled: bool = True
    vuln_alert_cooldown_hours: int = Field(default=24, ge=0, le=720)

    # --- Fase 6C.4: fuentes oficiales del catálogo (ver docs/vulnerability-sources.md) ---
    # Descargas por red de NVD y OSV. APAGADO por defecto: sin Internet Sentra sigue usando el
    # último catálogo válido y las importaciones de ficheros (API/CLI) funcionan igual.
    vuln_source_sync_enabled: bool = False
    # Fuentes que el job sincroniza solas ("nvd,osv"). Vacío: solo cuando un admin lo pide.
    vuln_source_auto_sync: str = ""
    vuln_source_sync_interval_hours: int = Field(default=12, ge=1, le=720)
    # Sin una importación/sincronización correcta en este plazo la fuente se marca obsoleta.
    vuln_source_stale_hours: int = Field(default=72, ge=1, le=8760)
    # URL de cada fuente si no es la oficial: "nvd=https://espejo/rest/json/cves/2.0,
    # osv=https://espejo/osv" (OSV: base a la que se añade /<ecosistema>/all.zip).
    vuln_source_urls: str = ""
    # Tamaño máximo de una descarga o fichero (también descomprimido) y registros por fuente.
    vuln_source_max_download_mb: int = Field(default=256, ge=1, le=4096)
    vuln_source_max_records: int = Field(default=500_000, ge=1, le=5_000_000)
    # Reintentos ante 429/5xx/tiempo agotado, con espera exponencial y Retry-After.
    vuln_source_max_retries: int = Field(default=4, ge=0, le=10)
    # Ecosistemas OSV que se descargan (solo los que Sentra inventaría).
    vuln_osv_ecosystems: str = "Debian,Ubuntu,AlmaLinux,Rocky Linux"
    # NVD CVE API 2.0: tamaño de página (máximo 2000), páginas por ejecución y días hacia
    # atrás de la primera sincronización incremental sin cursor (máximo 120, límite de NVD).
    vuln_nvd_results_per_page: int = Field(default=2000, ge=1, le=2000)
    vuln_nvd_max_pages_per_run: int = Field(default=100, ge=1, le=1000)
    vuln_nvd_initial_days: int = Field(default=120, ge=1, le=120)
    # API key de NVD (sube el límite de 5 a 50 peticiones por 30 s). Solo variable o fichero
    # del servidor; nunca en logs, respuestas ni auditoría.
    nvd_api_key: SecretStr | None = None
    nvd_api_key_file: str | None = None
    # Semilla integrada de identificadores inventario -> CPE (app/vulnerabilities/product_map).
    vuln_builtin_product_map: bool = True

    # --- Fase 5C: Threat Intelligence (ver docs/threat-intelligence.md) ---
    # Módulo (importación local, matching con datos locales, enriquecimiento). Desactivado:
    # sin job; lo ya guardado se sigue viendo. Sentra funciona igual sin inteligencia.
    threat_intel_enabled: bool = True
    # Descargas por red de las fuentes (KEV, EPSS). APAGADO por defecto: offline-first. Con
    # false, solo funcionan las importaciones locales (API/CLI) y la inteligencia ya guardada.
    threat_intel_sync_enabled: bool = False
    # Intervalo por defecto de una fuente nueva (cada fuente tiene el suyo en la BD).
    threat_intel_default_interval_hours: int = Field(default=24, ge=1, le=720)
    # Plazo total de una descarga (conexión, lectura y cuerpo completo).
    threat_intel_http_timeout_seconds: int = Field(default=120, ge=5, le=1800)
    # Tamaño máximo de una descarga o fichero importado por CLI (la API además respeta
    # MAX_REQUEST_BYTES) y registros/objetos por importación.
    threat_intel_max_download_mb: int = Field(default=128, ge=1, le=2048)
    threat_intel_max_records: int = Field(default=1_000_000, ge=1, le=10_000_000)
    # Filas por lote en staging y en el matching retroactivo.
    threat_intel_batch_size: int = Field(default=5000, ge=100, le=50_000)
    # Espejos internos de los feeds en la LAN (por defecto ninguna red privada es destino).
    threat_intel_allowed_networks: str = ""
    # URL de cada fuente si no es la oficial del adapter: "cisa-kev=https://...".
    threat_intel_source_urls: str = ""
    # Cuándo un match crea una detección TI-001: off, high_confidence_malicious (malicious +
    # confianza alta del indicador y del match) o malicious (también confianza media).
    threat_intel_detection_policy: Literal["off", "high_confidence_malicious", "malicious"] = (
        "high_confidence_malicious"
    )
    # Cada cuánto el job atiende sincronizaciones pendientes y el matching incremental.
    threat_intel_eval_interval_seconds: int = Field(default=60, ge=10, le=3600)

    # --- Fase 4J: AI Security Insights (ver docs/ai-security-insights.md) ---
    # Apagado por defecto: Sentra funciona completo sin IA. Encenderlo solo habilita el
    # análisis bajo demanda; la ingesta, las detecciones y el riesgo nunca dependen de él.
    ai_enabled: bool = False
    # Único protocolo soportado: API de chat compatible con OpenAI (/v1/chat/completions),
    # que exponen tanto servidores locales (llama.cpp, vLLM, LM Studio, Ollama...) como
    # proveedores externos. El cliente nunca puede elegir proveedor, URL ni modelo.
    ai_provider: Literal["openai_compatible"] = "openai_compatible"
    # URL base que termina en /v1, p. ej. http://127.0.0.1:11434/v1. Sin query ni fragmento.
    ai_base_url: str | None = Field(
        default=None, pattern=r"^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._~/-]*)?$"
    )
    ai_model: str | None = Field(default=None, max_length=128)
    # Solo servidor: nunca se registra, nunca se audita y nunca llega al navegador.
    ai_api_key: SecretStr | None = None
    # Tiempo total máximo de una llamada (incluye conexión y lectura) y límites parciales.
    ai_timeout_seconds: int = Field(default=60, ge=5, le=600)
    ai_connect_timeout_seconds: float = Field(default=5, gt=0, le=60)
    ai_read_timeout_seconds: float = Field(default=45, gt=0, le=600)
    # Elementos de contexto (detecciones, contribuciones, puertos, evidencias) por análisis.
    ai_max_context_items: int = Field(default=40, ge=5, le=200)
    ai_max_output_tokens: int = Field(default=1200, ge=200, le=8000)
    # Proveedores externos (fuera de loopback, AI_LOCAL_NETWORKS o AI_LOCAL_HOSTS) bloqueados
    # salvo permiso explícito: los datos de seguridad no salen del servidor sin decisión del
    # admin. Nunca hay fallback de un proveedor local caído a uno externo (Fase 4J.1).
    ai_allow_external: bool = False
    # Redes privadas (CIDR) autorizadas para un servidor de IA en la LAN. Loopback siempre es
    # local; una IP privada fuera de esta lista NO es local (autorización explícita, 4J.1).
    ai_local_networks: str = ""
    # Nombres de host del servidor de IA propio. Deben resolver a loopback o a una IP de
    # AI_LOCAL_NETWORKS: se comprueba la IP real conectada antes de enviar nada.
    ai_local_hosts: str = ""
    # Datos que se seudonimizan antes de enviarlos: usernames, hostnames, ips, paths.
    ai_redact: str = ""
    # Pide response_format JSON al servidor. Algunos servidores locales no lo aceptan.
    ai_json_mode: bool = True
    # 7C-Fix2: esfuerzo de razonamiento que se pide al servidor (`reasoning_effort`). Vacío =
    # no se envía (comportamiento anterior, válido para cualquier servidor). "none" desactiva
    # el razonamiento interno de modelos "thinking" (Qwen3 y similares) en servidores que lo
    # aceptan, como llama.cpp: sin él, el modelo puede gastar AI_MAX_OUTPUT_TOKENS pensando y
    # devolver `content` vacío. Solo se envía si el administrador lo fija.
    ai_reasoning_effort: Literal["", "none", "minimal", "low", "medium", "high"] = ""
    # Un insight se marca stale al caducar o cuando cambian los datos que lo respaldan.
    ai_insight_ttl_minutes: int = Field(default=60, ge=1, le=10_080)
    # Llamadas reales al modelo (no las respuestas de caché) por usuario y en total.
    ai_rate_limit_per_user_per_minute: int = Field(default=6, ge=1, le=1000)
    ai_rate_limit_global_per_minute: int = Field(default=30, ge=1, le=10_000)
    # Llamadas simultáneas al modelo; el resto recibe 429 en vez de ocupar hilos esperando.
    ai_max_concurrent: int = Field(default=2, ge=1, le=32)
    # Reintentos ante JSON inválido (0 = ninguno).
    ai_max_retries: int = Field(default=1, ge=0, le=3)

    # --- Fase 4J.2: gestor de modelos locales (ver docs/local-model-manager.md) ---
    # Runtime inicial detrás de AI_BASE_URL. El admin puede cambiarlo desde la UI (se guarda
    # en ai_local_settings); la URL nunca: sigue siendo configuración del servidor (4J.1).
    ai_runtime: Literal["openai_compatible", "llama_cpp", "ollama", "vllm"] = "openai_compatible"
    # Raíces autorizadas (separadas por ';') desde las que se pueden registrar ficheros
    # GGUF. Vacío = no se puede importar ningún fichero (los modelos del runtime sí).
    ai_model_directories: str = ""
    # Tamaño máximo de un fichero de modelo registrado.
    ai_model_max_file_gb: int = Field(default=256, ge=1, le=4096)
    # Catálogo adicional (JSON) que amplía o actualiza el incluido en Sentra. Opcional.
    ai_model_catalog_file: str | None = None
    # Contexto operativo por defecto para recomendar modelos. Los análisis normales de
    # Sentra no necesitan el máximo: el Context Builder ya limita la evidencia.
    ai_default_context_tokens: int = Field(default=16384, ge=2048, le=1_048_576)
    # Margen de seguridad sobre VRAM y RAM al estimar si un modelo cabe.
    ai_memory_safety_margin_percent: int = Field(default=10, ge=0, le=50)
    # Límites del benchmark local: tokens generados por pasada y duración total.
    ai_benchmark_max_tokens: int = Field(default=128, ge=16, le=1024)
    ai_benchmark_timeout_seconds: int = Field(default=180, ge=10, le=1800)
    # tokens/s de generación para Excellent, Good y Usable (uso SOC interactivo).
    ai_performance_thresholds: str = "30,15,7"

    # --- Fase 7C: modelo open-weight opcional (ver docs/open-weight-model.md) ---
    # Asistente de la Analyst Console sobre resultados de herramientas. Solo funciona si la IA
    # está activada (AI_ENABLED=true, apagada por defecto); esto permite apagar el asistente
    # de la consola dejando AI Insights.
    # 7C-Security-Fix1 (política de privacidad estricta, decisión de Jesus del 2026-10-29):
    # apagado por defecto; lo activa un administrador del servidor de forma explícita y solo
    # funciona con un modelo en loopback (ver AIConfig.console_destination_blocked_reason).
    ai_console_assist_enabled: bool = False
    # Cómo se envían las instrucciones: "system" (mensaje de sistema, por defecto) o
    # "user_prefix" (instrucciones al principio del único mensaje de usuario), para modelos
    # open-weight cuya plantilla de chat no tiene rol system (p. ej. Gemma). Los datos siguen
    # yendo como JSON escapado en ambos casos.
    ai_system_prompt_mode: Literal["system", "user_prefix"] = "system"
    # Tope de caracteres del documento que se envía al modelo en la consola. Los modelos
    # open-weight pequeños tienen ventanas de 4k-16k tokens: el contexto se recorta (y se dice)
    # antes de superarla en vez de dejar que el runtime trunque sin avisar.
    ai_max_prompt_chars: int = Field(default=24_000, ge=4_000, le=400_000)
    # Ejecuciones de herramientas que se pueden pasar al asistente en una petición.
    ai_console_max_executions: int = Field(default=6, ge=1, le=20)

    # --- Fase 4M: despliegue central en producción (ver docs/production-deployment.md) ---
    # Reverse proxies (IPs o CIDR) cuyas cabeceras X-Forwarded-For/-Proto se aceptan. Desde
    # cualquier otra dirección se ignoran, así un cliente no puede falsificar su IP (rate
    # limiting, auditoría) ni el esquema. Por defecto loopback: Caddy/nginx en el mismo
    # servidor, o el proxy de Vite en desarrollo. Vacío: no se confía en ninguno.
    trusted_proxies: str = "127.0.0.1,::1"
    # Dónde viven los contadores de rate limiting. memory: por proceso (desarrollo, un único
    # worker). database: tabla rate_limit_hits en PostgreSQL, compartida entre workers y
    # persistente tras reiniciar. auto: database en producción, memory en el resto.
    rate_limit_backend: Literal["auto", "memory", "database"] = "auto"
    # Peticiones mutables (POST/PATCH...) del dashboard por usuario y minuto: frena scripts
    # o UI manipulada que abusen de incidentes, discovery, IA... Un operador real no llega.
    api_mutations_per_user_per_minute: int = Field(default=120, ge=1, le=100_000)
    # Búsquedas de texto libre (parámetro q, ILIKE en SQL) por usuario y minuto.
    api_searches_per_user_per_minute: int = Field(default=120, ge=1, le=100_000)

    # Pool de conexiones de la API (SQLAlchemy). Acotado: nunca conexiones ilimitadas. El
    # máximo por worker es DB_POOL_SIZE + DB_MAX_OVERFLOW; con varios workers se multiplica y
    # debe quedar por debajo de max_connections de PostgreSQL.
    db_pool_size: int = Field(default=10, ge=1, le=200)
    db_max_overflow: int = Field(default=10, ge=0, le=200)
    # Espera máxima por una conexión libre; agotada, la petición recibe 503 (reintentable).
    db_pool_timeout_seconds: int = Field(default=10, ge=1, le=300)
    # Renovar conexiones con más de esta edad (firewalls que cortan TCP inactivo). 0: nunca.
    db_pool_recycle_seconds: int = Field(default=1800, ge=0, le=86_400)
    db_connect_timeout_seconds: int = Field(default=5, ge=1, le=120)
    # statement_timeout de las conexiones de la API y sus jobs (no de Alembic). Sin valor: sin
    # límite (desarrollo). En producción se recomienda 120: evita consultas colgadas sin
    # cortar las purgas por lotes ni los recálculos, que trabajan en transacciones cortas.
    db_statement_timeout_seconds: int | None = Field(default=None, ge=1, le=86_400)

    # --- Fase 5C.2: ciclo de vida de activos (docs/agent-asset-lifecycle.md) ---------------
    # Un descubierto pasa a "stale" solo si cumple LAS DOS condiciones: no se ve desde hace
    # este tiempo Y faltó en este número de scans completos y exitosos que cubrían su red.
    # Solo el tiempo no basta: con el discovery parado o el servidor apagado no hay pruebas
    # de ausencia, y solo los scans no bastan: varios scans seguidos en una hora no
    # demuestran que un equipo apagado por la noche haya desaparecido.
    discovered_stale_after_hours: int = Field(default=72, ge=1, le=8760)
    discovered_stale_missed_scans: int = Field(default=3, ge=1, le=100)
    # Ventana de purga: un descubierto stale solo es candidato a borrado físico (manual o
    # automático) cuando lleva al menos estos días sin verse.
    discovered_purge_after_days: int = Field(default=14, ge=1, le=3650)
    # Gestionados y monitorizados: "stale" tras estos días sin contacto. Nunca se borran
    # físicamente; solo pasan a candidatos a archivar.
    managed_stale_after_days: int = Field(default=30, ge=1, le=3650)
    # Borrado automático de descubiertos elegibles. APAGADO por defecto: el preview y el
    # borrado manual no lo necesitan. Encendido, solo borra descubiertos que pasan todos los
    # gates, en lotes acotados, revalidando cada uno dentro de su transacción y auditando.
    asset_auto_cleanup: bool = False
    # Máximo de activos por ejecución de limpieza (manual por lote o automática).
    asset_cleanup_batch_size: int = Field(default=50, ge=1, le=500)
    asset_cleanup_interval_minutes: int = Field(default=360, ge=5, le=10_080)

    # --- Autorización de mantenimiento (Fase 7B.1, docs/detection-attribution.md) -------------
    # Encendido (por defecto): una operación aprobada por un admin reconoce sola las
    # detecciones NUEVAS cuya evidencia, toda posterior a la aprobación, casa exactamente con
    # ella. Las históricas solo cambian con vista previa y aplicar. Apagado, nada se reconoce
    # solo: toda reclasificación pasa por esa revisión explícita.
    maintenance_auto_recognition: bool = True

    # --- Response Engine y Playbooks (Fase 5D, docs/response-engine.md) ---------------------
    # Solo acciones del catálogo (allowlist en código), siempre manuales: no existe ejecución
    # automática por detecciones. Apagado, la API responde 409 response_disabled y los agentes
    # no reciben comandos nuevos (los ya encolados caducan por TTL).
    response_enabled: bool = True
    playbooks_enabled: bool = True
    # Vida máxima de un comando de agente en cola: si el agente no lo recoge antes, la
    # ejecución termina en timed_out. Nunca se guardan comandos indefinidamente.
    response_command_ttl_minutes: int = Field(default=15, ge=1, le=1440)
    # Tiempo que el agente tiene para devolver el resultado de un comando ya entregado. Al
    # vencer se reentrega (solo acciones idempotentes) o la ejecución termina en timed_out.
    response_command_lease_seconds: int = Field(default=300, ge=30, le=3600)
    # Tamaño máximo (KiB, JSON serializado) del resultado estructurado de una ejecución.
    response_result_max_kb: int = Field(default=64, ge=1, le=512)
    # Agente offline: "block" (por defecto) rechaza la acción como blocked; "queue" la deja
    # en cola hasta el TTL por si el equipo vuelve. Nunca se finge éxito.
    response_offline_agent_policy: Literal["block", "queue"] = "block"
    # Ejecuciones activas (pending/queued/running) por activo: acota la cola por equipo.
    response_max_active_per_asset: int = Field(default=10, ge=1, le=100)
    # Cada cuánto el job response-engine caduca comandos y avanza playbooks.
    response_sweep_interval_seconds: int = Field(default=15, ge=5, le=3600)

    # --- Fase 7G: SOAR y respuesta de red controlada (docs/fase-7g.md) ----------------------
    # Apagado (por defecto): solo existen solicitudes en modo manual (instrucciones para el
    # operador). Ningún ejecutor recibe nada, ni siquiera un dry_run. Encenderlo no activa
    # ningún ejecutor: cada uno exige además su propia política local habilitada.
    network_response_enabled: bool = False
    # Duración máxima de un control aplicado. El ejecutor tiene su propio tope local.
    network_response_max_duration_minutes: int = Field(default=240, ge=5, le=1440)
    # Redes que ningún control puede bloquear, además de las declaradas por un admin en la
    # consola (gateway, DNS, gestión...). Lista separada por comas: "10.0.0.1,10.0.10.0/24".
    network_response_protected_cidrs: str = ""
    # Direcciones del servidor Sentra (si no se fijan, solo las que resuelve su nombre de host).
    # Bloquearlas dejaría a los agentes sin poder recibir la reversión.
    network_response_server_addresses: str = ""
    # Controles vivos (aprobados, aplicándose, aplicados...) por activo.
    network_response_max_active_per_asset: int = Field(default=20, ge=1, le=200)
    # 7G.2: plazo para decidir una solicitud enviada (pending_approval -> expired).
    network_response_request_ttl_minutes: int = Field(default=240, ge=5, le=10080)
    # 7G.2: plazo para despachar un control ya aprobado. Una aprobación vieja no debe aplicar
    # algo cuando el contexto del incidente ya cambió (approved -> expired).
    network_response_approval_ttl_minutes: int = Field(default=60, ge=5, le=1440)
    # 7G.2: aprobaciones de administradores DISTINTOS del solicitante para controles de riesgo
    # alto o crítico. Decisión de Jesus (2026-12-03): mínimo 2, no se puede bajar. Una
    # instalación con un solo administrador solo tiene planes manuales para esos controles.
    network_response_high_risk_approvals: int = Field(default=2, ge=2, le=3)
    # 7G.3: fichero de claves maestras de firma de las órdenes al helper sentra-netcontrol
    # (formato kid:base64, como SNMP_CREDENTIAL_KEY_FILE). Vacío = ningún control gestionado
    # o dry_run llega a un equipo (fallo cerrado). Crear con: python -m app.cli netcontrol-keygen
    network_response_signing_key_file: str = ""
    # 7G.4: fichero de claves (mismo formato) que cifra las credenciales de los adaptadores
    # perimetrales. Vacío = no se pueden guardar credenciales ni usar adaptadores.
    # Crear con: python -m app.cli network-adapter-keygen
    network_adapter_key_file: str = ""
    # 7G.4: hosts a los que un adaptador puede conectarse (anti-SSRF), separados por comas:
    # nombres exactos (fw.lab.local) o direcciones/redes (192.0.2.1, 10.20.0.0/24). Vacío =
    # ningún adaptador puede guardarse ni usarse. Un nombre debe resolver a direcciones que no
    # sean loopback, enlace local ni metadatos de nube.
    network_adapter_allowed_hosts: str = ""
    # 7G.4: tiempo máximo de cada petición a un adaptador.
    network_adapter_timeout_seconds: int = Field(default=10, ge=2, le=60)

    # --- Fase 5E: Reporting y exportación de evidencia (docs/reporting.md) ------------------
    # Generación server-side de informes (HTML, PDF, CSV y paquete de evidencia) solo con
    # datos de Sentra: sin IA, sin Internet. Apagado: la API responde 409 reports_disabled
    # pero el historial y las descargas ya generadas siguen disponibles.
    report_enabled: bool = True
    # Carpeta de artefactos FUERA del repositorio y del webroot. Sin valor: carpeta de datos
    # de la aplicación del usuario del servicio (ver app/reports/storage.py). En producción se
    # recomienda fijarla (production-check avisa) para incluirla en las copias de seguridad.
    report_output_dir: str | None = None
    # Rango máximo de un informe y número máximo de ids por filtro (activos, incidentes...).
    report_max_range_days: int = Field(default=365, ge=1, le=3650)
    report_max_assets: int = Field(default=100, ge=1, le=1000)
    # Filas máximas por tabla del snapshot: un informe global nunca vuelca tablas completas.
    report_max_rows: int = Field(default=500, ge=10, le=10_000)
    # Días que se conservan los artefactos de informes terminados. Sin valor (por defecto)
    # no se borra nada: el historial de informes es evidencia.
    report_retention_days: int | None = Field(default=None, ge=1, le=36_500)
    # Tiempo máximo de una generación; un trabajo "running" que lo supera (proceso caído)
    # se cierra como failed en el siguiente barrido. Nunca queda running para siempre.
    report_job_timeout_seconds: int = Field(default=300, ge=30, le=3600)
    # Trabajos pendientes o en curso: por usuario y en total (acota cola, disco y memoria).
    report_max_concurrent: int = Field(default=3, ge=1, le=50)
    report_max_queued_total: int = Field(default=20, ge=1, le=500)
    # Tamaño máximo de un artefacto final (PDF, HTML, CSV o ZIP de evidencia).
    report_max_artifact_mb: int = Field(default=25, ge=1, le=500)
    # Cada cuánto el job report-worker atiende la cola (latencia hasta empezar a generar).
    report_worker_interval_seconds: int = Field(default=5, ge=1, le=300)

    # --- Fase 5F: sites y sensores distribuidos (docs/distributed-sensors.md) --------------
    # Sin sensores enrolados nada de esto tiene efecto: la instalación sigue siendo de un
    # único site local. Todos los límites protegen al servidor de un sensor comprometido.
    # El comando de ejemplo de enrolamiento usa AGENT_SERVER_URL (la URL pública del
    # servidor); sin valor muestra un marcador para completarlo a mano: nunca localhost fijo.
    # Vida del token de enrolamiento de un solo uso (minutos).
    sensor_enrollment_token_ttl_minutes: int = Field(default=60, ge=5, le=1440)
    # Intentos de enrolamiento por dirección y minuto (prueba masiva de tokens).
    sensor_enroll_max_per_minute: int = Field(default=10, ge=1, le=1000)
    # Peticiones de un sensor por minuto a heartbeat y a poll (cada una con su propio límite).
    sensor_heartbeat_max_per_minute: int = Field(default=30, ge=1, le=6000)
    sensor_poll_max_per_minute: int = Field(default=30, ge=1, le=6000)
    # Intervalos que el servidor ordena al sensor (el sensor no decide su propio ritmo).
    sensor_heartbeat_interval_seconds: int = Field(default=30, ge=5, le=3600)
    sensor_poll_interval_seconds: int = Field(default=30, ge=5, le=3600)
    # Sin heartbeat durante este tiempo el sensor se muestra offline, y stale tras el segundo.
    sensor_offline_after_seconds: int = Field(default=180, ge=30, le=86_400)
    sensor_stale_after_seconds: int = Field(default=86_400, ge=60, le=2_592_000)
    # Plazo para que el sensor EMPIECE un job; después caduca (expired).
    sensor_job_ttl_minutes: int = Field(default=60, ge=1, le=10_080)
    # Lease de un job recogido pero no empezado: si vence, vuelve a la cola (o falla).
    sensor_job_lease_seconds: int = Field(default=120, ge=30, le=3600)
    # Margen para entregar resultados de un job en curso además de su duración máxima
    # (DISCOVERY_JOB_TIMEOUT_MINUTES): cubre caídas del enlace del site sin perder el scan.
    sensor_result_grace_seconds: int = Field(default=14_400, ge=60, le=604_800)
    sensor_job_max_attempts: int = Field(default=2, ge=1, le=5)
    # Límites de los resultados. Lo que los supera se rechaza antes de procesarlo.
    sensor_max_request_kb: int = Field(default=1024, ge=16, le=16_384)
    sensor_max_observations_per_batch: int = Field(default=500, ge=1, le=5000)
    sensor_max_ports_per_observation: int = Field(default=256, ge=1, le=1024)
    sensor_max_batches_per_job: int = Field(default=1000, ge=1, le=100_000)
    # Desfase de reloj tolerado en observed_at y en el heartbeat (no exige sincronía exacta).
    sensor_max_clock_skew_seconds: int = Field(default=300, ge=5, le=86_400)
    # Versiones: por debajo de la mínima el sensor es "unsupported" (sin jobs); por debajo
    # de la recomendada, "outdated". Nunca hay auto-update remoto.
    sensor_min_version: str = Field(default="0.1.0", pattern=r"^\d+\.\d+\.\d+$")
    sensor_recommended_version: str = Field(default="0.1.0", pattern=r"^\d+\.\d+\.\d+$")
    # Cada cuánto el job sensor-maintenance caduca jobs y recupera leases vencidos.
    sensor_sweep_interval_seconds: int = Field(default=30, ge=5, le=3600)

    # --- Fase 6B: SNMP, LLDP/CDP y switch intelligence (docs/snmp-network-intelligence.md) --
    # Las consultas SNMP siempre las ejecuta un sensor del site del equipo (el servidor no
    # habla SNMP). Sin equipos registrados ni perfiles nada de esto tiene efecto.
    # Fichero con las claves AES-256 que cifran los secretos de los perfiles SNMP (ver
    # app/core/secret_box.py; se crea con `python -m app.cli snmp-keygen`). Ruta absoluta,
    # fuera del repositorio y de la base de datos. Sin él no se pueden crear ni usar perfiles.
    snmp_credential_key_file: str | None = None
    # Windows (fix 2 de 6B): SID con permiso de SOLO LECTURA sobre el fichero de claves, además
    # de la política fija (SYSTEM, Administradores, la cuenta del proceso y la cuenta virtual
    # NT SERVICE\SentraAPI). Solo hace falta si la API corre con una cuenta local propia.
    # Separados por comas; siempre SID (S-1-5-21-...), nunca nombres, que dependen del idioma.
    snmp_credential_key_readers: str = ""
    # SNMPv2c (comunidad en claro por la red) solo si el admin lo habilita expresamente para
    # equipos heredados. SNMPv1 no existe en Sentra.
    snmp_allow_v2c: bool = False
    # Consulta periódica de los equipos con monitorización activada; vacío = solo manual.
    snmp_poll_interval_minutes: int | None = Field(default=None, ge=5, le=10_080)
    # Límites de cada consulta, que el sensor vuelve a acotar con sus topes propios.
    snmp_timeout_ms: int = Field(default=2000, ge=200, le=10_000)
    snmp_retries: int = Field(default=1, ge=0, le=3)
    snmp_max_varbinds_per_job: int = Field(default=50_000, ge=100, le=500_000)
    snmp_max_rows_per_table: int = Field(default=10_000, ge=10, le=100_000)
    snmp_job_deadline_seconds: int = Field(default=300, ge=10, le=3600)
    # Un puerto con más MACs que esto no se valora como puerto de acceso (edge): probable
    # uplink, trunk, switch no administrado o AP detrás.
    snmp_edge_port_max_macs: int = Field(default=3, ge=1, le=64)
    # Días que se conserva el historial de consultas y lo marcado como ausente. Vacío = sin
    # purga (opt-in como el resto de retenciones).
    snmp_history_retention_days: int | None = Field(default=None, ge=1, le=36_500)
    # Fase 6D: tras este número de fallos seguidos que indican que no hay SNMP utilizable
    # (sin respuesta, inaccesible, autenticación o versión), el programador pausa las
    # consultas periódicas del equipo en lugar de reintentar para siempre. 0 = nunca pausar.
    snmp_auto_pause_failures: int = Field(default=3, ge=0, le=100)
    # Fase 6C.3 (docs/wlan-discovery.md): días que se conserva el historial Wi-Fi, los
    # clientes no vistos y los BSS solo observados. Vacío = sin purga (opt-in). Los APs y lo
    # que un operador marcó como autorizado o externo nunca se purgan.
    wlan_history_retention_days: int | None = Field(default=None, ge=1, le=36_500)
    # Fase 6D (docs/topology-engine.md): cada cuántos minutos se reconstruye la topología de
    # cada site activo a partir de la evidencia ya guardada (no consulta la red). 0 desactiva
    # la reconstrucción periódica; la manual (topology:manage) sigue disponible.
    topology_rebuild_interval_minutes: int = Field(default=15, ge=0, le=10_080)
    # Topes del grafo: nodos y enlaces por respuesta y enlaces derivados por reconstrucción.
    # Acotan memoria y tamaño de la respuesta en sites grandes; al superarlos se marca
    # truncated en vez de fallar.
    topology_max_nodes: int = Field(default=1500, ge=10, le=50_000)
    topology_max_links: int = Field(default=5000, ge=10, le=200_000)
    # Fase 6E.1 (docs/topology-history.md): un enlace ausente solo se da por eliminado
    # (link_removed) tras este número de reconstrucciones seguidas sin derivarse y con su
    # fuente de evidencia sana. 0 = nunca concluir eliminaciones (solo link_not_observed).
    topology_link_removal_confirmations: int = Field(default=3, ge=0, le=1000)
    # Retención del historial. A diferencia de las retenciones opt-in de 4M, estas vienen
    # activas: 6D dejó topology_builds creciendo ~96 filas por site y día sin límite. Vacío =
    # sin purga. Nunca se borra lo preservado (incidentes, investigaciones), el último
    # snapshot y la última reconstrucción de cada site, ni enlaces revisados por una persona.
    topology_build_retention_days: int | None = Field(default=30, ge=1, le=36_500)
    topology_snapshot_retention_days: int | None = Field(default=180, ge=1, le=36_500)
    network_change_retention_days: int | None = Field(default=365, ge=1, le=36_500)
    topology_absent_link_retention_days: int | None = Field(default=90, ge=1, le=36_500)
    # Segundos mínimos entre dos reconstrucciones MANUALES del mismo site (429 con
    # Retry-After). 0 = sin enfriamiento.
    topology_manual_rebuild_cooldown_seconds: int = Field(default=60, ge=0, le=86_400)

    # --- Fase 6E.2: identidad y DHCP (docs/dhcp-identity.md) -----------------------------
    # Tope del contenido de un fichero de leases importado a mano (KiB). Va dentro del límite
    # global del cuerpo de la petición (max_request_bytes), que sigue mandando.
    dhcp_import_max_kb: int = Field(default=2048, ge=16, le=3072)
    # Días que se conserva un lease que ninguna lectura vuelve a ver. Null = sin purga.
    dhcp_lease_retention_days: int | None = Field(default=90, ge=1, le=36_500)
    # Días de historial de identidad de un activo. Null = sin purga.
    asset_identity_history_retention_days: int | None = Field(default=365, ge=1, le=36_500)

    # --- Fase 6E.3/6E.4: telemetría avanzada de endpoint (docs/process-tree.md) ----------
    # Política de línea de comandos en el servidor. Se aplica además de la del agente: si el
    # agente la envía completa y aquí se pide redacted, se guarda redactada.
    telemetry_cmdline_policy: Literal["off", "redacted", "full"] = "redacted"
    # Lotes de POST /agents/activity por agente y minuto (429 con Retry-After por encima).
    telemetry_activity_max_per_minute: int = Field(default=120, ge=1, le=10_000)
    # Días de eventos de actividad y de instancias de proceso terminadas. Null = sin purga.
    telemetry_activity_retention_days: int | None = Field(default=14, ge=1, le=3650)
    process_instance_retention_days: int | None = Field(default=30, ge=1, le=3650)

    # --- Fase 6E.6: investigación forense --------------------------------------------------
    # Tamaño máximo del JSON canónico de un artefacto (el agente recorta a 2048 KiB por su
    # lado). Uno mayor no se guarda: la ejecución falla con artifact_too_large.
    forensics_artifact_max_kb: int = Field(default=2048, ge=64, le=3072)
    # Suma máxima de artefactos de un paquete ZIP (se genera en memoria).
    forensics_package_max_mb: int = Field(default=64, ge=1, le=512)

    # --- Fase 6E.7: aislamiento seguro -----------------------------------------------------
    # Desactivado por defecto. Aun activado aquí, el equipo solo se aísla si su helper local
    # está instalado y su política local (isolation.toml) también lo permite.
    isolation_enabled: bool = False
    # Duración máxima que puede pedir un admin (el helper aplica además su propio máximo).
    isolation_max_minutes: int = Field(default=240, ge=5, le=1440)
    isolation_default_minutes: int = Field(default=60, ge=5, le=1440)

    # --- Fase 7A: Analyst Tool Engine (docs/analyst-tool-engine.md) ------------------------
    # Encendido por defecto: las herramientas de lectura solo exponen lo que el rol ya puede
    # leer por la API. Apagado, la API responde 409 tools_disabled.
    analyst_tools_enabled: bool = True
    # Ejecuciones simultáneas por usuario y en todo el servidor (429 por encima).
    analyst_tools_max_concurrent_per_user: int = Field(default=3, ge=1, le=50)
    analyst_tools_max_concurrent: int = Field(default=12, ge=1, le=200)
    # Ejecuciones por usuario y minuto (vistas previas incluidas).
    analyst_tools_per_user_per_minute: int = Field(default=60, ge=1, le=10_000)
    # Tamaño máximo de la salida guardada; una salida mayor se guarda como `truncated`.
    analyst_tools_result_max_kb: int = Field(default=256, ge=16, le=2048)
    # Plazo para confirmar una vista previa de una herramienta de acción.
    analyst_tools_preview_ttl_minutes: int = Field(default=15, ge=1, le=240)
    # Días de historial de ejecuciones. Null = se conserva todo (evidencia SOC).
    analyst_tools_retention_days: int | None = Field(default=None, ge=7, le=3650)

    # --- Fase 7E: Network Detection & Response (docs/fase-7e.md) ---------------------------
    # Nada captura hasta que un admin aprueba una configuración por sensor (ndr:manage); estos
    # ajustes acotan lo que el servidor acepta y cuánto conserva. Ingesta: lotes por sensor y
    # minuto (429 con Retry-After; el sensor reintenta desde su spool).
    ndr_ingest_max_per_minute: int = Field(default=120, ge=1, le=6000)
    # Registros por lote que el servidor ordena al sensor y acepta (flujos + metadatos). El
    # sensor parte además por bytes para no superar SENSOR_MAX_REQUEST_KB.
    ndr_max_records_per_batch: int = Field(default=1000, ge=50, le=10_000)
    # Retención (días). Los flujos son lo voluminoso; los metadatos agregados crecen con la
    # diversidad de la red. Null = sin purga (no recomendado para flujos).
    ndr_flow_retention_days: int | None = Field(default=7, ge=1, le=3650)
    ndr_observation_retention_days: int | None = Field(default=30, ge=1, le=3650)
    ndr_batch_retention_days: int | None = Field(default=7, ge=1, le=3650)
    # Fase 7E.2: anomalías CERRADAS (resueltas o falso positivo) y asociaciones IP-MAC sin
    # actividad. Las activas nunca se purgan.
    ndr_anomaly_retention_days: int | None = Field(default=180, ge=7, le=3650)
    ndr_binding_retention_days: int | None = Field(default=30, ge=1, le=3650)
    # Fase 7E.3: job ndr-engine (líneas base horarias y beaconing sobre flujos guardados).
    # 0 = desactivado. Las horas ya agregadas no se repiten (cursor en ndr_engine_cursors).
    ndr_engine_interval_seconds: int = Field(default=300, ge=0, le=3600)
    # Horas aprendidas antes de que la línea base pueda alertar: con menos, la media y la
    # desviación no son representativas y cualquier pico sería un falso positivo.
    ndr_baseline_min_samples: int = Field(default=24, ge=3, le=24 * 60)

    # --- Fase 7F: integración SIEM (docs/fase-7f.md) --------------------------------------
    # Nada entra hasta que un admin registra y habilita una fuente (siem:manage). Lotes por
    # sensor y minuto (429 con Retry-After; el sensor reintenta desde su spool).
    siem_ingest_max_per_minute: int = Field(default=120, ge=1, le=6000)
    # Registros por lote que el servidor ordena al sensor y acepta. El sensor parte además por
    # bytes para no superar SENSOR_MAX_REQUEST_KB.
    siem_max_records_per_batch: int = Field(default=1000, ge=10, le=5000)
    # Tamaño máximo de UN registro (línea Syslog o JSON). Lo mayor se rechaza (too_large).
    siem_max_record_bytes: int = Field(default=16_384, ge=1024, le=65_536)
    # Cuota por defecto de una fuente nueva (eventos por minuto); cada fuente puede tener la
    # suya. Por encima, 429 siem_quota: backpressure hacia el sensor, nunca pérdida silenciosa.
    siem_default_events_per_minute: int = Field(default=6000, ge=1, le=600_000)
    # Retención (días) de eventos y recibos de lote. Una fuente puede acortar o alargar la de
    # sus eventos. Null = sin purga por edad (sigue aplicando SIEM_MAX_STORED_EVENTS).
    siem_event_retention_days: int | None = Field(default=30, ge=1, le=3650)
    siem_batch_retention_days: int | None = Field(default=7, ge=1, le=3650)
    # Tope de almacenamiento: por encima, la purga borra los eventos más antiguos (por lotes).
    # 0 = sin tope (no recomendado en hardware modesto).
    siem_max_stored_events: int = Field(default=5_000_000, ge=0, le=1_000_000_000)
    # Bytes del registro original que se guardan como extracto de evidencia (0 = ninguno).
    # El hash SHA-256 del registro completo se guarda siempre.
    siem_raw_store_bytes: int = Field(default=2048, ge=0, le=8192)
    # Salud de las fuentes: sin reporte del receptor en este tiempo la fuente está offline;
    # con más retraso que este entre el evento y su recepción, degraded.
    siem_source_offline_minutes: int = Field(default=15, ge=2, le=1440)
    siem_lag_degraded_seconds: int = Field(default=900, ge=10, le=86_400)
    # Registros por importación manual desde el dashboard (además de MAX_REQUEST_BYTES).
    siem_upload_max_records: int = Field(default=5000, ge=1, le=50_000)
    # Fase 7F.6: búsqueda (hunting). Tiempo máximo de cada consulta en PostgreSQL
    # (statement_timeout local a la transacción), rango máximo de fechas y tope del recuento:
    # una búsqueda nunca puede recorrer la tabla entera ni bloquear la base.
    siem_search_timeout_ms: int = Field(default=5000, ge=100, le=60_000)
    siem_search_max_days: int = Field(default=31, ge=1, le=366)
    siem_search_count_cap: int = Field(default=10_000, ge=100, le=1_000_000)
    # Eventos por exportación de evidencia (fichero JSON con hashes).
    siem_export_max_events: int = Field(default=500, ge=1, le=5000)

    # --- Fase 7F.7: Live SOC (SSE, docs/fase-7f-live-soc.md) ------------------------------
    # Cada stream consulta la base con cursores por id (sin memoria compartida ni Redis:
    # funciona igual con varios workers). Intervalo de consulta, latido, duración máxima (el
    # cliente reconecta con Last-Event-ID y se revalida todo) y revalidación de la sesión.
    live_poll_interval_ms: int = Field(default=2000, ge=100, le=60_000)
    live_heartbeat_seconds: int = Field(default=15, ge=1, le=300)
    live_max_stream_seconds: int = Field(default=900, ge=1, le=86_400)
    live_revalidate_seconds: int = Field(default=30, ge=1, le=600)
    # Límites POR PROCESO (worker): streams por usuario y totales. 429 live_stream_limit.
    live_max_streams_per_user: int = Field(default=3, ge=1, le=50)
    live_max_streams: int = Field(default=50, ge=1, le=10_000)
    # Atraso máximo que se reenvía al reconectar; por encima se salta al presente y se avisa
    # (estado degraded con motivo backlog_skipped): nunca se acumula en memoria.
    live_backlog_limit: int = Field(default=500, ge=10, le=10_000)
    # Fase 7G.7: segundos que una conexión sigue buscando una fila con id menor que su cursor
    # que aún no estaba confirmada (huecos de commit). 0 desactiva el seguimiento.
    live_gap_seconds: int = Field(default=60, ge=0, le=600)

    # Logs: json (una línea por evento, para journald/SIEM) o text (lectura humana en consola).
    log_format: Literal["json", "text"] = "json"
    # Fichero de log con rotación propia (útil en Windows Server). Vacío: solo stdout, que en
    # Linux recoge journald con su propia rotación.
    log_file: str | None = None
    log_file_max_mb: int = Field(default=50, ge=1, le=10_000)
    log_file_backups: int = Field(default=10, ge=1, le=1000)

    # Métricas Prometheus en /api/v1/metrics. Apagadas por defecto. Encendidas solo responden
    # a direcciones de METRICS_ALLOWED_NETWORKS y, si hay METRICS_TOKEN, con ese Bearer.
    metrics_enabled: bool = False
    metrics_allowed_networks: str = "127.0.0.1,::1"
    metrics_token: SecretStr | None = Field(default=None, min_length=32)

    # Copias de seguridad (python -m app.cli backup). Directorio fuera del webroot y fuera
    # del repositorio; retención en días de los ficheros sentra-*.dump de ese directorio.
    backup_dir: str | None = None
    backup_retention_days: int = Field(default=14, ge=1, le=3650)
    # Carpeta de pg_dump/pg_restore si no están en PATH (p. ej. C:\Program Files\PostgreSQL\18\bin).
    pg_bin_dir: str | None = None
    # frontend/dist que sirve el reverse proxy; solo lo comprueba `production-check`.
    frontend_dist_dir: str | None = None

    @field_validator("network_response_protected_cidrs", "network_response_server_addresses")
    @classmethod
    def _check_network_response_lists(cls, value: str, info: ValidationInfo) -> str:
        for item in parse_name_list(value):
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError:
                setting = (info.field_name or "").upper()
                raise ValueError(f"{setting} has an invalid address: {item!r}") from None
        return value

    @field_validator("trusted_proxies", "metrics_allowed_networks")
    @classmethod
    def _check_networks(cls, value: str, info: ValidationInfo) -> str:
        parse_networks(value, (info.field_name or "").upper())
        return value

    @field_validator(
        "log_file",
        "backup_dir",
        "pg_bin_dir",
        "frontend_dist_dir",
        "report_output_dir",
        "snmp_credential_key_file",
        "nvd_api_key_file",
        "agent_artifacts_dir",
        mode="before",
    )
    @classmethod
    def _blank_paths(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip() or None
        return value

    @field_validator("agent_enrollment_key_expires_at", mode="before")
    @classmethod
    def _blank_key_expiry(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("agent_enrollment_key_expires_at")
    @classmethod
    def _aware_key_expiry(cls, value: datetime | None) -> datetime | None:
        # Una fecha sin zona sería ambigua (¿hora local del servidor o UTC?): se exige zona.
        if value is not None and value.tzinfo is None:
            raise ValueError("AGENT_ENROLLMENT_KEY_EXPIRES_AT must include a time zone")
        return value

    @field_validator(
        "report_retention_days",
        "discovery_observation_retention_days",
        "snmp_poll_interval_minutes",
        "snmp_history_retention_days",
        "wlan_history_retention_days",
        "analyst_tools_retention_days",
        mode="before",
    )
    @classmethod
    def _blank_report_retention(cls, value: object) -> object:
        # `REPORT_RETENTION_DAYS=` en .env significa "sin retención": se conserva todo.
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("report_output_dir")
    @classmethod
    def _check_report_output_dir(cls, value: str | None) -> str | None:
        # Ruta absoluta: una relativa dependería del directorio de arranque del servicio y
        # podría acabar dentro del repositorio o del webroot sin que nadie lo note.
        if value is not None and ("\x00" in value or not os.path.isabs(value)):
            raise ValueError("REPORT_OUTPUT_DIR must be an absolute path")
        return value

    @field_validator("agent_artifacts_dir")
    @classmethod
    def _check_agent_artifacts_dir(cls, value: str | None) -> str | None:
        # Absoluta por la misma razón que REPORT_OUTPUT_DIR: una relativa dependería del
        # directorio de arranque y podría resolverse dentro del repositorio o del webroot.
        if value is not None and ("\x00" in value or not os.path.isabs(value)):
            raise ValueError("AGENT_ARTIFACTS_DIR must be an absolute path")
        return value

    @field_validator("snmp_credential_key_file")
    @classmethod
    def _check_snmp_key_file(cls, value: str | None) -> str | None:
        # Absoluta por la misma razón que REPORT_OUTPUT_DIR: una relativa podría resolverse
        # dentro del repositorio y acabar versionada o servida.
        if value is not None and ("\x00" in value or not os.path.isabs(value)):
            raise ValueError("SNMP_CREDENTIAL_KEY_FILE must be an absolute path")
        return value

    @field_validator("snmp_credential_key_readers")
    @classmethod
    def _check_snmp_key_readers(cls, value: str) -> str:
        from app.core.file_acl import is_valid_sid

        for item in (part.strip() for part in value.split(",")):
            if item and not is_valid_sid(item):
                raise ValueError("SNMP_CREDENTIAL_KEY_READERS must be a comma separated SID list")
        return value

    @property
    def snmp_key_readers(self) -> tuple[str, ...]:
        return tuple(p.strip() for p in self.snmp_credential_key_readers.split(",") if p.strip())

    @field_validator("ai_redact")
    @classmethod
    def _check_ai_redact(cls, value: str) -> str:
        allowed = {"usernames", "hostnames", "ips", "paths", "owners"}
        unknown = set(parse_name_list(value.lower())) - allowed
        if unknown:
            raise ValueError(f"AI_REDACT has unknown values: {sorted(unknown)}")
        return value

    @field_validator("threat_intel_allowed_networks")
    @classmethod
    def _check_threat_intel_networks(cls, value: str) -> str:
        parse_lan_networks(value, "THREAT_INTEL_ALLOWED_NETWORKS")
        return value

    @field_validator("threat_intel_source_urls")
    @classmethod
    def _check_threat_intel_urls(cls, value: str) -> str:
        parse_source_urls(value)
        return value

    @field_validator("vuln_source_urls")
    @classmethod
    def _check_vuln_source_urls(cls, value: str) -> str:
        parse_source_urls(value, "VULN_SOURCE_URLS")
        return value

    @field_validator("vuln_source_auto_sync")
    @classmethod
    def _check_vuln_auto_sync(cls, value: str) -> str:
        unknown = set(parse_name_list(value.lower())) - {"nvd", "osv"}
        if unknown:
            raise ValueError(f"VULN_SOURCE_AUTO_SYNC has unknown sources: {sorted(unknown)}")
        return value

    @field_validator("vuln_osv_ecosystems")
    @classmethod
    def _check_osv_ecosystems(cls, value: str) -> str:
        from app.vulnerabilities.adapters.osv import DOWNLOAD_ECOSYSTEMS

        unknown = set(parse_name_list(value)) - set(DOWNLOAD_ECOSYSTEMS)
        if unknown:
            raise ValueError(f"VULN_OSV_ECOSYSTEMS has unsupported ecosystems: {sorted(unknown)}")
        return value

    @field_validator("nvd_api_key", mode="before")
    @classmethod
    def _blank_nvd_key(cls, value: object) -> object:
        # NVD_API_KEY= vacío en .env significa "sin API key" (límite público de NVD).
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("nvd_api_key_file")
    @classmethod
    def _check_nvd_key_file(cls, value: str | None) -> str | None:
        # Absoluta, como SNMP_CREDENTIAL_KEY_FILE: una relativa podría acabar en el repositorio.
        if value is not None and ("\x00" in value or not os.path.isabs(value)):
            raise ValueError("NVD_API_KEY_FILE must be an absolute path")
        return value

    @field_validator("ai_local_networks")
    @classmethod
    def _check_ai_local_networks(cls, value: str) -> str:
        parse_ai_local_networks(value)
        return value

    @field_validator("ai_model_directories")
    @classmethod
    def _check_ai_model_directories(cls, value: str) -> str:
        parse_model_directories(value)
        return value

    @field_validator("ai_performance_thresholds")
    @classmethod
    def _check_ai_performance_thresholds(cls, value: str) -> str:
        parse_performance_thresholds(value)
        return value

    @field_validator("ai_model_catalog_file", mode="before")
    @classmethod
    def _blank_catalog_file(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip() or None
        return value

    @field_validator("ai_base_url", "ai_model", mode="before")
    @classmethod
    def _blank_ai_values(cls, value: object) -> object:
        # `AI_BASE_URL=` en .env significa "sin configurar", no un valor inválido.
        if isinstance(value, str):
            value = value.strip().rstrip("/") if value.strip().startswith("http") else value.strip()
            return value or None
        return value

    @field_validator("agent_server_url", mode="before")
    @classmethod
    def _blank_server_url(cls, value: object) -> object:
        # `AGENT_SERVER_URL=` in .env means "not set", not an invalid URL.
        if isinstance(value, str):
            value = value.strip().rstrip("/")
            return value or None
        return value

    @field_validator("cors_origins")
    @classmethod
    def _check_cors_origins(cls, value: str) -> str:
        # Las peticiones del dashboard llevan la cookie de sesión (credenciales): un comodín
        # permitiría a cualquier web leer datos con la sesión del operador. Se exige la lista
        # explícita de orígenes.
        if "*" in value:
            raise ValueError("CORS_ORIGINS must list explicit origins; '*' is not allowed")
        return value

    @field_validator("alert_critical_events")
    @classmethod
    def _check_critical_events(cls, value: str) -> str:
        # Fail at startup instead of silently ignoring a misspelled rule.
        parse_critical_events(value)
        return value

    @model_validator(mode="after")
    def _check_detection(self) -> "Settings":
        # Import local: el catálogo de reglas importa modelos, que no deben cargarse al leer
        # la configuración en contextos ligeros (alembic, CLI).
        from app.detection.rules import RULE_IDS

        unknown = set(parse_name_list(self.detection_disabled_rules)) - RULE_IDS
        if unknown:
            raise ValueError(f"DETECTION_DISABLED_RULES has unknown rule ids: {sorted(unknown)}")
        longest = max(
            self.detection_auth_failure_window_minutes,
            self.detection_correlation_window_minutes,
            self.detection_change_window_minutes,
            self.detection_repeat_window_minutes,
        )
        # Una señal purgada antes de cerrar su ventana haría que la correlación no ocurriera.
        if self.detection_signal_retention_hours * 60 < longest:
            raise ValueError(
                "DETECTION_SIGNAL_RETENTION_HOURS must cover the longest detection window"
            )
        return self

    @field_validator("risk_level_thresholds")
    @classmethod
    def _check_risk_thresholds(cls, value: str) -> str:
        # Unos umbrales mal escritos pararían la API al arrancar, nunca se "arreglan" solos.
        parse_risk_thresholds(value)
        return value

    @model_validator(mode="after")
    def _check_asset_lifecycle(self) -> "Settings":
        # La purga no puede llegar antes que el propio "stale": un activo sería borrable sin
        # haber cumplido la política de inactividad.
        if self.discovered_purge_after_days * 24 < self.discovered_stale_after_hours:
            raise ValueError(
                "DISCOVERED_PURGE_AFTER_DAYS must not be shorter than DISCOVERED_STALE_AFTER_HOURS"
            )
        return self

    @model_validator(mode="after")
    def _check_ingest_quota(self) -> "Settings":
        # Fase 7D.2: la ráfaga de eventos debe cubrir el mayor reenvío normal de un ciclo del
        # agente (8 canales x 200 eventos en Windows, varios lotes de 500 en Linux). Si no, un
        # agente con atrasos reenviaría siempre desde el principio (los duplicados también
        # gastan cupo) y no avanzaría nunca.
        events = self.agent_quota_events_per_minute
        if events and events * self.agent_quota_burst_minutes < 2_500:
            raise ValueError(
                "AGENT_QUOTA_EVENTS_PER_MINUTE x AGENT_QUOTA_BURST_MINUTES must allow at least"
                " 2500 events (one agent backlog cycle)"
            )
        # Un cubo de bytes menor que el cuerpo máximo rechazaría para siempre una petición
        # legítima de tamaño máximo.
        for name in ("agent_quota_bytes_per_minute", "ingest_global_bytes_per_minute"):
            value = getattr(self, name)
            if value and value < self.max_request_bytes:
                raise ValueError(f"{name.upper()} must be 0 or >= MAX_REQUEST_BYTES")
        return self

    @model_validator(mode="after")
    def _check_discovery(self) -> "Settings":
        # Same rule as for alert lists: a bad allowlist stops the API at startup, it is
        # never silently ignored or "fixed" into something that might scan more.
        self.discovery_scope()
        parse_ports(self.discovery_ports)
        return self

    def discovery_scope(self) -> DiscoveryScope:
        return DiscoveryScope.parse(
            self.discovery_allowed_networks,
            self.discovery_excluded,
            self.discovery_max_hosts_per_network,
            self.discovery_allow_public_networks,
        )

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allowed_host_list(self) -> list[str]:
        return parse_name_list(self.allowed_hosts)

    @property
    def cookie_secure(self) -> bool:
        if self.session_cookie_secure is None:
            return self.is_production
        return self.session_cookie_secure

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def trusted_proxy_networks(self) -> tuple[AINetwork, ...]:
        return parse_networks(self.trusted_proxies, "TRUSTED_PROXIES")

    @property
    def metrics_networks(self) -> tuple[AINetwork, ...]:
        return parse_networks(self.metrics_allowed_networks, "METRICS_ALLOWED_NETWORKS")

    @property
    def effective_rate_limit_backend(self) -> Literal["memory", "database"]:
        if self.rate_limit_backend == "auto":
            return "database" if self.is_production else "memory"
        return self.rate_limit_backend


@lru_cache
def get_settings() -> Settings:
    return Settings()
