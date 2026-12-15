"""Periodic in-process jobs.

A daemon thread per job inside the API process. Fase 4M: con varios workers (o dos
instancias por error) cada proceso arranca sus hilos, pero cada vuelta toma antes un
advisory lock de PostgreSQL por job (db/locks.py): solo una ejecución trabaja a la vez y
las demás se saltan esa vuelta. Si el proceso que tenía el lock muere, PostgreSQL lo libera
con su conexión y otro worker sigue en la siguiente vuelta.
"""

import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import Engine

from app.core.config import get_settings
from app.core.exceptions import ThreatIntelBusyError
from app.core.metrics import REGISTRY
from app.db.locks import JOB_LOCK_KEYS, singleton_lock
from app.db.session import get_engine, get_sessionmaker
from app.detection.config import DetectionConfig
from app.detection.engine import DetectionEngine
from app.models.discovery import DiscoveryTrigger
from app.risk.config import RiskConfig
from app.risk.engine import RiskEngine
from app.services.alert_service import AlertService, AlertThresholds
from app.services.asset_lifecycle_policy import LifecyclePolicy
from app.services.asset_lifecycle_service import AssetLifecycleService
from app.services.discovery_service import DiscoveryConfig, DiscoveryService
from app.services.retention_6e import purge_phase_6e
from app.services.retention_service import (
    RetentionPolicy,
    RetentionService,
    record_purge_audit,
)
from app.threat_intel.config import ThreatIntelConfig
from app.threat_intel.matching import SYSTEM as THREAT_INTEL_ACTOR
from app.threat_intel.matching import ThreatIntelMatcher
from app.threat_intel.sync import ThreatIntelSyncer
from app.vulnerabilities.engine import VulnerabilityConfig, VulnerabilityEngine

logger = logging.getLogger(__name__)


class PeriodicJob:
    def __init__(
        self,
        name: str,
        interval_seconds: float,
        job: Callable[[], None],
        stop: threading.Event | None = None,
        first_run_after: float | None = None,
        lock_engine: Callable[[], Engine] | None = get_engine,
    ) -> None:
        self._name = name
        self._interval = interval_seconds
        # Delay before the first run (default: one interval).
        self._first = interval_seconds if first_run_after is None else first_run_after
        self._job = job
        # Shared with long jobs (discovery) so shutdown interrupts them instead of waiting.
        self._stop = stop or threading.Event()
        self._thread = threading.Thread(target=self._loop, name=name, daemon=True)
        # Solo informativo (estado del scheduler en la web): próxima ejecución prevista y si
        # hay una en curso. La espera se cuenta desde el final de la ejecución anterior.
        self.next_run_at: datetime | None = None
        self.running = False
        # Advisory lock del job (Fase 4M). None: sin exclusión entre procesos (tests).
        self._lock_key = JOB_LOCK_KEYS.get(name)
        self._lock_engine = lock_engine

    @property
    def name(self) -> str:
        return self._name

    def run_once(self) -> str:
        """Una vuelta: "success", "failure" o "skipped" (otro proceso tiene el lock)."""
        started = time.perf_counter()
        result = "success"
        try:
            if self._lock_key is None or self._lock_engine is None:
                self._job()
            else:
                with singleton_lock(self._lock_engine, self._lock_key) as acquired:
                    if not acquired:
                        result = "skipped"
                    else:
                        self._job()
        except Exception:
            # A failing run (e.g. database briefly down) must not kill the thread;
            # the next run retries.
            logger.exception("background job failed", extra={"job": self._name})
            result = "failure"
        REGISTRY.observe_job(self._name, result, time.perf_counter() - started)
        return result

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=min(self._interval, 30) + 5)

    def _loop(self) -> None:
        delay = self._first
        self.next_run_at = datetime.now(UTC) + timedelta(seconds=delay)
        while not self._stop.wait(delay):
            delay = self._interval
            self.next_run_at = None
            self.running = True
            try:
                self.run_once()
            finally:
                self.running = False
                self.next_run_at = datetime.now(UTC) + timedelta(seconds=delay)


def sweep_offline_assets() -> None:
    """Periodic alert maintenance: offline detection and quiet event-based alerts."""
    thresholds = AlertThresholds.from_settings(get_settings())
    with get_sessionmaker()() as session:
        alerts = AlertService(session, thresholds)
        opened = alerts.sweep_offline()
        resolved = alerts.resolve_quiet_event_alerts()
    if opened:
        logger.info("offline alerts opened", extra={"count": opened})
    if resolved:
        logger.info("quiet event alerts resolved", extra={"count": resolved})


def record_enrollment_expirations() -> None:
    """Deja en auditoría los paquetes de enrolamiento que caducaron sin usarse.

    Solo registra: un token caducado ya no vale por su fecha, sin escribir nada. Barato (índice
    parcial sobre los paquetes pendientes) y acotado a 200 filas por pasada.
    """
    from app.services.enrollment_token_service import EnrollmentTokenService

    with get_sessionmaker()() as session:
        count = EnrollmentTokenService(session).record_expired()
    if count:
        logger.info("enrollment packages expired", extra={"count": count})


# Purga de señales: como mucho una vez cada SIGNAL_PURGE_EVERY (el job corre cada pocos s).
SIGNAL_PURGE_EVERY = timedelta(minutes=10)
_last_signal_purge: list[datetime] = []


def run_detection_engine() -> None:
    """Fase 4H: evalúa las señales que la ingesta dejó pendientes y purga las caducadas.

    Fuera de las peticiones de agentes: si una regla es lenta o falla, el heartbeat y la
    telemetría siguen igual (ver app/detection/engine.py).
    """
    settings = get_settings()
    config = DetectionConfig.from_settings(settings)
    with get_sessionmaker()() as session:
        engine = DetectionEngine(session, config, AlertThresholds.from_settings(settings))
        engine.process_pending()
        now = datetime.now(UTC)
        if not _last_signal_purge or now - _last_signal_purge[0] >= SIGNAL_PURGE_EVERY:
            _last_signal_purge[:] = [now]
            purged = engine.purge_signals(now)
            if purged:
                logger.info("detection signals purged", extra={"count": purged})


_last_risk_decay: list[datetime] = []


def run_risk_engine() -> None:
    """Fase 4I: crea filas de activos nuevos, procesa la cola de recálculo y aplica el decay.

    Cola (dirty_at) en cada vuelta; decay como mucho cada RISK_DECAY_INTERVAL_MINUTES. Cada
    pasada está acotada (lotes x MAX_BATCHES); lo que no cabe queda para la siguiente. Un
    fallo aquí lo registra PeriodicJob y la API sigue sirviendo el último riesgo guardado.
    """
    settings = get_settings()
    config = RiskConfig.from_settings(settings)
    with get_sessionmaker()() as session:
        engine = RiskEngine(session, config, AlertThresholds.from_settings(settings))
        engine.seed_missing()
        engine.process_dirty()
        now = datetime.now(UTC)
        if not _last_risk_decay or now - _last_risk_decay[0] >= config.decay_interval:
            _last_risk_decay[:] = [now]
            engine.process_decay(now)


# Refresco completo y caducidad de riesgos aceptados: como mucho cada VULN_REFRESH_EVERY.
VULN_REFRESH_EVERY = timedelta(minutes=10)
_last_vuln_refresh: list[datetime] = []


def run_vulnerability_engine() -> None:
    """Fase 5B: crea el estado de activos nuevos, procesa la cola y el refresco periódico.

    Cola (inventario, SO, puertos, contexto o catálogo cambiados) en cada vuelta; refresco
    completo y caducidad de riesgos aceptados como mucho cada VULN_REFRESH_EVERY. Cada
    pasada está acotada (lotes x MAX_BATCHES). Un fallo aquí lo registra PeriodicJob y la API
    sigue sirviendo los findings guardados.
    """
    settings = get_settings()
    config = VulnerabilityConfig.from_settings(settings)
    with get_sessionmaker()() as session:
        engine = VulnerabilityEngine(session, config, AlertThresholds.from_settings(settings))
        engine.seed_missing()
        engine.process_dirty()
        now = datetime.now(UTC)
        if not _last_vuln_refresh or now - _last_vuln_refresh[0] >= VULN_REFRESH_EVERY:
            _last_vuln_refresh[:] = [now]
            expired = engine.expire_accepted_audited(now)
            if expired:
                logger.info("accepted vulnerability risks expired", extra={"count": expired})
            engine.process_refresh(now)


def run_threat_intel() -> None:
    """Fase 5C: sincroniza las fuentes vencidas o pedidas y casa los IOCs con los datos locales.

    La descarga solo ocurre con THREAT_INTEL_SYNC_ENABLED=true (due_sources devuelve [] si no):
    instalación offline por defecto. Cada fuente toma además su propio advisory lock, así una
    importación manual por CLI de la misma fuente no se pisa con el job. Un fallo de una fuente
    queda en su fila (último error) y no impide el matching: se sigue usando lo ya guardado.
    """
    config = ThreatIntelConfig.from_settings(get_settings())
    with get_sessionmaker()() as session:
        syncer = ThreatIntelSyncer(session, config, lock_engine=get_engine)
        for source_id in syncer.due_sources(datetime.now(UTC)):
            try:
                outcome = syncer.sync(source_id, "scheduled", THREAT_INTEL_ACTOR)
            except ThreatIntelBusyError:
                continue
            if outcome.status == "failed":
                logger.warning(
                    "threat intel sync failed",
                    extra={"source": outcome.source_key, "error": outcome.error_code},
                )
        # El propio matcher deja constancia en el log de lo que crea.
        ThreatIntelMatcher(session, config).run()


def run_vulnerability_sources() -> None:
    """Fase 6C.4: sincroniza NVD/OSV pedidas por un admin o vencidas (VULN_SOURCE_AUTO_SYNC).

    Solo con VULN_SOURCE_SYNC_ENABLED=true (due_sources devuelve [] si no). Cada fuente tiene
    su propio advisory lock (la CLI no se pisa con el job). Un fallo queda en la fila de la
    fuente y en su historial; el catálogo anterior se sigue usando.
    """
    # Import local: el módulo arrastra los adapters y el cliente HTTP (solo si hay job).
    from app.core.exceptions import VulnerabilitySourceConflictError
    from app.vulnerabilities.source_sync import SYSTEM as SOURCES_ACTOR
    from app.vulnerabilities.source_sync import VulnerabilitySourceSyncer

    settings = get_settings()
    with get_sessionmaker()() as session:
        syncer = VulnerabilitySourceSyncer(session, settings, lock_engine=get_engine)
        for key in syncer.due_sources():
            try:
                outcome = syncer.sync(key, "scheduled", SOURCES_ACTOR)
            except VulnerabilitySourceConflictError:
                continue
            if outcome.status == "failed":
                logger.warning(
                    "vulnerability source sync failed",
                    extra={"source": outcome.source, "error": outcome.error_code},
                )


def purge_old_data() -> None:
    settings = get_settings()
    policy = RetentionPolicy.from_settings(settings)
    with get_sessionmaker()() as session:
        result = RetentionService(session, policy).purge()
        # Fase 6E: retenciones propias de los módulos nuevos (topología, DHCP, telemetría).
        # Cada una tiene su plazo y nunca borra lo preservado por incidentes o investigaciones.
        extra = purge_phase_6e(session, settings)
        # Fase 7A: historial de herramientas (opt-in; nunca lo vinculado a un caso).
        from app.services.tool_service import ToolEngine

        extra["tool_executions"] = ToolEngine(session, settings).purge()
        # Fase 7D.2: toda purga que borró algo queda en la auditoría (solo recuentos).
        record_purge_audit(session, {**result.counts(), **extra}, "scheduled")
    if any(extra.values()):
        logger.info("phase 6e data purged", extra={f"purged_{k}": v for k, v in extra.items()})
    if result.total:
        logger.info(
            "old data purged",
            extra={
                "telemetry_samples": result.telemetry_samples,
                "system_events": result.system_events,
                "asset_changes": result.asset_changes,
                "alerts": result.alerts,
                "detections": result.detections,
                "risk_snapshots": result.risk_snapshots,
                "discovery_observations": result.discovery_observations,
            },
        )


def run_asset_cleanup() -> None:
    """Fase 5C.2: borra, en un lote acotado, descubiertos que cumplen TODOS los gates.

    Solo existe con ASSET_AUTO_CLEANUP=true (apagado por defecto). Cada activo se revalida
    con su fila bloqueada como en un borrado manual y todo queda auditado como "system".
    Nunca toca activos gestionados ni monitorizados y nunca archiva.
    """
    settings = get_settings()
    with get_sessionmaker()() as session:
        service = AssetLifecycleService(
            session,
            timedelta(seconds=settings.heartbeat_timeout_seconds),
            LifecyclePolicy.from_settings(settings),
        )
        result = service.auto_cleanup(settings.asset_cleanup_batch_size)
        if result is None:
            return
        session.commit()
    logger.info(
        "automatic asset cleanup",
        extra={"deleted": result.succeeded, "skipped": result.skipped},
    )


def run_response_engine() -> None:
    """Fase 5D: caduca comandos de agente (TTL), cierra plazos vencidos y avanza playbooks.

    Solo trabaja sobre filas vivas (índices parciales) y en lotes acotados. Nunca lanza
    acciones nuevas por su cuenta: solo continúa playbooks que un usuario empezó.
    """
    from app.isolation.state import sweep_isolation
    from app.services.discovery_runner import get_discovery_runner
    from app.services.response_service import ResponseService

    with get_sessionmaker()() as session:
        counts = ResponseService(session, get_settings(), get_discovery_runner).sweep()
        # Fase 6E.7: sesiones de aislamiento cuyo comando acaba de cerrarse sin resultado.
        isolation = sweep_isolation(session)
        # Fase 7A: vistas previas de herramientas caducadas y ejecuciones interrumpidas.
        from app.services.tool_service import ToolEngine

        ToolEngine(session, get_settings()).sweep()
        # Fase 7A.6: solicitudes de control de red pendientes o aprobadas que caducaron.
        from app.services.case_operations_service import expire_controls

        expire_controls(session)
        # Fase 7G.2: controles de red v2 pendientes o aprobados con el plazo vencido.
        from app.services.network_response_service import expire_due

        expire_due(session)
        # Fase 7G.3: órdenes al equipo que terminaron sin resultado (failed o unknown).
        from app.netresponse.endpoint import sweep as sweep_netcontrol

        sweep_netcontrol(session)
        # Fase 7G.4: controles perimetrales (recuperación, caducidad, envíos y reversiones).
        # Las llamadas a los firewalls se hacen aquí, nunca dentro de una petición de la API.
        from app.netresponse.perimeter import process as process_perimeter

        process_perimeter(session, get_settings())
    if any(counts[key] for key in ("expired", "timed_out", "cancelled", "redelivered")):
        logger.info("response sweep", extra={f"response_{k}": v for k, v in counts.items()})
    if any(isolation.values()):
        logger.warning("isolation sweep", extra={f"isolation_{k}": v for k, v in isolation.items()})


def run_sensor_maintenance() -> None:
    """Fase 5F: caduca jobs de sensor sin empezar, devuelve a la cola leases no confirmados
    y falla (sin conclusiones negativas) los jobs cuyo sensor dejó de responder."""
    from app.dhcp.service import schedule_due_reads
    from app.services.sensor_service import run_sensor_maintenance as sweep_sensors

    with get_sessionmaker()() as session:
        sweep_sensors(session)
        # Fase 6E.2: lecturas periódicas de las fuentes DHCP de sensor (poll_interval_minutes).
        schedule_due_reads(session, get_settings())


def run_ndr_engine() -> None:
    """Fase 7E.3: agrega las horas completas de flujos NDR contra las líneas base por equipo y
    busca beaconing. Solo lee flujos ya guardados; sin sensores NDR no hay nada que hacer."""
    from app.ndr.engine import run_ndr_engine as evaluate

    with get_sessionmaker()() as session:
        result = evaluate(session, get_settings())
    if result["beacons"]:
        logger.info(
            "ndr engine", extra={"ndr_hours": result["hours"], "ndr_beacons": result["beacons"]}
        )


def run_network_maintenance() -> None:
    """Fase 6B: encola las consultas SNMP periódicas vencidas (SNMP_POLL_INTERVAL_MINUTES) y
    aplica la retención opt-in del historial de red (SNMP_HISTORY_RETENTION_DAYS) y, desde la
    Fase 6C.3, la del inventario Wi-Fi (WLAN_HISTORY_RETENTION_DAYS)."""
    from app.services.network_jobs import run_network_maintenance as maintain

    with get_sessionmaker()() as session:
        maintain(session, get_settings())


def run_topology_builder() -> None:
    """Fase 6D: reconstruye la topología de los sites activos cuya última reconstrucción es
    más antigua que TOPOLOGY_REBUILD_INTERVAL_MINUTES (0 = desactivado, sin job).

    Solo relee evidencia ya guardada (no consulta la red). Cada site toma además su propio
    lock de transacción: una reconstrucción manual en curso hace que el job salte ese site.
    """
    from app.topology.service import run_scheduled_rebuilds

    with get_sessionmaker()() as session:
        rebuilt = run_scheduled_rebuilds(session, get_settings())
    if rebuilt:
        logger.info("topology rebuilt", extra={"sites": rebuilt})


def run_report_worker() -> None:
    """Fase 5E: genera los informes pendientes (acotado por vuelta) y aplica la retención.

    Una sola ejecución a la vez en todo el despliegue (advisory lock del job). Cada informe
    tiene su propio plazo (REPORT_JOB_TIMEOUT_SECONDS) y su lease: si el proceso muere, la
    siguiente vuelta lo marca failed (report_interrupted) en vez de dejarlo running.
    """
    from app.services.report_service import ReportWorker

    counts = ReportWorker(get_engine(), get_settings()).run_once()
    if any(counts.values()):
        logger.info("report worker", extra={f"reports_{k}": v for k, v in counts.items()})


def discovery_job(stop: threading.Event) -> Callable[[], None]:
    """Periodic discovery over every allowed network; `stop` cancels a run in progress."""

    def run() -> None:
        settings = get_settings()
        service = DiscoveryService(
            get_sessionmaker(),
            DiscoveryConfig.from_settings(settings),
            AlertThresholds.from_settings(settings),
            cancel=stop,
        )
        service.run(trigger=DiscoveryTrigger.SCHEDULED, via="scheduler")

    return run
