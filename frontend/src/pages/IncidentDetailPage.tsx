import { useCallback, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { aiApi, incidentsApi } from "../api/sentra";
import type { IncidentDetail, IncidentTask, IncidentUserRef, InsightKind } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { config } from "../config";
import { AIAnalyzePanel } from "../components/ai/AIAnalyzePanel";
import { IncidentActions, type RunAction } from "../components/incidents/IncidentActions";
import { IncidentStatusBadge, LevelBadge } from "../components/incidents/IncidentBadges";
import {
  AssetContextSummary,
  AssetsTab,
  AuditTab,
  DetectionsTab,
  EvidenceTab,
  NotesTab,
  RiskContributionsTable,
  TimelineTab,
} from "../components/incidents/IncidentTabs";
import { TasksSection } from "../components/incidents/CaseTasks";
import { NetworkControlsSection } from "../components/incidents/NetworkControls";
import { IncidentSoarSection } from "../components/soar/IncidentSoarSection";
import { GenerateReportLink } from "../components/reports/GenerateReportLink";
import { InvestigateButton } from "../components/response/InvestigateButton";
import { ErrorState, LoadingState } from "../components/StateViews";
import { errorMessage, formatDateTime, formatRelative } from "../lib/format";
import { formatEpss } from "../lib/threatIntel";
import {
  CONFIDENCE_LABELS,
  conflictInfo,
  formatDuration,
  RESOLUTION_LABELS,
  STATUS_LABELS,
  type ConflictInfo,
} from "../lib/incidents";
import { usePolling } from "../lib/usePolling";

type Tab =
  | "overview"
  | "timeline"
  | "evidence"
  | "detections"
  | "assets"
  | "tasks"
  | "controls"
  | "notes"
  | "ai"
  | "audit";

const TABS: { key: Tab; label: string }[] = [
  { key: "overview", label: "Resumen" },
  { key: "timeline", label: "Timeline" },
  { key: "evidence", label: "Evidencia" },
  { key: "detections", label: "Detecciones" },
  { key: "assets", label: "Activos" },
  { key: "tasks", label: "Tareas" },
  { key: "controls", label: "Controles de red" },
  { key: "notes", label: "Notas" },
  { key: "ai", label: "AI Insights" },
  { key: "audit", label: "Auditoría" },
];

const AI_TASKS: { task: IncidentTask; kind: InsightKind; label: string }[] = [
  { task: "summary", kind: "incident_summary", label: "Resumen" },
  { task: "timeline", kind: "incident_timeline", label: "Explicar timeline" },
  { task: "evidence", kind: "incident_evidence", label: "Explicar evidencia" },
  { task: "next_steps", kind: "incident_next_steps", label: "Siguientes pasos" },
];

function UserName({ user }: { user: IncidentUserRef | null }) {
  if (!user) return <span className="muted">—</span>;
  return (
    <span className={user.active ? "" : "muted"}>
      {user.username}
      {!user.active && " (desactivado)"}
    </span>
  );
}

function Overview({ incident }: { incident: IncidentDetail }) {
  const snapshot = incident.risk.snapshot;
  return (
    <>
      <section className="panel panel--padded">
        <h2>Descripción</h2>
        <p className="note-body">{incident.description || <span className="muted">Sin descripción.</span>}</p>
        <dl className="fields">
          <div className="field">
            <dt>Responsable</dt>
            <dd>
              <UserName user={incident.owner} />
              {incident.assigned_by && (
                <span className="muted small">
                  {" "}
                  · asignado por {incident.assigned_by.username} {formatRelative(incident.assigned_at)}
                </span>
              )}
            </dd>
          </div>
          <div className="field">
            <dt>Creado</dt>
            <dd>
              {formatDateTime(incident.created_at)} · <UserName user={incident.created_by} />
            </dd>
          </div>
          <div className="field">
            <dt>Última modificación</dt>
            <dd>
              {formatDateTime(incident.updated_at)} · <UserName user={incident.updated_by} />
            </dd>
          </div>
          <div className="field">
            <dt>Confianza</dt>
            <dd>
              {incident.confidence ? (
                CONFIDENCE_LABELS[incident.confidence]
              ) : (
                <span className="muted">Sin evidencia suficiente</span>
              )}
            </dd>
          </div>
          <div className="field">
            <dt>Primera / última señal</dt>
            <dd>
              {formatDateTime(incident.first_seen_at)} · {formatDateTime(incident.last_seen_at)}
            </dd>
          </div>
          <div className="field">
            <dt>Edad</dt>
            <dd>{formatDuration(incident.metrics.age_seconds)}</dd>
          </div>
          <div className="field">
            <dt>Tiempo hasta triage</dt>
            <dd>{formatDuration(incident.metrics.time_to_triage_seconds)}</dd>
          </div>
          <div className="field">
            <dt>Tiempo hasta resolución</dt>
            <dd>{formatDuration(incident.metrics.time_to_resolve_seconds)}</dd>
          </div>
          {incident.resolution_category && (
            <div className="field">
              <dt>Resolución</dt>
              <dd>
                {RESOLUTION_LABELS[incident.resolution_category]} · {formatDateTime(incident.resolved_at)} ·{" "}
                <UserName user={incident.resolved_by} />
                {incident.resolution_summary && <div className="note-body muted">{incident.resolution_summary}</div>}
              </dd>
            </div>
          )}
          {incident.duplicate_of && (
            <div className="field">
              <dt>Duplicado de</dt>
              <dd>
                <Link to={`/incidents/${incident.duplicate_of.incident_id}`}>
                  {incident.duplicate_of.key} · {incident.duplicate_of.title}
                </Link>
              </dd>
            </div>
          )}
          {incident.merged_into && (
            <div className="field">
              <dt>Fusionado en</dt>
              <dd>
                <Link to={`/incidents/${incident.merged_into.incident_id}`}>
                  {incident.merged_into.key} · {incident.merged_into.title}
                </Link>{" "}
                <span className="muted small">{formatDateTime(incident.merged_at)}</span>
              </dd>
            </div>
          )}
          {incident.merged_from.length > 0 && (
            <div className="field">
              <dt>Incidentes fusionados</dt>
              <dd>
                {incident.merged_from.map((link, index) => (
                  <span key={link.incident_id}>
                    {index > 0 && ", "}
                    <Link to={`/incidents/${link.incident_id}`}>{link.key}</Link>
                  </span>
                ))}
              </dd>
            </div>
          )}
        </dl>
      </section>

      {incident.asset_refs.some((a) => a.context) && (
        <section className="panel panel--padded" aria-label="Contexto de los activos">
          <h2>Contexto de los activos</h2>
          <p className="muted small">Contexto actual (Asset Context); el histórico está en la pestaña Activos.</p>
          <dl className="fields">
            {incident.asset_refs
              .filter((a) => a.context)
              .slice(0, 5)
              .map((asset) => (
                <div key={asset.asset_id} className="field">
                  <dt>
                    <Link to={`/assets/${asset.asset_id}?tab=context`}>{asset.name}</Link>
                  </dt>
                  <dd>
                    <AssetContextSummary context={asset.context} snapshot={null} resolved={null} />
                  </dd>
                </div>
              ))}
          </dl>
        </section>
      )}

      {incident.vulnerabilities.length > 0 && (
        <section className="panel panel--padded" aria-label="Vulnerabilidades">
          <h2>Vulnerabilidades ({incident.vulnerabilities_total})</h2>
          <p className="muted small">Snapshot al vincularlas y estado actual del finding.</p>
          <ul>
            {incident.vulnerabilities.map((v) => (
              <li key={v.finding_id}>
                {v.available ? (
                  <Link className="vuln-id" to={`/vulnerabilities/${v.finding_id}`}>
                    {v.vulnerability_id}
                  </Link>
                ) : (
                  <span className="vuln-id">{v.vulnerability_id}</span>
                )}{" "}
                {v.title} · {v.component} {v.installed_version ?? ""}
                {v.hostname && ` · ${v.hostname}`}
                <span className="muted small">
                  {" "}
                  · {v.severity}
                  {v.status ? ` · ${v.status}` : " · ya no existe"}
                  {intelText(v.intel_snapshot, v.resolved_intel_snapshot)}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {(incident.threat_matches?.length ?? 0) > 0 && (
        <section className="panel panel--padded" aria-label="Inteligencia de amenazas">
          <h2>Coincidencias de inteligencia ({incident.threat_matches_total ?? 0})</h2>
          <p className="muted small">
            Snapshot al vincularlas y estado actual. Una coincidencia no confirma un compromiso.
          </p>
          <ul>
            {(incident.threat_matches ?? []).map((m) => (
              <li key={m.match_id}>
                {m.available ? (
                  <Link className="mono" to={`/threat-intel/matches/${m.match_id}`}>
                    {m.indicator_value}
                  </Link>
                ) : (
                  <span className="mono">{m.indicator_value}</span>
                )}{" "}
                {m.observed_value !== m.indicator_value && <span className="mono">({m.observed_value})</span>}
                {m.hostname && ` · ${m.hostname}`}
                <span className="muted small">
                  {" "}
                  · {m.classification} según {m.source_name}
                  {m.status ? ` · ${m.status}` : " · ya no existe"}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="panel panel--padded" aria-label="Riesgo">
        <h2>Riesgo</h2>
        <p className="muted small">
          Leído del Risk Engine (no se recalcula aquí). Snapshot del caso:{" "}
          {snapshot.score !== null
            ? `${snapshot.score} (${snapshot.level ?? "—"}, confianza ${snapshot.confidence ?? "—"}) · ${formatDateTime(snapshot.taken_at)}`
            : "sin riesgo evaluado al crear/resolver"}
        </p>
        {incident.risk.assets.length === 0 ? (
          <p className="muted">Sin activos con riesgo evaluado.</p>
        ) : (
          incident.risk.assets.map((asset) => (
            <div key={asset.asset_id}>
              <h3 className="small">
                <Link to={`/assets/${asset.asset_id}?tab=risk`}>{asset.name}</Link>{" "}
                {asset.evaluated ? (
                  <span className="muted">
                    · {asset.score} ({asset.level}, confianza {asset.confidence}) · calculado{" "}
                    {formatRelative(asset.calculated_at)}
                  </span>
                ) : (
                  <span className="muted">· aún no evaluado</span>
                )}
              </h3>
              {asset.evaluated && <RiskContributionsTable items={asset.top_contributors} assetId={asset.asset_id} />}
            </div>
          ))
        )}
      </section>
    </>
  );
}

function IncidentAI({ incident }: { incident: IncidentDetail }) {
  const [task, setTask] = useState<IncidentTask>("summary");
  const current = AI_TASKS.find((t) => t.task === task) ?? { task: "summary", kind: "incident_summary", label: "Resumen" };
  return (
    <>
      <div className="segmented" role="group" aria-label="Tipo de análisis">
        {AI_TASKS.map((t) => (
          <button
            key={t.task}
            type="button"
            className={`segmented__item${task === t.task ? " segmented__item--active" : ""}`}
            aria-pressed={task === t.task}
            onClick={() => setTask(t.task)}
          >
            {t.label}
          </button>
        ))}
      </div>
      <AIAnalyzePanel
        key={current.task}
        title={`IA · ${current.label}`}
        buttonLabel="Analizar con IA"
        kind={current.kind}
        incidentId={incident.incident_id}
        run={(refresh) => aiApi.analyzeIncident(incident.incident_id, current.task, refresh)}
      />
      <p className="muted small">
        La IA solo lee el caso: no cambia estado, responsable, severidad, prioridad ni resolución.
      </p>
    </>
  );
}

function ConflictBanner({ info, onReload }: { info: ConflictInfo; onReload: () => void }) {
  return (
    <div className="banner banner--warn" role="alert">
      Otro operador{info.updatedBy ? ` (${info.updatedBy})` : ""} modificó este incidente
      {info.status ? ` (ahora ${STATUS_LABELS[info.status as keyof typeof STATUS_LABELS] ?? info.status})` : ""}. Tu
      cambio no se aplicó.{" "}
      <button type="button" className="button button--small" onClick={onReload}>
        Recargar
      </button>
    </div>
  );
}

export function IncidentDetailPage() {
  const { incidentId = "" } = useParams();
  const auth = useAuth();
  const [params, setParams] = useSearchParams();
  const requested = (params.get("tab") ?? "overview") as Tab;
  const tabs = TABS.filter((t) => t.key !== "ai" || auth.can("ai:use"));
  const tab: Tab = tabs.some((t) => t.key === requested) ? requested : "overview";
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string>();
  const [conflict, setConflict] = useState<ConflictInfo>();

  const fetchIncident = useCallback((signal: AbortSignal) => incidentsApi.get(incidentId, signal), [incidentId]);
  const { data: incident, error, loading, refresh } = usePolling(fetchIncident, config.refreshIntervalMs);

  const run: RunAction = useCallback(
    async (action) => {
      setBusy(true);
      setActionError(undefined);
      setConflict(undefined);
      try {
        await action();
        refresh();
        return true;
      } catch (err) {
        const info = conflictInfo(err);
        // 409 incident_conflict: nunca se reintenta solo ni se pisa el cambio del otro.
        if (info) setConflict(info);
        else setActionError(err instanceof Error ? errorMessage(err) : String(err));
        return false;
      } finally {
        setBusy(false);
      }
    },
    [refresh],
  );

  if (loading) return <LoadingState label="Cargando incidente…" />;
  if (!incident) {
    return (
      <div className="page">
        <Link to="/incidents" className="muted">
          ← Incidentes
        </Link>
        <ErrorState message={error ? errorMessage(error) : "Sin datos"} onRetry={refresh} />
      </div>
    );
  }

  const counts: Partial<Record<Tab, number>> = {
    detections: incident.detections_total,
    assets: incident.asset_refs.length,
    notes: incident.notes_total,
    // Solo lo pendiente: tareas activas y solicitudes de control abiertas.
    tasks: incident.tasks_open,
    controls: incident.network_controls_open,
  };
  return (
    <div className="page">
      <Link to="/incidents" className="muted">
        ← Incidentes
      </Link>
      <div className="page__header">
        <div>
          <h1>
            <span className="incident-key">{incident.key}</span> · {incident.title}
          </h1>
          <div className="detection-badges">
            <LevelBadge level={incident.severity} kind="severity" />
            <LevelBadge level={incident.priority} kind="priority" />
            <IncidentStatusBadge status={incident.status} />
            <span className="muted small">
              Responsable: <UserName user={incident.owner} />
            </span>
          </div>
        </div>
      </div>
      {error && (
        <div className="banner banner--warn" role="alert">
          Fallo al actualizar: {errorMessage(error)}. Se muestran los últimos datos recibidos.
        </div>
      )}
      {conflict && (
        <ConflictBanner
          info={conflict}
          onReload={() => {
            setConflict(undefined);
            refresh();
          }}
        />
      )}
      {actionError && (
        <div className="banner banner--warn" role="alert">
          {actionError}
        </div>
      )}
      {incident.status === "merged" && incident.merged_into && (
        <div className="banner" role="note">
          Este incidente se fusionó en{" "}
          <Link to={`/incidents/${incident.merged_into.incident_id}`}>{incident.merged_into.key}</Link>. Continúa el
          trabajo allí.
        </div>
      )}

      <IncidentActions incident={incident} run={run} busy={busy} />
      <div className="actions">
        <InvestigateButton
          incidentId={incident.incident_id}
          targets={incident.asset_refs
            .filter((a) => a.exists)
            .map((a) => ({ assetId: a.asset_id, label: a.primary_ip ? `${a.name} · ${a.primary_ip}` : a.name }))}
        />
        <GenerateReportLink type="incident" ids={{ incident_id: incident.incident_id }} />
      </div>

      <nav className="tabs" role="tablist" aria-label="Secciones del incidente">
        {tabs.map(({ key, label }) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            className={`tabs__item${tab === key ? " tabs__item--active" : ""}`}
            onClick={() => setParams(key === "overview" ? {} : { tab: key }, { replace: true })}
          >
            {label}
            {counts[key] !== undefined && <span className="tabs__count">{counts[key]}</span>}
          </button>
        ))}
      </nav>
      <div role="tabpanel">
        {tab === "overview" && <Overview incident={incident} />}
        {tab === "timeline" && <TimelineTab incident={incident} />}
        {tab === "evidence" && <EvidenceTab incident={incident} />}
        {tab === "detections" && <DetectionsTab incident={incident} />}
        {tab === "assets" && <AssetsTab incident={incident} />}
        {tab === "tasks" && <TasksSection incident={incident} onChanged={refresh} />}
        {tab === "controls" && (
          <>
            <IncidentSoarSection incident={incident} onChanged={refresh} />
            <NetworkControlsSection incident={incident} onChanged={refresh} />
          </>
        )}
        {tab === "notes" && <NotesTab incident={incident} run={run} />}
        {tab === "ai" && <IncidentAI incident={incident} />}
        {tab === "audit" && <AuditTab incident={incident} />}
      </div>
    </div>
  );
}

/** Explotación conocida (KEV) y EPSS al vincular el finding y, si cambió, al resolver el caso. */
function intelText(
  snapshot: Record<string, unknown> | null | undefined,
  resolved: Record<string, unknown> | null | undefined,
): string {
  const describe = (data: Record<string, unknown> | null | undefined): string | null => {
    if (!data) return null;
    const parts: string[] = [];
    if (data.known_exploited === true) parts.push("KEV");
    const epss = data.epss as Record<string, unknown> | undefined;
    if (epss && typeof epss.score === "number") parts.push(`EPSS ${formatEpss(epss.score)}`);
    return parts.length > 0 ? parts.join(", ") : "sin KEV/EPSS";
  };
  const atLink = describe(snapshot);
  const atResolve = describe(resolved);
  if (!atLink) return "";
  return atResolve && atResolve !== atLink ? ` · ${atLink} al vincular, ${atResolve} al resolver` : ` · ${atLink}`;
}
