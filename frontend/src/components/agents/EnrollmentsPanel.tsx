import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { consoleApi } from "../../api/sentra";
import type {
  ConsoleInfo,
  EnrollmentArchitecture,
  EnrollmentPlatform,
  EnrollmentToken,
  PlatformTarget,
} from "../../api/types";
import { config } from "../../config";
import { errorMessage, formatDateTime, formatRelative } from "../../lib/format";
import { isPackageHostname, packageConfName, packageInstallSteps } from "../../lib/install";
import { saveBlob } from "../../lib/reports";
import { usePolling } from "../../lib/usePolling";
import { useSite } from "../../site/SiteContext";
import { ConfirmDialog, Modal } from "../Modal";
import { EmptyState, ErrorState, LoadingState } from "../StateViews";
import { platformLabel, TokenStateBadge } from "./AgentBadges";

/**
 * Enrolamiento individualizado por equipo (docs/agent-enrollment.md).
 *
 * Seguridad en la interfaz (el backend es quien decide; esto solo evita filtraciones):
 * - El ZIP con el token temporal llega como bytes y se entrega al navegador para guardarlo
 *   con un enlace temporal. No se guarda en el estado de React ni en ningún almacenamiento
 *   del navegador, no se muestra y no hay forma de volver a descargarlo.
 * - El listado y el detalle nunca contienen el token: el servidor solo guarda su hash.
 * - Las acciones solo se muestran con enrollment:manage, pero el backend responde 403 a
 *   cualquier otro rol aunque alguien fuerce la petición.
 */

const ACTION_LABELS: Record<string, string> = {
  enrollment_created: "Creado",
  enrollment_package_delivered: "Paquete entregado",
  enrollment_rejected: "Intento rechazado",
  enrollment_consumed: "Consumido: agente registrado",
  enrollment_expired: "Caducado sin usar",
  enrollment_token_revoked: "Revocado",
  enrollment_reissued: "Sustituido por uno nuevo",
};

const REASON_LABELS: Record<string, string> = {
  expired: "caducado",
  consumed: "ya usado",
  revoked: "revocado",
  hostname_mismatch: "hostname distinto",
  platform_mismatch: "plataforma distinta",
  architecture_mismatch: "arquitectura distinta",
  issuer_not_authorized: "el administrador emisor ya no está autorizado",
  site_not_active: "site no activo",
  insecure_transport: "sin HTTPS",
  agent_recovery_required: "el equipo ya tiene identidad: requiere recuperación",
  reissued: "sustituido",
};

const ARCH_LABELS: Record<string, string> = {
  x64: "x64",
  amd64: "amd64",
  arm64: "ARM64",
  x86_64: "Intel x86_64",
};

/** Segundos restantes hasta `expiresAt` (0 si ya pasó). */
export function secondsLeft(expiresAt: string, now: number): number {
  return Math.max(0, Math.floor((new Date(expiresAt).getTime() - now) / 1000));
}

export function formatCountdown(seconds: number): string {
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return `${minutes}:${String(rest).padStart(2, "0")}`;
}

function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return undefined;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active]);
  return now;
}

interface Delivered {
  filename: string;
  sha256: string | undefined;
  expiresAt: string | undefined;
  platform: EnrollmentPlatform;
  architecture: string;
  hostname: string;
}

export function EnrollmentsPanel({ info, onChanged }: { info: ConsoleInfo; onChanged: () => void }) {
  const fetchList = useCallback((signal: AbortSignal) => consoleApi.listEnrollmentPackages(signal), []);
  const list = usePolling(fetchList, config.refreshIntervalMs);
  const fetchPlatforms = useCallback((signal: AbortSignal) => consoleApi.enrollmentPlatforms(signal), []);
  const platforms = usePolling(fetchPlatforms, 5 * 60_000);
  const [creating, setCreating] = useState(false);
  const [detailId, setDetailId] = useState<string>();
  const [revoking, setRevoking] = useState<EnrollmentToken>();
  const [reissuing, setReissuing] = useState<EnrollmentToken>();
  const [delivered, setDelivered] = useState<Delivered>();
  const items = useMemo(() => list.data?.items ?? [], [list.data]);
  const now = useNow(items.some((item) => item.state === "active"));
  const refreshList = list.refresh;
  const changed = useCallback(() => {
    refreshList();
    onChanged();
  }, [refreshList, onChanged]);

  return (
    <section className="panel" aria-label="Enrolamientos por equipo">
      <div className="panel__toolbar">
        <div>
          <h2>Enrolamientos por equipo</h2>
          <p className="muted small">
            Paquete individual para un equipo concreto: plataforma, arquitectura y hostname fijados, un solo
            uso. La vigencia de {platforms.data?.ttl_minutes ?? 15} minutos empieza al generarlo, no al
            ejecutar el instalador. El token no se puede volver a descargar.
          </p>
        </div>
        <button type="button" className="button button--primary nowrap" onClick={() => setCreating(true)}>
          + Nuevo enrolamiento
        </button>
      </div>

      {delivered && (
        <DeliveredNotice delivered={delivered} now={now} onDismiss={() => setDelivered(undefined)} />
      )}

      {items.length > 0 ? (
        <div className="table-wrap">
          <table className="table table--compact">
            <thead>
              <tr>
                <th>Equipo</th>
                <th>Plataforma</th>
                <th>Site</th>
                <th>Responsable</th>
                <th>Emitido</th>
                <th>Restante</th>
                <th>Estado</th>
                <th>Agente</th>
                <th aria-label="Acciones" />
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.token_id}>
                  <td>
                    <span className="strong">{item.display_name ?? item.expected_hostname}</span>
                    <div className="mono small muted">{item.expected_hostname}</div>
                    {item.label && <span className="badge badge--muted">{item.label}</span>}
                  </td>
                  <td>
                    {platformLabel(item.expected_platform)}{" "}
                    {ARCH_LABELS[item.expected_architecture ?? ""] ?? item.expected_architecture}
                  </td>
                  <td className="small">{item.site_name ?? <span className="muted">por defecto</span>}</td>
                  <td className="small">{item.created_by ?? "—"}</td>
                  <td title={formatDateTime(item.created_at)}>{formatRelative(item.created_at)}</td>
                  <td>
                    {item.state === "active" ? (
                      <span className="mono" aria-label={`Caduca en ${formatCountdown(secondsLeft(item.expires_at, now))}`}>
                        {formatCountdown(secondsLeft(item.expires_at, now))}
                      </span>
                    ) : (
                      <span className="muted small" title={formatDateTime(item.expires_at)}>
                        —
                      </span>
                    )}
                  </td>
                  <td>
                    <TokenStateBadge state={item.state} />
                  </td>
                  <td>
                    {item.last_asset_id ? (
                      <Link to={`/assets/${item.last_asset_id}`}>Ver activo</Link>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td className="nowrap">
                    <button type="button" className="button button--small" onClick={() => setDetailId(item.token_id)}>
                      Detalles
                    </button>{" "}
                    {item.state === "active" && (
                      <button
                        type="button"
                        className="button button--small button--danger"
                        onClick={() => setRevoking(item)}
                      >
                        Revocar
                      </button>
                    )}{" "}
                    {item.state !== "consumed" && (
                      <button type="button" className="button button--small" onClick={() => setReissuing(item)}>
                        Generar nuevo
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : list.loading ? (
        <LoadingState label="Cargando enrolamientos…" />
      ) : list.error ? (
        <ErrorState message={errorMessage(list.error)} onRetry={list.refresh} />
      ) : (
        <EmptyState title="Sin enrolamientos">
          Pulsa «Nuevo enrolamiento» para generar el paquete de un equipo concreto.
        </EmptyState>
      )}

      {creating && (
        <CreateEnrollmentDialog
          info={info}
          targets={platforms.data?.targets}
          lockedServerUrl={platforms.data?.server_url_locked ? platforms.data.server_url : null}
          onClose={() => setCreating(false)}
          onDelivered={(result) => {
            setCreating(false);
            setDelivered(result);
            changed();
          }}
        />
      )}
      {detailId && <EnrollmentDetailDialog enrollmentId={detailId} onClose={() => setDetailId(undefined)} />}
      {revoking && (
        <ConfirmDialog
          title="Revocar enrolamiento pendiente"
          confirmLabel="Revocar enrolamiento"
          danger
          onClose={() => setRevoking(undefined)}
          onConfirm={async () => {
            await consoleApi.revokeEnrollmentToken(revoking.token_id);
            changed();
          }}
        >
          <p>
            El paquete de {revoking.display_name ?? revoking.expected_hostname} dejará de servir inmediatamente.
            Revocar un enrolamiento pendiente no afecta a ningún agente ya registrado (eso es «Revocar agente»).
          </p>
        </ConfirmDialog>
      )}
      {reissuing && (
        <ConfirmDialog
          title="Generar un enrolamiento nuevo"
          confirmLabel="Generar y descargar"
          onClose={() => setReissuing(undefined)}
          onConfirm={async () => {
            const file = await consoleApi.reissueEnrollmentPackage(reissuing.token_id);
            saveBlob(file.blob, file.filename ?? "SENTRA-Agent.zip");
            setDelivered({
              filename: file.filename ?? "SENTRA-Agent.zip",
              sha256: file.sha256,
              expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(),
              platform: (reissuing.expected_platform ?? "windows") as EnrollmentPlatform,
              architecture: reissuing.expected_architecture ?? "",
              hostname: reissuing.expected_hostname ?? "",
            });
            changed();
          }}
        >
          <p>
            Se emitirá un paquete nuevo para {reissuing.expected_hostname} con el mismo alcance y otros 15 minutos
            de vigencia. {reissuing.state === "active" && "El paquete actual se revoca en el mismo paso."} El
            anterior nunca se reactiva ni se prorroga.
          </p>
        </ConfirmDialog>
      )}
    </section>
  );
}

function DeliveredNotice({ delivered, now, onDismiss }: { delivered: Delivered; now: number; onDismiss: () => void }) {
  const confName = packageConfName(delivered.hostname);
  const steps = packageInstallSteps({
    platform: delivered.platform,
    filename: confName,
    arch: delivered.architecture === "x86_64" ? "x86_64" : "arm64",
    linuxArch: delivered.architecture === "arm64" ? "arm64" : "amd64",
  });
  return (
    <div className="banner banner--ok stack" role="status">
      <div>
        <strong>Paquete descargado:</strong> <span className="mono">{delivered.filename}</span>
        {delivered.expiresAt && ` (caduca en ${formatCountdown(secondsLeft(delivered.expiresAt, now))})`}.
        Trátalo como una credencial hasta que se use o caduque: es de un solo uso y solo vale para{" "}
        <span className="mono">{delivered.hostname}</span>.
      </div>
      {delivered.sha256 && (
        <div className="small">
          SHA-256 del ZIP: <span className="mono">{delivered.sha256}</span> (integridad; no prueba autenticidad).
        </div>
      )}
      <ol className="small">
        <li>Copia el ZIP al equipo por un canal privado y descomprímelo.</li>
        {steps.map((step) => (
          <li key={step.title}>
            {step.title}: <code>{step.command}</code>
          </li>
        ))}
      </ol>
      <div>
        <button type="button" className="button button--small" onClick={onDismiss}>
          Entendido
        </button>
      </div>
    </div>
  );
}

const PLATFORM_ORDER: EnrollmentPlatform[] = ["windows", "linux", "macos"];

function CreateEnrollmentDialog({
  info,
  targets,
  lockedServerUrl,
  onClose,
  onDelivered,
}: {
  info: ConsoleInfo;
  targets: PlatformTarget[] | undefined;
  lockedServerUrl: string | null;
  onClose: () => void;
  onDelivered: (result: Delivered) => void;
}) {
  const site = useSite();
  const assignableSites = site.sites.filter((s) => s.status === "active" && !s.is_default);
  const [displayName, setDisplayName] = useState("");
  const [hostname, setHostname] = useState("");
  const [platform, setPlatform] = useState<EnrollmentPlatform>("windows");
  const [architecture, setArchitecture] = useState<string>("x64");
  const [siteId, setSiteId] = useState("");
  const [label, setLabel] = useState("");
  const [note, setNote] = useState("");
  const [serverUrl, setServerUrl] = useState(lockedServerUrl ?? info.suggested_server_urls[0] ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const forPlatform = (targets ?? []).filter((t) => t.platform === platform);
  const selected = forPlatform.find((t) => t.architecture === architecture);
  const hostnameValid = isPackageHostname(hostname);
  const canSubmit =
    !busy && displayName.trim().length > 0 && hostnameValid && !!selected?.supported && (!!lockedServerUrl || !!serverUrl.trim());

  const choosePlatform = (value: EnrollmentPlatform) => {
    setPlatform(value);
    const first = (targets ?? []).find((t) => t.platform === value && t.supported);
    setArchitecture(first?.architecture ?? "");
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!canSubmit) return;
    setBusy(true);
    setError(undefined);
    try {
      const file = await consoleApi.createEnrollmentPackage({
        display_name: displayName.trim(),
        platform,
        architecture: architecture as EnrollmentArchitecture,
        hostname: hostname.trim(),
        ...(lockedServerUrl ? {} : { server_url: serverUrl.trim() }),
        ...(siteId ? { site_id: siteId } : {}),
        ...(label.trim() ? { label: label.trim() } : {}),
        ...(note.trim() ? { note: note.trim() } : {}),
      });
      const filename = file.filename ?? "SENTRA-Agent.zip";
      // El ZIP pasa directo al navegador; ningún estado de React conserva sus bytes.
      saveBlob(file.blob, filename);
      onDelivered({
        filename,
        sha256: file.sha256,
        expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(),
        platform,
        architecture,
        hostname: hostname.trim(),
      });
    } catch (err) {
      setError(errorMessage(err instanceof Error ? err : new Error(String(err))));
      setBusy(false);
    }
  };

  return (
    <Modal title="Nuevo enrolamiento por equipo" onClose={busy ? () => undefined : onClose} wide>
      <form className="stack" onSubmit={submit} aria-label="Nuevo enrolamiento">
        <p className="muted small">
          Se generará un ZIP con el instalador (si este servidor lo tiene configurado), un manifiesto de
          integridad y una credencial temporal de un solo uso válida solo para este equipo. Caduca a los 15
          minutos de generarlo.
        </p>
        <div className="form-grid">
          <label className="form-field">
            <span>Nombre descriptivo del equipo</span>
            <input
              className="input"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              maxLength={120}
              required
              autoComplete="off"
            />
          </label>
          <label className="form-field">
            <span>Hostname esperado</span>
            <input
              className="input"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              maxLength={253}
              required
              spellCheck={false}
              autoComplete="off"
              aria-invalid={hostname.length > 0 && !hostnameValid}
              aria-describedby="enrollment-hostname-help"
            />
            <span id="enrollment-hostname-help" className="muted small">
              Exactamente lo que devuelve <code>hostname</code> en el equipo (sin espacios). Coincidir no prueba
              la identidad física del equipo: solo evita asignaciones equivocadas.
            </span>
          </label>
          <label className="form-field">
            <span>Plataforma</span>
            <select
              className="input input--select"
              value={platform}
              onChange={(e) => choosePlatform(e.target.value as EnrollmentPlatform)}
            >
              {PLATFORM_ORDER.map((p) => (
                <option key={p} value={p}>
                  {platformLabel(p)}
                </option>
              ))}
            </select>
          </label>
          <label className="form-field">
            <span>Arquitectura</span>
            <select
              className="input input--select"
              value={architecture}
              onChange={(e) => setArchitecture(e.target.value)}
              disabled={!targets}
            >
              {forPlatform.map((t) => (
                <option key={t.architecture} value={t.architecture} disabled={!t.supported}>
                  {ARCH_LABELS[t.architecture] ?? t.architecture}
                  {!t.supported ? " (no disponible)" : !t.verified ? " (sin verificar)" : ""}
                </option>
              ))}
            </select>
          </label>
          {assignableSites.length > 0 && (
            <label className="form-field">
              <span>Site</span>
              <select className="input input--select" value={siteId} onChange={(e) => setSiteId(e.target.value)}>
                <option value="">{site.defaultSite ? `${site.defaultSite.name} (por defecto)` : "Site por defecto"}</option>
                {assignableSites.map((s) => (
                  <option key={s.site_id} value={s.site_id}>
                    {s.name}
                  </option>
                ))}
              </select>
            </label>
          )}
          <label className="form-field">
            <span>Etiqueta (opcional)</span>
            <input className="input" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={64} />
          </label>
        </div>
        <label className="form-field">
          <span>Observaciones (opcional)</span>
          <input className="input" value={note} onChange={(e) => setNote(e.target.value)} maxLength={200} />
        </label>
        <label className="form-field">
          <span>Servidor SENTRA autorizado</span>
          <input
            className="input"
            value={lockedServerUrl ?? serverUrl}
            onChange={(e) => setServerUrl(e.target.value)}
            readOnly={!!lockedServerUrl}
            spellCheck={false}
            autoComplete="off"
            placeholder="https://sentra.example.local"
          />
          <span className="muted small">
            {lockedServerUrl
              ? "Fijado por el servidor (AGENT_SERVER_URL): es la única conexión autorizada."
              : "Solo https:// y nunca localhost. En producción el servidor exige AGENT_SERVER_URL."}
          </span>
        </label>
        {selected && (
          <div className={`banner${selected.verified ? "" : " banner--warn"}`} role="status">
            {selected.note} Formatos: {selected.formats.join(", ") || "ninguno"}.{" "}
            {selected.installer_available
              ? `El ZIP incluirá el instalador oficial ${selected.installer_version}.`
              : "Este servidor no tiene el instalador oficial configurado: el ZIP llevará la configuración y las instrucciones."}
          </div>
        )}
        {hostname.length > 0 && !hostnameValid && (
          <div className="banner banner--warn" role="alert">
            Hostname no válido: letras, números, punto, guion y guion bajo; sin espacios.
          </div>
        )}
        {error && (
          <div className="banner banner--warn" role="alert">
            {error}
          </div>
        )}
        <div className="modal__actions">
          <button type="button" className="button" onClick={onClose} disabled={busy}>
            Cancelar
          </button>
          <button type="submit" className="button button--primary" disabled={!canSubmit}>
            {busy ? "Generando…" : "Generar y descargar paquete"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function EnrollmentDetailDialog({ enrollmentId, onClose }: { enrollmentId: string; onClose: () => void }) {
  const fetchDetail = useCallback(
    (signal: AbortSignal) => consoleApi.getEnrollmentPackage(enrollmentId, signal),
    [enrollmentId],
  );
  const detail = usePolling(fetchDetail, config.refreshIntervalMs);
  const item = detail.data;
  return (
    <Modal title="Detalle del enrolamiento" onClose={onClose} wide>
      {!item ? (
        detail.error ? (
          <ErrorState message={errorMessage(detail.error)} onRetry={detail.refresh} />
        ) : (
          <LoadingState label="Cargando…" />
        )
      ) : (
        <div className="stack">
          <dl className="fields">
            <dt>Identificador</dt>
            <dd className="mono small">{item.token_id}</dd>
            <dt>Equipo</dt>
            <dd>
              {item.display_name} (<span className="mono">{item.expected_hostname}</span>)
            </dd>
            <dt>Plataforma</dt>
            <dd>
              {platformLabel(item.expected_platform)} {ARCH_LABELS[item.expected_architecture ?? ""]}
            </dd>
            <dt>Site</dt>
            <dd>{item.site_name ?? "por defecto"}</dd>
            <dt>Responsable</dt>
            <dd>{item.created_by ?? "—"}</dd>
            <dt>Emitido</dt>
            <dd>{formatDateTime(item.created_at)}</dd>
            <dt>Caduca</dt>
            <dd>{formatDateTime(item.expires_at)}</dd>
            <dt>Estado</dt>
            <dd>
              <TokenStateBadge state={item.state} />
            </dd>
            <dt>Consumido</dt>
            <dd>{item.consumed_at ? formatDateTime(item.consumed_at) : "—"}</dd>
            <dt>Agente</dt>
            <dd>
              {item.last_asset_id ? (
                <Link to={`/assets/${item.last_asset_id}`}>{item.asset_hostname ?? "Ver activo"}</Link>
              ) : (
                "—"
              )}
            </dd>
            {item.label && (
              <>
                <dt>Etiqueta</dt>
                <dd>{item.label}</dd>
              </>
            )}
            {item.note && (
              <>
                <dt>Observaciones</dt>
                <dd>{item.note}</dd>
              </>
            )}
            <dt>Servidor</dt>
            <dd className="mono small">{item.server_url ?? "—"}</dd>
          </dl>
          <h3>Eventos</h3>
          {item.events.length === 0 ? (
            <p className="muted">Sin eventos.</p>
          ) : (
            <ol className="small" aria-label="Eventos del enrolamiento">
              {item.events.map((event, index) => (
                <li key={`${event.created_at}-${index}`}>
                  <span className="muted">{formatDateTime(event.created_at)}</span>{" "}
                  <strong>{ACTION_LABELS[event.action] ?? event.action}</strong>
                  {event.reason && ` (${REASON_LABELS[event.reason] ?? event.reason})`} · {event.actor}
                </li>
              ))}
            </ol>
          )}
          <p className="muted small">El token de un enrolamiento no se puede ver ni descargar de nuevo.</p>
        </div>
      )}
    </Modal>
  );
}
