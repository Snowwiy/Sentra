// Asistente de contención de red (Fase 7G.6), en 12 pasos. Su resultado es siempre una
// solicitud en borrador o pendiente de aprobación: nunca aplica nada. Cada paso existe para que
// quien pide el control vea, antes de enviarlo, qué evidencia lo respalda, qué ejecutor lo
// aplicaría, qué efecto tendría, qué NO cubre y qué dice el servidor (vista previa con la
// política de direcciones protegidas). La IA no participa: las propuestas salen de reglas fijas
// sobre la evidencia del caso.
import { useEffect, useMemo, useRef, useState } from "react";
import { networkResponseApi } from "../../api/networkResponse";
import type {
  IncidentDetail,
  NrCapabilityCatalog,
  NrCapabilityRead,
  NrControlDetail,
  NrControlPreview,
  NrControlSpec,
  NrDraftsResult,
  NrMode,
  NrProposalRead,
  NrScenario,
} from "../../api/types";
import { errorMessage } from "../../lib/format";
import {
  describeNrTarget,
  NR_DIRECTION_LABELS,
  NR_EXECUTOR_LABELS,
  NR_MANUAL_METHODS,
  NR_MODE_LABELS,
  NR_SCENARIO_LABELS,
  NR_SCENARIOS,
  NR_STATE_LABELS,
} from "../../lib/networkResponse";
import { useSite } from "../../site/SiteContext";
import { Modal } from "../Modal";
import { LoadingState } from "../StateViews";

export const WIZARD_STEPS = [
  "Escenario",
  "Propuestas",
  "Tipo de control",
  "Objetivo",
  "Alcance",
  "Ejecutor",
  "Modo",
  "Duración",
  "Justificación",
  "Vista previa",
  "Confirmación",
  "Crear",
] as const;

const toMessage = (err: unknown) => (err instanceof Error ? errorMessage(err) : String(err));

interface Form {
  scenario: NrScenario | "";
  proposal: NrProposalRead | null;
  controlType: string;
  target: Record<string, string>;
  direction: string;
  assetId: string;
  siteId: string;
  mode: NrMode;
  duration: number;
  justification: string;
  acknowledged: boolean;
}

const EMPTY: Form = {
  scenario: "",
  proposal: null,
  controlType: "",
  target: {},
  direction: "",
  assetId: "",
  siteId: "",
  mode: "manual",
  duration: 60,
  justification: "",
  acknowledged: false,
};

/** Campos del objetivo por tipo de control (las mismas claves que valida el servidor). */
function targetKeys(controlType: string): string[] {
  switch (controlType) {
    case "endpoint_block_ip":
    case "perimeter_block_ip":
      return ["address"];
    case "endpoint_block_flow":
      return ["address", "protocol", "port"];
    case "dns_block_domain":
      return ["domain"];
    case "vlan_quarantine":
      return ["quarantine_vlan"];
    case "manual_containment":
      return ["method"];
    default:
      return [];
  }
}

function buildTarget(controlType: string, raw: Record<string, string>): Record<string, unknown> {
  const target: Record<string, unknown> = {};
  for (const key of targetKeys(controlType)) {
    const value = (raw[key] ?? "").trim();
    if (key === "port") target.port = Number(value);
    else if (key === "quarantine_vlan") target.quarantine_vlan = value ? Number(value) : null;
    else target[key] = value;
  }
  return target;
}

function targetComplete(controlType: string, raw: Record<string, string>): boolean {
  return targetKeys(controlType).every((k) => k === "quarantine_vlan" || (raw[k] ?? "").trim() !== "");
}

export function ContainmentWizard({
  incident,
  onClose,
  onCreated,
}: {
  incident: IncidentDetail;
  onClose: () => void;
  onCreated: () => void;
}) {
  const { selectableSites } = useSite();
  const [step, setStep] = useState(0);
  const [form, setForm] = useState<Form>(EMPTY);
  const [catalog, setCatalog] = useState<NrCapabilityCatalog>();
  const [scoped, setScoped] = useState<NrCapabilityCatalog>();
  const [proposals, setProposals] = useState<NrProposalRead[]>();
  const [preview, setPreview] = useState<NrControlPreview>();
  const [created, setCreated] = useState<NrControlDetail>();
  const [drafts, setDrafts] = useState<NrDraftsResult>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  // Una clave por diálogo: si la red repite la creación, el servidor devuelve la misma solicitud.
  const idempotencyKey = useRef(`wiz-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`);

  const set = (changes: Partial<Form>) => {
    // Cualquier cambio invalida la vista previa y la confirmación: lo confirmado debe ser
    // exactamente lo que se envía.
    setForm((f) => ({ ...f, ...changes, acknowledged: "acknowledged" in changes ? Boolean(changes.acknowledged) : false }));
    if (!("acknowledged" in changes)) setPreview(undefined);
  };

  const guard = async <T,>(action: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setError(undefined);
    try {
      return await action();
    } catch (err) {
      setError(toMessage(err));
      return undefined;
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    const controller = new AbortController();
    networkResponseApi
      .catalog({}, controller.signal)
      .then(setCatalog)
      .catch((err: unknown) => {
        if (!controller.signal.aborted) setError(toMessage(err));
      });
    return () => controller.abort();
  }, []);

  const capability: NrCapabilityRead | undefined = useMemo(
    () => (scoped ?? catalog)?.capabilities.find((c) => c.id === form.controlType),
    [catalog, scoped, form.controlType],
  );

  const spec = (): NrControlSpec => ({
    control_type: form.controlType,
    execution_mode: form.mode,
    target: buildTarget(form.controlType, form.target),
    direction: capability?.directional ? form.direction || null : null,
    asset_id: form.assetId || null,
    site_id: form.siteId || null,
    duration_minutes: form.duration,
    source:
      form.proposal?.source?.type && form.proposal.source.id
        ? { type: form.proposal.source.type, id: form.proposal.source.id }
        : null,
  });

  const loadProposals = async () => {
    if (!form.scenario) {
      setProposals([]);
      return;
    }
    const result = await guard(() => networkResponseApi.proposals(incident.incident_id, form.scenario as NrScenario));
    if (result) setProposals(result.items);
  };

  const loadScoped = async () => {
    const result = await guard(() =>
      networkResponseApi.catalog({ assetId: form.assetId || undefined, siteId: form.siteId || undefined }),
    );
    if (result) setScoped(result);
  };

  const loadPreview = async () => {
    const result = await guard(() => networkResponseApi.preview(incident.incident_id, spec()));
    if (result) setPreview(result);
  };

  const create = async (submit: boolean) => {
    const result = await guard(() =>
      networkResponseApi.create(incident.incident_id, {
        ...spec(),
        justification: form.justification.trim(),
        submit,
        idempotency_key: idempotencyKey.current,
      }),
    );
    if (result) {
      setCreated(result);
      onCreated();
    }
  };

  const prepareAllDrafts = async () => {
    if (!form.scenario || !proposals?.length) return;
    const result = await guard(() =>
      networkResponseApi.drafts(incident.incident_id, {
        scenario: form.scenario as NrScenario,
        execution_mode: "manual",
        duration_minutes: form.duration,
        proposal_ids: proposals.map((p) => p.proposal_id),
      }),
    );
    if (result) {
      setDrafts(result);
      onCreated();
    }
  };

  const applyProposal = (p: NrProposalRead | null) => {
    if (!p) {
      set({ proposal: null });
      return;
    }
    const target: Record<string, string> = {};
    for (const [k, v] of Object.entries(p.target)) target[k] = v === null || v === undefined ? "" : String(v);
    set({
      proposal: p,
      controlType: p.control_type,
      target,
      direction: p.direction ?? "",
      assetId: p.asset_id ?? "",
      siteId: p.site_id ?? "",
    });
  };

  const availability = capability?.availability ?? [];
  const managedAvailable = availability.some((a) => a.executor !== "manual" && a.available);
  const maxDuration = (scoped ?? catalog)?.max_duration_minutes ?? 1440;

  const canNext = (): boolean => {
    switch (step) {
      case 0:
        return true;
      case 1:
        return proposals !== undefined;
      case 2:
        return Boolean(capability) && !capability?.unsupported_reason;
      case 3:
        return targetComplete(form.controlType, form.target);
      case 4:
        return (
          (!capability?.requires_asset || Boolean(form.assetId)) &&
          (!capability?.requires_site || Boolean(form.assetId || form.siteId)) &&
          (!capability?.directional || Boolean(form.direction))
        );
      case 5:
        return scoped !== undefined;
      case 6:
        return Boolean(capability?.modes.includes(form.mode)) && (form.mode === "manual" || managedAvailable);
      case 7:
        return form.duration >= 5 && form.duration <= maxDuration;
      case 8:
        return form.justification.trim().length >= 10;
      case 9:
        return preview !== undefined && preview.allowed;
      case 10:
        return form.acknowledged;
      default:
        return false;
    }
  };

  const next = async () => {
    // Algunos pasos piden datos al servidor al entrar: propuestas, disponibilidad y vista previa.
    if (step === 0) await loadProposals();
    if (step === 4) await loadScoped();
    if (step === 8) await loadPreview();
    setStep((s) => Math.min(s + 1, WIZARD_STEPS.length - 1));
  };

  const input = (key: string, label: string, placeholder: string) => (
    <label key={key}>
      <span className="muted small">{label}</span>
      <input
        className="input mono"
        aria-label={label}
        placeholder={placeholder}
        value={form.target[key] ?? ""}
        onChange={(e) => set({ target: { ...form.target, [key]: e.target.value } })}
      />
    </label>
  );

  const body = () => {
    switch (step) {
      case 0:
        return (
          <fieldset className="stack" aria-label="Escenario">
            <p className="small">
              El escenario decide qué evidencia del caso se usa para proponer controles. Las propuestas salen de reglas
              fijas, no de la IA.
            </p>
            <label>
              <input type="radio" name="scenario" checked={form.scenario === ""} onChange={() => set({ scenario: "" })} />{" "}
              Sin escenario: definir el control a mano
            </label>
            {NR_SCENARIOS.map((s) => (
              <label key={s}>
                <input type="radio" name="scenario" checked={form.scenario === s} onChange={() => set({ scenario: s })} />{" "}
                {NR_SCENARIO_LABELS[s]}
              </label>
            ))}
          </fieldset>
        );
      case 1:
        if (proposals === undefined) return <LoadingState label="Buscando propuestas…" />;
        if (!form.scenario) return <p className="small">Sin escenario: el control se define a mano en los pasos siguientes.</p>;
        return (
          <div className="stack" aria-label="Propuestas">
            {proposals.length === 0 ? (
              <p className="small">
                La evidencia del caso no respalda ninguna propuesta para este escenario. Puedes definir el control a mano.
              </p>
            ) : (
              <>
                <label>
                  <input type="radio" name="proposal" checked={form.proposal === null} onChange={() => applyProposal(null)} />{" "}
                  Ninguna: definir a mano
                </label>
                {proposals.map((p) => (
                  <label key={p.proposal_id}>
                    <input
                      type="radio"
                      name="proposal"
                      checked={form.proposal?.proposal_id === p.proposal_id}
                      onChange={() => applyProposal(p)}
                    />{" "}
                    <strong>{p.title}</strong>
                    <span className="small"> · {p.rationale}</span>
                    {p.caveats.length > 0 && <span className="muted small"> No cubre: {p.caveats.join(" ")}</span>}
                  </label>
                ))}
                <div className="actions">
                  <button type="button" className="button button--small" disabled={busy} onClick={() => void prepareAllDrafts()}>
                    Preparar borradores de todas (plan manual, sin enviar)
                  </button>
                </div>
                {drafts && (
                  <p className="small" role="status">
                    Borradores creados: {drafts.created}. Omitidas:{" "}
                    {drafts.items.filter((d) => d.skipped).map((d) => d.skipped).join(", ") || "ninguna"}. Revísalos y envíalos
                    desde la bandeja SOAR.
                  </p>
                )}
              </>
            )}
          </div>
        );
      case 2:
        if (!catalog) return <LoadingState label="Cargando catálogo…" />;
        return (
          <fieldset className="stack" aria-label="Tipo de control">
            {!catalog.enabled && (
              <p className="banner" role="note">
                La respuesta de red gestionada está desactivada en este servidor: solo se pueden preparar planes manuales.
              </p>
            )}
            {catalog.capabilities.map((c) => (
              <label key={c.id}>
                <input
                  type="radio"
                  name="control_type"
                  disabled={Boolean(c.unsupported_reason) && !c.modes.includes("manual")}
                  checked={form.controlType === c.id}
                  onChange={() => set({ controlType: c.id, target: {}, direction: "" })}
                />{" "}
                <strong>{c.name}</strong> <span className="small">· riesgo {c.risk_level}</span>
                <span className="muted small"> · {c.description}</span>
                {c.unsupported_reason && <span className="muted small"> ({c.unsupported_reason})</span>}
              </label>
            ))}
          </fieldset>
        );
      case 3:
        return (
          <div className="stack" aria-label="Objetivo">
            {targetKeys(form.controlType).map((key) => {
              if (key === "address") return input("address", "Dirección IP", "203.0.113.7");
              if (key === "port") return input("port", "Puerto", "443");
              if (key === "domain") return input("domain", "Dominio", "malo.example");
              if (key === "quarantine_vlan") return input("quarantine_vlan", "VLAN de cuarentena (opcional)", "999");
              if (key === "protocol")
                return (
                  <label key={key}>
                    <span className="muted small">Protocolo</span>
                    <select
                      className="input input--select"
                      aria-label="Protocolo"
                      value={form.target.protocol ?? ""}
                      onChange={(e) => set({ target: { ...form.target, protocol: e.target.value } })}
                    >
                      <option value="">Elige…</option>
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                    </select>
                  </label>
                );
              return (
                <label key={key}>
                  <span className="muted small">Método</span>
                  <select
                    className="input input--select"
                    aria-label="Método"
                    value={form.target.method ?? ""}
                    onChange={(e) => set({ target: { ...form.target, method: e.target.value } })}
                  >
                    <option value="">Elige…</option>
                    {Object.entries(NR_MANUAL_METHODS).map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </select>
                </label>
              );
            })}
          </div>
        );
      case 4:
        return (
          <div className="stack" aria-label="Alcance">
            <label>
              <span className="muted small">Equipo del caso{capability?.requires_asset ? " (obligatorio)" : ""}</span>
              <select
                className="input input--select"
                aria-label="Equipo"
                value={form.assetId}
                onChange={(e) => set({ assetId: e.target.value })}
              >
                <option value="">Ninguno</option>
                {incident.asset_refs
                  .filter((a) => a.exists)
                  .map((a) => (
                    <option key={a.asset_id} value={a.asset_id}>
                      {a.name}
                      {a.primary_ip ? ` (${a.primary_ip})` : ""}
                    </option>
                  ))}
              </select>
            </label>
            {capability?.requires_site && (
              <label>
                <span className="muted small">Site (si no hay equipo)</span>
                <select
                  className="input input--select"
                  aria-label="Site"
                  value={form.siteId}
                  onChange={(e) => set({ siteId: e.target.value })}
                >
                  <option value="">Del equipo elegido</option>
                  {selectableSites.map((s) => (
                    <option key={s.site_id} value={s.site_id}>
                      {s.name}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {capability?.directional && (
              <label>
                <span className="muted small">Sentido</span>
                <select
                  className="input input--select"
                  aria-label="Sentido"
                  value={form.direction}
                  onChange={(e) => set({ direction: e.target.value })}
                >
                  <option value="">Elige…</option>
                  {Object.entries(NR_DIRECTION_LABELS).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
        );
      case 5:
        if (!scoped) return <LoadingState label="Comprobando ejecutores…" />;
        return (
          <ul className="plain-list" aria-label="Disponibilidad de ejecutores">
            {availability.map((a) => (
              <li key={a.executor}>
                <strong>{NR_EXECUTOR_LABELS[a.executor]}:</strong> {a.available ? "disponible" : "no disponible"}
                {a.detail && <span className="muted small"> · {a.detail}</span>}
              </li>
            ))}
          </ul>
        );
      case 6:
        return (
          <fieldset className="stack" aria-label="Modo">
            {(capability?.modes ?? []).map((m) => {
              const mode = m as NrMode;
              const disabled = mode !== "manual" && !managedAvailable;
              return (
                <label key={m}>
                  <input
                    type="radio"
                    name="mode"
                    disabled={disabled}
                    checked={form.mode === mode}
                    onChange={() => set({ mode })}
                  />{" "}
                  {NR_MODE_LABELS[mode] ?? m}
                  {disabled && <span className="muted small"> (sin ejecutor disponible)</span>}
                </label>
              );
            })}
          </fieldset>
        );
      case 7:
        return (
          <label>
            <span className="muted small">Duración en minutos (5 a {maxDuration}). Al caducar se pide retirarlo.</span>
            <input
              className="input"
              type="number"
              min={5}
              max={maxDuration}
              aria-label="Duración en minutos"
              value={form.duration}
              onChange={(e) => set({ duration: Number(e.target.value) })}
            />
          </label>
        );
      case 8:
        return (
          <label>
            <span className="muted small">Justificación (mínimo 10 caracteres). La verán los aprobadores.</span>
            <textarea
              className="input"
              rows={4}
              maxLength={5000}
              aria-label="Justificación"
              value={form.justification}
              onChange={(e) => set({ justification: e.target.value })}
            />
          </label>
        );
      case 9:
        if (!preview) return <LoadingState label="Pidiendo la vista previa al servidor…" />;
        return (
          <div className="stack" aria-label="Vista previa">
            <p>
              <strong>{preview.summary}</strong>
            </p>
            <p className="small">
              Riesgo {preview.risk_level}. Aprobaciones necesarias: {preview.required_approvals}.
            </p>
            {preview.blockers.length > 0 && (
              <div className="banner banner--warn" role="alert">
                No se puede pedir así:
                <ul className="plain-list">
                  {preview.blockers.map((b) => (
                    <li key={b.code}>{b.message}</li>
                  ))}
                </ul>
              </div>
            )}
            {preview.warnings.length > 0 && (
              <ul className="plain-list" aria-label="Avisos">
                {preview.warnings.map((w) => (
                  <li key={w.code}>{w.message}</li>
                ))}
              </ul>
            )}
            <p className="small">
              Direcciones protegidas: {preview.protection.blocked ? "el objetivo está protegido" : "sin coincidencias"} (
              {preview.protection.checked_entries} entradas comprobadas).
            </p>
          </div>
        );
      case 10:
        return (
          <div className="stack" aria-label="Confirmación">
            <p>
              <strong>Efecto:</strong> {preview?.effect}
            </p>
            <div>
              <strong>Lo que este control NO hace:</strong>
              <ul className="plain-list">
                {(preview?.limitations ?? []).map((l) => (
                  <li key={l}>{l}</li>
                ))}
                <li>Un bloqueo de red limita un camino; no elimina un compromiso ni limpia el equipo.</li>
              </ul>
            </div>
            <label>
              <input
                type="checkbox"
                checked={form.acknowledged}
                onChange={(e) => set({ acknowledged: e.target.checked })}
              />{" "}
              He revisado el efecto y las limitaciones
            </label>
          </div>
        );
      default:
        if (created)
          return (
            <p role="status">
              Solicitud creada: {created.summary}. Estado: {NR_STATE_LABELS[created.state]}. Nada se ha aplicado todavía.
            </p>
          );
        return (
          <div className="stack" aria-label="Crear">
            <p className="small">
              Objetivo: <span className="mono">{describeNrTarget(form.controlType, buildTarget(form.controlType, form.target))}</span>.
              {form.mode === "dry_run"
                ? " Una simulación se guarda como borrador y se lanza desde su detalle."
                : " Al enviarla, otras personas deberán aprobarla antes de aplicarla."}
            </p>
            <div className="actions">
              <button type="button" className="button" disabled={busy} onClick={() => void create(false)}>
                Guardar como borrador
              </button>
              {form.mode !== "dry_run" && (
                <button type="button" className="button button--primary" disabled={busy} onClick={() => void create(true)}>
                  Enviar a aprobación
                </button>
              )}
            </div>
          </div>
        );
    }
  };

  return (
    <Modal title="Contención de red" onClose={busy ? () => undefined : onClose} wide>
      <ol className="wizard__steps wizard__steps--wrap" aria-label="Pasos">
        {WIZARD_STEPS.map((label, i) => (
          <li key={label} className={i === step ? "is-current" : i < step ? "is-done" : undefined}>
            {label}
          </li>
        ))}
      </ol>
      {error && (
        <div className="banner banner--warn" role="alert">
          {error}
        </div>
      )}
      {body()}
      <div className="modal__actions">
        {created ? (
          <button type="button" className="button button--primary" onClick={onClose}>
            Cerrar
          </button>
        ) : (
          <>
            <button type="button" className="button" disabled={busy || step === 0} onClick={() => setStep((s) => s - 1)}>
              Atrás
            </button>
            {step < WIZARD_STEPS.length - 1 && (
              <button type="button" className="button button--primary" disabled={busy || !canNext()} onClick={() => void next()}>
                Siguiente
              </button>
            )}
          </>
        )}
      </div>
    </Modal>
  );
}
