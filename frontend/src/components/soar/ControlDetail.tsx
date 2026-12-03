// Detalle de un control de red 7G: qué se pidió, quién decidió qué, la línea de tiempo y las
// acciones que la persona puede hacer ahora. El servidor revalida todo (permisos, huella
// material, autoaprobación, disponibilidad del ejecutor); la UI solo oculta lo que seguro no
// procede para no ofrecer botones que siempre fallarían.
import { useCallback, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { networkResponseApi } from "../../api/networkResponse";
import type { NrControlDetail, NrControlRead } from "../../api/types";
import { useAuth } from "../../auth/AuthContext";
import { errorMessage, formatDateTime, formatRelative } from "../../lib/format";
import {
  describeNrTarget,
  isNrConflict,
  NR_DIRECTION_LABELS,
  NR_EXECUTOR_LABELS,
  NR_MODE_LABELS,
  NR_REVERTIBLE,
  NR_STATE_BADGES,
  NR_STATE_LABELS,
  outcomeText,
} from "../../lib/networkResponse";
import { usePolling } from "../../lib/usePolling";
import { Modal } from "../Modal";
import { ErrorState, LoadingState } from "../StateViews";

const REFRESH_MS = 10_000;
const toMessage = (err: unknown) => (err instanceof Error ? errorMessage(err) : String(err));

export function NrStateBadge({ control }: { control: Pick<NrControlRead, "state"> }) {
  return <span className={NR_STATE_BADGES[control.state]}>{NR_STATE_LABELS[control.state]}</span>;
}

type NoteAction = "reject" | "revert" | "report_applied" | "report_removed";

const NOTE_ACTIONS: Record<NoteAction, { title: string; label: string; help: string; danger: boolean }> = {
  reject: { title: "Rechazar el control", label: "Rechazar", help: "Explica por qué no procede.", danger: true },
  revert: {
    title: "Retirar el control",
    label: "Pedir la retirada",
    help: "Se pide al ejecutor que quite la regla. Hasta que lo confirme, el estado será 'Retirándose'.",
    danger: false,
  },
  report_applied: {
    title: "Registrar que se aplicó a mano",
    label: "Registrar aplicado",
    help: "Indica dónde y cómo se aplicó. Sentra no puede verificarlo y lo mostrará como estado incierto.",
    danger: false,
  },
  report_removed: {
    title: "Registrar que se retiró",
    label: "Registrar retirado",
    help: "Hazlo solo tras comprobar en el punto de control que la regla ya no está.",
    danger: false,
  },
};

export function ControlDetail({ controlId, onChanged }: { controlId: string; onChanged?: () => void }) {
  const auth = useAuth();
  const fetchControl = useCallback((signal: AbortSignal) => networkResponseApi.get(controlId, signal), [controlId]);
  const { data, error, loading, refresh } = usePolling(fetchControl, REFRESH_MS);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string>();
  const [noteAction, setNoteAction] = useState<NoteAction>();

  if (loading) return <LoadingState label="Cargando control…" />;
  if (!data) return <ErrorState message={toMessage(error ?? new Error("Sin datos"))} onRetry={refresh} />;
  const control = data;

  const run = async (action: () => Promise<NrControlDetail>) => {
    setBusy(true);
    setActionError(undefined);
    try {
      await action();
      refresh();
      onChanged?.();
      return true;
    } catch (err) {
      setActionError(
        isNrConflict(err)
          ? `${toMessage(err)}. Otra persona o el ejecutor cambió el control: se recarga.`
          : toMessage(err),
      );
      refresh();
      return false;
    } finally {
      setBusy(false);
    }
  };

  const canRequest = auth.can("network_controls:request");
  const canApprove = auth.can("network_controls:approve");
  const canExecute = auth.can("network_controls:execute");
  const isRequester = auth.user?.username === control.requested_by;
  const v = control.version;
  const explanation = outcomeText(control.result);

  const buttons: { key: string; label: string; onClick: () => void; primary?: boolean; title?: string }[] = [];
  if (control.state === "draft" && canRequest && control.execution_mode !== "dry_run") {
    buttons.push({
      key: "submit",
      label: "Enviar a aprobación",
      primary: true,
      onClick: () => void run(() => networkResponseApi.submit(control.id, v)),
    });
  }
  if (control.state === "draft" && control.execution_mode === "dry_run" && canExecute) {
    buttons.push({
      key: "simulate",
      label: "Simular (sin aplicar)",
      primary: true,
      onClick: () => void run(() => networkResponseApi.simulate(control.id, v)),
    });
  }
  if (control.state === "pending_approval" && canApprove) {
    buttons.push({
      key: "approve",
      label: "Aprobar",
      primary: true,
      title: isRequester ? "Quien pidió el control no puede aprobarlo" : undefined,
      onClick: () =>
        void run(() => networkResponseApi.approve(control.id, v, control.material_hash ?? "", undefined)),
    });
    buttons.push({ key: "reject", label: "Rechazar", onClick: () => setNoteAction("reject") });
  }
  if (control.state === "approved" && canExecute && control.execution_mode === "managed") {
    buttons.push({
      key: "dispatch",
      label: "Despachar al ejecutor",
      primary: true,
      onClick: () => void run(() => networkResponseApi.dispatch(control.id, v)),
    });
  }
  if (control.state === "approved" && canExecute && control.execution_mode === "manual") {
    buttons.push({ key: "report_applied", label: "Registrar aplicado a mano", onClick: () => setNoteAction("report_applied") });
  }
  if (NR_REVERTIBLE.includes(control.state) && canExecute && control.execution_mode !== "manual" && !control.revert_requested_at) {
    buttons.push({ key: "revert", label: "Retirar", onClick: () => setNoteAction("revert") });
  }
  if (
    control.state === "unknown" &&
    canExecute &&
    (control.execution_mode === "manual" || control.revert_requested_at !== null)
  ) {
    buttons.push({ key: "report_removed", label: "Registrar retirado", onClick: () => setNoteAction("report_removed") });
  }
  if (["draft", "pending_approval", "approved"].includes(control.state) && (canRequest || canApprove)) {
    buttons.push({ key: "cancel", label: "Cancelar", onClick: () => void run(() => networkResponseApi.cancel(control.id, v)) });
  }

  return (
    <div className="stack" aria-label="Detalle del control">
      <dl className="fields">
        <Field label="Estado">
          <NrStateBadge control={control} />
          {explanation && <div className="small">{explanation}</div>}
        </Field>
        <Field label="Control">{control.summary}</Field>
        <Field label="Objetivo"><span className="mono">
          {describeNrTarget(control.control_type, control.target)}
          {control.direction && ` · ${NR_DIRECTION_LABELS[control.direction] ?? control.direction}`}
        </span></Field>
        <Field label="Alcance">{control.scope_label}</Field>
        <Field label="Modo">{NR_MODE_LABELS[control.execution_mode]}</Field>
        <Field label="Ejecutor">{control.executor_kind ? NR_EXECUTOR_LABELS[control.executor_kind] : "Sin ejecutor"}</Field>
        <Field label="Caso">
          <Link to={`/incidents/${encodeURIComponent(control.incident_id)}?tab=controls`}>#{control.incident_number}</Link>
        </Field>
        <Field label="Aprobaciones">
          {control.approvals} de {control.required_approvals}
        </Field>
        <Field label="Duración">
          {control.duration_minutes ? `${control.duration_minutes} min` : "Sin caducidad"}
          {control.active_until && ` · vigente hasta ${formatDateTime(control.active_until)}`}
        </Field>
        <Field label="Justificación">{control.justification}</Field>
        <Field label="Pedido por">
          {control.requested_by} · {formatDateTime(control.created_at)}
        </Field>
      </dl>

      {actionError && (
        <div className="banner banner--warn" role="alert">
          {actionError}
        </div>
      )}
      {buttons.length > 0 && (
        <div className="actions" aria-label="Acciones del control">
          {buttons.map((b) => (
            <button
              key={b.key}
              type="button"
              className={b.primary ? "button button--primary" : "button"}
              disabled={busy || (b.key === "approve" && isRequester)}
              title={b.title}
              onClick={b.onClick}
            >
              {b.label}
            </button>
          ))}
        </div>
      )}

      <section aria-label="Decisiones">
        <h3>Decisiones</h3>
        {control.decisions.length === 0 ? (
          <p className="muted small">Nadie ha decidido todavía.</p>
        ) : (
          <ul className="plain-list">
            {control.decisions.map((d, i) => (
              <li key={`${d.approver}-${d.created_at}-${i}`}>
                <strong>{d.decision === "approve" ? "Aprobó" : "Rechazó"}</strong> {d.approver} ·{" "}
                {formatDateTime(d.created_at)}
                {d.note && <> · {d.note}</>}
                {d.voided_at && <span className="muted"> (anulada: {d.void_reason ?? "cambio material"})</span>}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section aria-label="Línea de tiempo del control">
        <h3>Línea de tiempo</h3>
        <ol className="plain-list">
          {control.events.map((e) => (
            <li key={e.id}>
              <span className="muted small" title={formatDateTime(e.occurred_at)}>
                {formatRelative(e.occurred_at)}
              </span>{" "}
              {e.to_state ? <strong>{NR_STATE_LABELS[e.to_state as keyof typeof NR_STATE_LABELS] ?? e.to_state}</strong> : null}{" "}
              {e.summary} <span className="muted small">({e.actor})</span>
            </li>
          ))}
        </ol>
      </section>

      {noteAction && (
        <NoteDialog
          action={noteAction}
          onClose={() => setNoteAction(undefined)}
          onConfirm={async (note) => {
            const ok = await run(() => {
              switch (noteAction) {
                case "reject":
                  return networkResponseApi.reject(control.id, v, note);
                case "revert":
                  return networkResponseApi.revert(control.id, v, note);
                case "report_applied":
                  return networkResponseApi.manualReport(control.id, v, "applied", note);
                case "report_removed":
                  return networkResponseApi.manualReport(control.id, v, "removed", note);
              }
            });
            if (ok) setNoteAction(undefined);
          }}
          busy={busy}
        />
      )}
    </div>
  );
}

function NoteDialog({
  action,
  onClose,
  onConfirm,
  busy,
}: {
  action: NoteAction;
  onClose: () => void;
  onConfirm: (note: string) => Promise<void>;
  busy: boolean;
}) {
  const [note, setNote] = useState("");
  const spec = NOTE_ACTIONS[action];
  const valid = note.trim().length >= 3;
  return (
    <Modal title={spec.title} onClose={busy ? () => undefined : onClose}>
      <p className="small">{spec.help}</p>
      <label>
        <span className="muted small">Nota (obligatoria)</span>
        <textarea
          className="input"
          rows={3}
          maxLength={500}
          value={note}
          aria-label="Nota"
          onChange={(e) => setNote(e.target.value)}
        />
      </label>
      <div className="modal__actions">
        <button type="button" className="button" onClick={onClose} disabled={busy}>
          Volver
        </button>
        <button
          type="button"
          className={spec.danger ? "button button--danger" : "button button--primary"}
          disabled={busy || !valid}
          onClick={() => void onConfirm(note.trim())}
        >
          {spec.label}
        </button>
      </div>
    </Modal>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="field">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}
