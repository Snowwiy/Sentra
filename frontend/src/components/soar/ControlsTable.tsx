// Tabla de controles 7G reutilizada por la bandeja SOAR y por el caso.
import type { NrControlRead } from "../../api/types";
import { formatDateTime, formatRelative } from "../../lib/format";
import { describeNrTarget, NR_EXECUTOR_LABELS, outcomeText } from "../../lib/networkResponse";
import { NrStateBadge } from "./ControlDetail";

export function ControlsTable({
  items,
  onOpen,
  showIncident = true,
}: {
  items: NrControlRead[];
  onOpen: (id: string) => void;
  showIncident?: boolean;
}) {
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th>Control</th>
            <th>Estado</th>
            {showIncident && <th>Caso</th>}
            <th className="col-secondary">Ejecutor</th>
            <th className="col-secondary">Aprobaciones</th>
            <th className="col-secondary">Actualizado</th>
          </tr>
        </thead>
        <tbody>
          {items.map((c) => (
            <tr key={c.id}>
              <td>
                <button type="button" className="link-button" onClick={() => onOpen(c.id)}>
                  {c.summary}
                </button>
                <div className="muted small mono">{describeNrTarget(c.control_type, c.target)}</div>
              </td>
              <td>
                <NrStateBadge control={c} />
                {outcomeText(c.result) && <div className="muted small">{outcomeText(c.result)}</div>}
              </td>
              {showIncident && <td>#{c.incident_number}</td>}
              <td className="col-secondary">{c.executor_kind ? NR_EXECUTOR_LABELS[c.executor_kind] : "—"}</td>
              <td className="col-secondary">
                {c.approvals}/{c.required_approvals}
              </td>
              <td className="col-secondary" title={formatDateTime(c.updated_at)}>
                {formatRelative(c.updated_at)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
