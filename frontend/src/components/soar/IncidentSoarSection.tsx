// Controles de red 7G de un caso y el acceso al asistente de contención. Vive bajo la pestaña
// "Controles de red" del incidente, junto a las solicitudes 7A.6.
import { useCallback, useState } from "react";
import { networkResponseApi } from "../../api/networkResponse";
import type { IncidentDetail } from "../../api/types";
import { useAuth } from "../../auth/AuthContext";
import { errorMessage } from "../../lib/format";
import { usePolling } from "../../lib/usePolling";
import { Modal } from "../Modal";
import { EmptyState, ErrorState, LoadingState } from "../StateViews";
import { ContainmentWizard } from "./ContainmentWizard";
import { ControlDetail } from "./ControlDetail";
import { ControlsTable } from "./ControlsTable";

const REFRESH_MS = 15_000;

export function IncidentSoarSection({ incident, onChanged }: { incident: IncidentDetail; onChanged?: () => void }) {
  const auth = useAuth();
  const fetchControls = useCallback(
    (signal: AbortSignal) => networkResponseApi.list({ incidentId: incident.incident_id, limit: 100 }, signal),
    [incident.incident_id],
  );
  const { data, error, loading, refresh } = usePolling(fetchControls, REFRESH_MS);
  const [wizard, setWizard] = useState(false);
  const [openId, setOpenId] = useState<string>();
  if (!auth.can("network_controls:read")) return null;
  const changed = () => {
    refresh();
    onChanged?.();
  };

  return (
    <section className="panel" aria-label="Contención de red (SOAR)">
      <div className="panel__toolbar">
        <h2 className="panel__title">Contención de red (SOAR)</h2>
        {auth.can("network_controls:request") && (
          <button type="button" className="button button--primary" onClick={() => setWizard(true)}>
            Preparar contención
          </button>
        )}
      </div>
      <p className="muted small">
        Sentra propone y prepara; aplicar exige la aprobación de otras personas y un despacho explícito. Un control
        aplicado limita un camino de red, no resuelve el incidente.
      </p>
      {loading ? (
        <LoadingState label="Cargando controles…" />
      ) : !data ? (
        <ErrorState message={errorMessage(error ?? new Error("Sin datos"))} onRetry={refresh} />
      ) : data.items.length === 0 ? (
        <EmptyState title="Sin controles de red">Este caso no tiene controles de contención de red.</EmptyState>
      ) : (
        <ControlsTable items={data.items} onOpen={setOpenId} showIncident={false} />
      )}
      {wizard && <ContainmentWizard incident={incident} onClose={() => setWizard(false)} onCreated={changed} />}
      {openId && (
        <Modal title="Control de red" onClose={() => setOpenId(undefined)} wide>
          <ControlDetail controlId={openId} onChanged={changed} />
        </Modal>
      )}
    </section>
  );
}
