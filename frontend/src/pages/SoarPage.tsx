import { useCallback, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { networkResponseApi } from "../api/networkResponse";
import type { NrControlRead } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { Modal } from "../components/Modal";
import { AdaptersPanel } from "../components/soar/AdaptersPanel";
import { ControlDetail } from "../components/soar/ControlDetail";
import { ControlsTable } from "../components/soar/ControlsTable";
import { EmptyState, ErrorState, LoadingState } from "../components/StateViews";
import { errorMessage } from "../lib/format";
import { NR_INBOX_GROUPS } from "../lib/networkResponse";
import { usePolling } from "../lib/usePolling";

// La bandeja cambia en segundos mientras un ejecutor aplica o revierte.
const REFRESH_MS = 10_000;

type Tab = "inbox" | "executors";

/**
 * Consola SOAR (Fase 7G.6): bandeja de controles de red agrupada por lo que piden de una
 * persona (comprobar, decidir, seguir) y la gestión de ejecutores perimetrales. Crear controles
 * se hace desde el caso, con el asistente de contención: así cada control nace ligado a su
 * evidencia.
 */
export function SoarPage() {
  const auth = useAuth();
  const [params, setParams] = useSearchParams();
  const canManageAdapters = auth.can("network_adapters:manage");
  const tab: Tab = params.get("tab") === "executors" && canManageAdapters ? "executors" : "inbox";
  const fetchControls = useCallback((signal: AbortSignal) => networkResponseApi.list({ limit: 200 }, signal), []);
  const { data, error, loading, refresh } = usePolling(fetchControls, REFRESH_MS, tab === "inbox");
  const [openId, setOpenId] = useState<string | undefined>(params.get("control") ?? undefined);

  const groups = NR_INBOX_GROUPS.map((g) => ({
    ...g,
    items: (data?.items ?? []).filter((c: NrControlRead) => g.states.includes(c.state)),
  }));

  return (
    <div className="page">
      <div className="page__header">
        <div>
          <h1>SOAR</h1>
          <p className="muted small">
            Controles de contención de red. Sentra propone y prepara; aplicar exige aprobación de otras personas y un
            despacho explícito. "Aplicado" significa comprobado en el punto de control; "estado incierto" significa que
            hay que comprobarlo a mano.
          </p>
        </div>
      </div>
      {canManageAdapters && (
        <nav className="tabs" role="tablist" aria-label="Secciones SOAR">
          {(
            [
              ["inbox", "Bandeja"],
              ["executors", "Ejecutores"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={tab === key}
              className={`tabs__item${tab === key ? " tabs__item--active" : ""}`}
              onClick={() => setParams(key === "inbox" ? {} : { tab: key }, { replace: true })}
            >
              {label}
            </button>
          ))}
        </nav>
      )}
      {tab === "executors" ? (
        <AdaptersPanel />
      ) : (
        <>
          {error && data && (
            <div className="banner banner--warn" role="alert">
              Fallo al actualizar: {errorMessage(error)}. Se muestran los últimos datos recibidos.
            </div>
          )}
          {loading ? (
            <LoadingState label="Cargando controles…" />
          ) : !data ? (
            <ErrorState message={errorMessage(error ?? new Error("Sin datos"))} onRetry={refresh} />
          ) : data.items.length === 0 ? (
            <EmptyState title="Bandeja vacía">
              No hay controles de red. Se preparan desde un caso, en la pestaña Controles de red.
            </EmptyState>
          ) : (
            groups
              .filter((g) => g.items.length > 0)
              .map((g) => (
                <section key={g.key} className="panel" aria-label={g.label}>
                  <div className="panel__toolbar">
                    <h2 className="panel__title">
                      {g.label} ({g.items.length})
                    </h2>
                  </div>
                  <ControlsTable items={g.items} onOpen={setOpenId} />
                </section>
              ))
          )}
        </>
      )}
      {openId && (
        <Modal title="Control de red" onClose={() => setOpenId(undefined)} wide>
          <ControlDetail controlId={openId} onChanged={refresh} />
        </Modal>
      )}
    </div>
  );
}
