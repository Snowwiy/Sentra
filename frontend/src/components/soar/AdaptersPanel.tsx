// Ejecutores perimetrales (Fase 7G.4): alta, credencial, prueba y habilitación. Solo admins
// (network_adapters:manage). La credencial se envía una vez y el servidor nunca la devuelve;
// aquí solo se ve si existe y con qué clave se cifró.
import { useCallback, useState, type FormEvent } from "react";
import { networkResponseApi } from "../../api/networkResponse";
import type { NrAdapterRead } from "../../api/types";
import { errorMessage, formatDateTime } from "../../lib/format";
import { usePolling } from "../../lib/usePolling";
import { useSite } from "../../site/SiteContext";
import { Modal } from "../Modal";
import { EmptyState, ErrorState, LoadingState } from "../StateViews";

const toMessage = (err: unknown) => (err instanceof Error ? errorMessage(err) : String(err));

const HEALTH_LABELS: Record<string, string> = {
  untested: "Sin probar",
  healthy: "Prueba correcta",
  error: "Error en la prueba",
};

export function AdaptersPanel() {
  const fetchAdapters = useCallback((signal: AbortSignal) => networkResponseApi.adapters(signal), []);
  const { data, error, loading, refresh } = usePolling(fetchAdapters, 30_000);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string>();
  const [creating, setCreating] = useState(false);
  const [credentialFor, setCredentialFor] = useState<NrAdapterRead>();

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setActionError(undefined);
    try {
      await action();
      return true;
    } catch (err) {
      setActionError(toMessage(err));
      return false;
    } finally {
      setBusy(false);
      refresh();
    }
  };

  if (loading) return <LoadingState label="Cargando ejecutores…" />;
  if (!data) return <ErrorState message={toMessage(error ?? new Error("Sin datos"))} onRetry={refresh} />;

  return (
    <section className="panel" aria-label="Ejecutores perimetrales">
      <div className="panel__toolbar">
        <h2 className="panel__title">Ejecutores perimetrales</h2>
        <button type="button" className="button button--primary" onClick={() => setCreating(true)}>
          Añadir adaptador
        </button>
      </div>
      <ul className="plain-list small" aria-label="Tipos de adaptador">
        {data.kinds.map((k) => (
          <li key={k.kind}>
            <strong>{k.name}</strong>: {k.support === "experimental" ? "experimental" : "no soportado"}. {k.detail}
            {!k.can_verify && k.support === "experimental" && " Sin lectura de vuelta: los bloqueos quedan como estado incierto hasta comprobarlos."}
          </li>
        ))}
      </ul>
      {actionError && (
        <div className="banner banner--warn" role="alert">
          {actionError}
        </div>
      )}
      {data.items.length === 0 ? (
        <EmptyState title="Sin adaptadores">Ningún firewall perimetral configurado. Los bloqueos perimetrales serán planes manuales.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Adaptador</th>
                <th>Site</th>
                <th>Estado</th>
                <th className="col-secondary">Credencial</th>
                <th>Acciones</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((a) => (
                <tr key={a.id}>
                  <td>
                    {a.name}
                    <div className="muted small mono">
                      {a.kind} · {a.base_url} · tabla {a.table_name}
                    </div>
                  </td>
                  <td>{a.site_name}</td>
                  <td>
                    <span className={a.enabled ? "badge badge--ok" : "badge badge--muted"}>
                      {a.enabled ? "Habilitado" : "Deshabilitado"}
                    </span>{" "}
                    <span className="small">
                      {HEALTH_LABELS[a.health] ?? a.health}
                      {a.health_code && ` (${a.health_code})`}
                    </span>
                    {a.live_controls > 0 && <div className="muted small">{a.live_controls} controles vivos</div>}
                  </td>
                  <td className="col-secondary">
                    {a.has_credential
                      ? `Guardada (${a.credential_key_id ?? "?"}, ${formatDateTime(a.credential_set_at)})`
                      : "Sin credencial"}
                  </td>
                  <td>
                    <div className="actions">
                      <button type="button" className="button button--small" disabled={busy} onClick={() => setCredentialFor(a)}>
                        Credencial
                      </button>
                      <button
                        type="button"
                        className="button button--small"
                        disabled={busy || !a.has_credential}
                        onClick={() => void run(() => networkResponseApi.testAdapter(a.id, a.version))}
                      >
                        Probar
                      </button>
                      {a.enabled ? (
                        <button
                          type="button"
                          className="button button--small"
                          disabled={busy}
                          title="No toca el firewall: lo añadido sigue hasta revertirlo"
                          onClick={() => void run(() => networkResponseApi.disableAdapter(a.id, a.version))}
                        >
                          Deshabilitar
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="button button--small button--primary"
                          disabled={busy || a.health !== "healthy" || !a.has_credential}
                          onClick={() => void run(() => networkResponseApi.enableAdapter(a.id, a.version))}
                        >
                          Habilitar
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {creating && (
        <CreateAdapterDialog
          onClose={() => setCreating(false)}
          onSubmit={async (body) => {
            if (await run(() => networkResponseApi.createAdapter(body))) setCreating(false);
          }}
          busy={busy}
        />
      )}
      {credentialFor && (
        <CredentialDialog
          adapter={credentialFor}
          onClose={() => setCredentialFor(undefined)}
          onSubmit={async (key, secret) => {
            if (await run(() => networkResponseApi.setCredential(credentialFor.id, credentialFor.version, key, secret)))
              setCredentialFor(undefined);
          }}
          busy={busy}
        />
      )}
    </section>
  );
}

function CreateAdapterDialog({
  onClose,
  onSubmit,
  busy,
}: {
  onClose: () => void;
  onSubmit: (body: { site_id: string; kind: string; name: string; base_url: string; table_name: string; ca_pem: string | null }) => Promise<void>;
  busy: boolean;
}) {
  const { selectableSites } = useSite();
  const [siteId, setSiteId] = useState("");
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("https://");
  const [table, setTable] = useState("sentra_block");
  const [ca, setCa] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void onSubmit({ site_id: siteId, kind: "opnsense", name: name.trim(), base_url: baseUrl.trim(), table_name: table.trim(), ca_pem: ca.trim() || null });
  };
  return (
    <Modal title="Añadir adaptador OPNsense (experimental)" onClose={busy ? () => undefined : onClose}>
      <form className="stack" onSubmit={submit}>
        <p className="small">
          Nace deshabilitado y sin probar. El alias debe existir ya en el firewall y una regla que lo use: Sentra solo
          añade y quita direcciones de ese alias.
        </p>
        <label>
          <span className="muted small">Site</span>
          <select className="input input--select" aria-label="Site" value={siteId} onChange={(e) => setSiteId(e.target.value)}>
            <option value="">Elige…</option>
            {selectableSites.map((s) => (
              <option key={s.site_id} value={s.site_id}>
                {s.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className="muted small">Nombre</span>
          <input className="input" aria-label="Nombre" value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <label>
          <span className="muted small">URL (https, en la lista permitida del servidor)</span>
          <input className="input mono" aria-label="URL" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
        </label>
        <label>
          <span className="muted small">Alias</span>
          <input className="input mono" aria-label="Alias" value={table} onChange={(e) => setTable(e.target.value)} />
        </label>
        <label>
          <span className="muted small">CA propia del firewall en PEM (opcional)</span>
          <textarea className="input mono" rows={3} aria-label="CA" value={ca} onChange={(e) => setCa(e.target.value)} />
        </label>
        <div className="modal__actions">
          <button type="button" className="button" onClick={onClose} disabled={busy}>
            Volver
          </button>
          <button type="submit" className="button button--primary" disabled={busy || !siteId || !name.trim() || !table.trim()}>
            Crear
          </button>
        </div>
      </form>
    </Modal>
  );
}

function CredentialDialog({
  adapter,
  onClose,
  onSubmit,
  busy,
}: {
  adapter: NrAdapterRead;
  onClose: () => void;
  onSubmit: (key: string, secret: string) => Promise<void>;
  busy: boolean;
}) {
  const [key, setKey] = useState("");
  const [secret, setSecret] = useState("");
  return (
    <Modal title={`Credencial de ${adapter.name}`} onClose={busy ? () => undefined : onClose}>
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          void onSubmit(key, secret);
        }}
      >
        <p className="small">
          Usa una clave de API de un usuario con permisos mínimos sobre alias. Se cifra en el servidor y no se vuelve a
          mostrar. Cambiarla deja el adaptador sin probar.
        </p>
        <label>
          <span className="muted small">Clave</span>
          <input className="input mono" autoComplete="off" aria-label="Clave" value={key} onChange={(e) => setKey(e.target.value)} />
        </label>
        <label>
          <span className="muted small">Secreto</span>
          <input
            className="input mono"
            type="password"
            autoComplete="new-password"
            aria-label="Secreto"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
          />
        </label>
        <div className="modal__actions">
          <button type="button" className="button" onClick={onClose} disabled={busy}>
            Volver
          </button>
          <button type="submit" className="button button--primary" disabled={busy || key.length < 8 || secret.length < 8}>
            Guardar
          </button>
        </div>
      </form>
    </Modal>
  );
}
