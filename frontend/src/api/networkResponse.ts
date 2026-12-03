// API de la Fase 7G (SOAR y respuesta de red controlada). Módulo aparte: solo lo cargan la
// página SOAR y el detalle del incidente (React.lazy). Toda mutación lleva la `version` leída;
// un 409 network_control_conflict significa que otra persona cambió el control.
import { apiGet, apiPatch, apiPost, apiPut } from "./client";
import type {
  NrAdapterList,
  NrAdapterRead,
  NrCapabilityCatalog,
  NrControlCreate,
  NrControlDetail,
  NrControlList,
  NrControlPreview,
  NrControlSpec,
  NrDraftsResult,
  NrMode,
  NrProposalList,
  NrScenario,
  NrState,
} from "./types";

const BASE = "/network-response";
const enc = encodeURIComponent;

export interface NrQuery {
  state?: NrState[];
  incidentId?: string;
  limit?: number;
  offset?: number;
}

function query(q: NrQuery): string {
  const search = new URLSearchParams();
  q.state?.forEach((s) => search.append("state", s));
  if (q.incidentId) search.set("incident_id", q.incidentId);
  if (q.limit) search.set("limit", String(q.limit));
  if (q.offset) search.set("offset", String(q.offset));
  const text = search.toString();
  return text ? `?${text}` : "";
}

export const networkResponseApi = {
  catalog: (scope: { assetId?: string; siteId?: string } = {}, signal?: AbortSignal) => {
    const search = new URLSearchParams();
    if (scope.assetId) search.set("asset_id", scope.assetId);
    if (scope.siteId) search.set("site_id", scope.siteId);
    const text = search.toString();
    return apiGet<NrCapabilityCatalog>(`${BASE}/catalog${text ? `?${text}` : ""}`, { signal });
  },
  list: (q: NrQuery = {}, signal?: AbortSignal) => apiGet<NrControlList>(`${BASE}/controls${query(q)}`, { signal }),
  get: (id: string, signal?: AbortSignal) => apiGet<NrControlDetail>(`${BASE}/controls/${enc(id)}`, { signal }),
  preview: (incidentId: string, spec: NrControlSpec) =>
    apiPost<NrControlPreview>(`${BASE}/incidents/${enc(incidentId)}/preview`, spec),
  create: (incidentId: string, body: NrControlCreate) =>
    apiPost<NrControlDetail>(`${BASE}/incidents/${enc(incidentId)}/controls`, body),
  submit: (id: string, version: number) => apiPost<NrControlDetail>(`${BASE}/controls/${enc(id)}/submit`, { version }),
  cancel: (id: string, version: number) => apiPost<NrControlDetail>(`${BASE}/controls/${enc(id)}/cancel`, { version }),
  approve: (id: string, version: number, materialHash: string, note?: string) =>
    apiPost<NrControlDetail>(`${BASE}/controls/${enc(id)}/approve`, {
      version,
      material_hash: materialHash,
      note: note || null,
    }),
  reject: (id: string, version: number, note: string) =>
    apiPost<NrControlDetail>(`${BASE}/controls/${enc(id)}/reject`, { version, note }),
  dispatch: (id: string, version: number) =>
    apiPost<NrControlDetail>(`${BASE}/controls/${enc(id)}/dispatch`, { version }),
  simulate: (id: string, version: number) =>
    apiPost<NrControlDetail>(`${BASE}/controls/${enc(id)}/simulate`, { version }),
  revert: (id: string, version: number, note: string) =>
    apiPost<NrControlDetail>(`${BASE}/controls/${enc(id)}/revert`, { version, note }),
  manualReport: (id: string, version: number, outcome: "applied" | "removed", note: string) =>
    apiPost<NrControlDetail>(`${BASE}/controls/${enc(id)}/manual-report`, { version, outcome, note }),
  update: (id: string, version: number, changes: Partial<NrControlSpec> & { justification?: string }) =>
    apiPatch<NrControlDetail>(`${BASE}/controls/${enc(id)}`, { version, ...changes }),
  proposals: (incidentId: string, scenario: NrScenario, signal?: AbortSignal) =>
    apiGet<NrProposalList>(`${BASE}/incidents/${enc(incidentId)}/proposals?scenario=${enc(scenario)}`, { signal }),
  drafts: (
    incidentId: string,
    body: { scenario: NrScenario; execution_mode: Extract<NrMode, "manual" | "managed">; duration_minutes: number; proposal_ids: string[] },
  ) => apiPost<NrDraftsResult>(`${BASE}/incidents/${enc(incidentId)}/drafts`, body),
  adapters: (signal?: AbortSignal) => apiGet<NrAdapterList>(`${BASE}/adapters`, { signal }),
  createAdapter: (body: { site_id: string; kind: string; name: string; base_url: string; table_name: string; ca_pem?: string | null }) =>
    apiPost<NrAdapterRead>(`${BASE}/adapters`, body),
  setCredential: (id: string, version: number, key: string, secret: string) =>
    apiPut<NrAdapterRead>(`${BASE}/adapters/${enc(id)}/credential`, { version, key, secret }),
  testAdapter: (id: string, version: number) => apiPost<NrAdapterRead>(`${BASE}/adapters/${enc(id)}/test`, { version }),
  enableAdapter: (id: string, version: number) =>
    apiPost<NrAdapterRead>(`${BASE}/adapters/${enc(id)}/enable`, { version }),
  disableAdapter: (id: string, version: number) =>
    apiPost<NrAdapterRead>(`${BASE}/adapters/${enc(id)}/disable`, { version }),
};
