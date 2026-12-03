// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { IncidentDetail, NrControlDetail, NrControlRead, NrState, Role } from "../api/types";
import { ContainmentWizard, WIZARD_STEPS } from "../components/soar/ContainmentWizard";
import { WithRole } from "../test/auth";
import { NR_STATE_LABELS } from "../lib/networkResponse";
import { SoarPage } from "./SoarPage";

const NOW = new Date().toISOString();
const HASH = "a".repeat(64);

function control(id: string, state: NrState, overrides: Partial<NrControlRead> = {}): NrControlRead {
  return {
    id,
    incident_id: "inc-1",
    incident_number: 7,
    control_type: "endpoint_block_ip",
    contract_version: 1,
    execution_mode: "managed",
    executor_kind: "endpoint_agent",
    state,
    status: "approved",
    summary: `Bloquear 203.0.113.${id.length} en el equipo`,
    target: { address: "203.0.113.7" },
    direction: "outbound",
    asset_id: "asset-1",
    site_id: "site-1",
    scope_label: "PC-01",
    risk_level: "high",
    duration_minutes: 60,
    justification: "Conexiones a C2 confirmadas",
    material_hash: HASH,
    material_version: 1,
    source: { type: null, id: null, label: null },
    target_identity: null,
    protection: null,
    evidence_before: null,
    verification: null,
    result: null,
    requested_by: "analyst",
    created_at: NOW,
    updated_at: NOW,
    queued_at: null,
    verified_at: null,
    active_until: null,
    revert_requested_at: null,
    reverted_at: null,
    reverted_by: null,
    revert_reason: null,
    attempts: 0,
    version: 3,
    expires_at: null,
    required_approvals: 2,
    approvals: 0,
    enforcement_status: "not_evaluated",
    applied_by: null,
    applied_at: null,
    adapter_id: null,
    ...overrides,
  };
}

function detail(c: NrControlRead): NrControlDetail {
  return {
    ...c,
    events: [
      {
        id: 1,
        occurred_at: NOW,
        kind: "created",
        from_state: null,
        to_state: c.state,
        actor: c.requested_by,
        summary: "Solicitud creada",
        details: {},
        execution_id: null,
      },
    ],
    decisions: [],
  };
}

const CONTROLS = [
  control("pending", "pending_approval"),
  control("uncertain", "unknown", { result: { outcome: "applied_unverified" }, execution_mode: "managed" }),
  control("draft1", "draft"),
  control("done", "reverted"),
];

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

let calls: { method: string; path: string; body: unknown }[] = [];

beforeEach(() => {
  calls = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      const path = new URL(input, "http://localhost").pathname.replace("/api/v1", "");
      calls.push({ method, path, body: init.body ? JSON.parse(String(init.body)) : undefined });
      if (method === "GET" && path === "/network-response/controls") return json(200, { items: CONTROLS, total: 4 });
      const match = /^\/network-response\/controls\/([^/]+)(\/[a-z-]+)?$/.exec(path);
      if (match) {
        const found = CONTROLS.find((c) => c.id === match[1]);
        if (!found) return json(404, { error: { code: "not_found", message: path } });
        return json(200, detail(found));
      }
      if (method === "GET" && path === "/network-response/adapters") {
        return json(200, {
          items: [],
          kinds: [{ kind: "opnsense", name: "OPNsense", support: "experimental", detail: "Alias.", can_verify: false }],
        });
      }
      return json(404, { error: { code: "not_found", message: path } });
    }),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderPage(role: Role, url = "/soar") {
  render(
    <MemoryRouter initialEntries={[url]}>
      <WithRole role={role}>
        <SoarPage />
      </WithRole>
    </MemoryRouter>,
  );
}

describe("SoarPage", () => {
  it("agrupa la bandeja y explica el estado incierto sin afirmar neutralización", async () => {
    renderPage("admin");
    const attention = await screen.findByRole("region", { name: "Requieren atención" });
    expect(within(attention).getByText(NR_STATE_LABELS.unknown)).toBeInTheDocument();
    expect(within(attention).getByText(/no puede leerla de vuelta/)).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Pendientes de decisión" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Borradores" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Cerrados" })).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/neutraliz/i);
  });

  it("ningún texto de estado afirma que la amenaza se neutralizó", () => {
    for (const label of Object.values(NR_STATE_LABELS)) expect(label).not.toMatch(/neutraliz|resuelt/i);
    expect(NR_STATE_LABELS.unknown).toBe("Estado incierto: compruébalo");
  });

  it("aprobar envía la huella material vista", async () => {
    renderPage("admin");
    const decision = await screen.findByRole("region", { name: "Pendientes de decisión" });
    fireEvent.click(within(decision).getByRole("button", { name: /Bloquear/ }));
    const approve = await screen.findByRole("button", { name: "Aprobar" });
    fireEvent.click(approve);
    await waitFor(() => expect(calls.some((c) => c.path.endsWith("/approve"))).toBe(true));
    const call = calls.find((c) => c.path.endsWith("/approve"));
    expect(call?.body).toMatchObject({ version: 3, material_hash: HASH });
  });

  it("quien pidió el control no puede aprobarlo", async () => {
    CONTROLS[0] = control("pending", "pending_approval", { requested_by: "admin" });
    try {
      renderPage("admin");
      const decision = await screen.findByRole("region", { name: "Pendientes de decisión" });
      fireEvent.click(within(decision).getByRole("button", { name: /Bloquear/ }));
      expect(await screen.findByRole("button", { name: "Aprobar" })).toBeDisabled();
    } finally {
      CONTROLS[0] = control("pending", "pending_approval");
    }
  });

  it("un analista no ve aprobar ni la pestaña de ejecutores", async () => {
    renderPage("analyst");
    const decision = await screen.findByRole("region", { name: "Pendientes de decisión" });
    expect(screen.queryByRole("tab", { name: "Ejecutores" })).not.toBeInTheDocument();
    fireEvent.click(within(decision).getByRole("button", { name: /Bloquear/ }));
    await screen.findByRole("region", { name: "Línea de tiempo del control" });
    expect(screen.queryByRole("button", { name: "Aprobar" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Despachar al ejecutor" })).not.toBeInTheDocument();
  });

  it("el estado incierto de un perímetro con retirada pedida ofrece registrar la retirada", async () => {
    CONTROLS[1] = control("uncertain", "unknown", { revert_requested_at: NOW, executor_kind: "perimeter_adapter" });
    try {
      renderPage("admin");
      const attention = await screen.findByRole("region", { name: "Requieren atención" });
      fireEvent.click(within(attention).getByRole("button", { name: /Bloquear/ }));
      fireEvent.click(await screen.findByRole("button", { name: "Registrar retirado" }));
      const note = await screen.findByRole("textbox", { name: "Nota" });
      fireEvent.change(note, { target: { value: "Comprobado en el alias" } });
      const buttons = screen.getAllByRole("button", { name: "Registrar retirado" });
      fireEvent.click(buttons[buttons.length - 1] as HTMLElement);
      await waitFor(() => expect(calls.some((c) => c.path.endsWith("/manual-report"))).toBe(true));
      expect(calls.find((c) => c.path.endsWith("/manual-report"))?.body).toMatchObject({ outcome: "removed" });
    } finally {
      CONTROLS[1] = control("uncertain", "unknown", { result: { outcome: "applied_unverified" } });
    }
  });

  it("la pestaña de ejecutores avisa de que OPNsense no lee de vuelta", async () => {
    renderPage("admin", "/soar?tab=executors");
    expect(await screen.findByText(/Sin lectura de vuelta/)).toBeInTheDocument();
  });
});

const INCIDENT = {
  incident_id: "inc-1",
  number: 7,
  asset_refs: [
    {
      asset_id: "asset-1",
      name: "PC-01",
      exists: true,
      primary_ip: "192.168.1.10",
      source: "manual",
      added_at: NOW,
      context: null,
      context_snapshot: null,
      resolved_context_snapshot: null,
    },
  ],
} as unknown as IncidentDetail;

const CAPABILITY = {
  id: "endpoint_block_ip",
  name: "Bloquear una IP en el equipo",
  description: "Regla propia en el firewall del equipo.",
  effect: "El equipo no podrá hablar con la IP.",
  limitations: ["No cubre otros equipos."],
  risk_level: "high",
  executors: ["endpoint_agent", "manual"],
  modes: ["manual", "dry_run", "managed"],
  operations: ["apply", "revert"],
  requires_asset: true,
  requires_site: false,
  directional: true,
  unsupported_reason: null,
  availability: [
    { executor: "endpoint_agent", available: true, reason: null, detail: "Helper con heartbeat reciente." },
    { executor: "manual", available: true, reason: null, detail: "" },
  ],
};

function wizardFetch(allowed: boolean) {
  return vi.fn(async (input: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    const url = new URL(input, "http://localhost");
    const path = url.pathname.replace("/api/v1", "");
    calls.push({ method, path, body: init.body ? JSON.parse(String(init.body)) : undefined });
    if (path === "/network-response/catalog") {
      return json(200, { contract_version: 1, enabled: true, max_duration_minutes: 1440, capabilities: [CAPABILITY] });
    }
    if (path === "/network-response/incidents/inc-1/proposals") {
      return json(200, {
        scenario: "ioc_ip",
        scenario_name: "IOC",
        items: [
          {
            proposal_id: "p1",
            scenario: "ioc_ip",
            title: "Bloquear 203.0.113.7 en PC-01",
            rationale: "Coincidencia de TI maliciosa.",
            control_type: "endpoint_block_ip",
            target: { address: "203.0.113.7" },
            direction: "outbound",
            asset_id: "asset-1",
            site_id: null,
            source: { type: "threat_match", id: "m1", label: "TI" },
            caveats: ["No cubre otros equipos."],
          },
        ],
      });
    }
    if (path === "/network-response/incidents/inc-1/preview") {
      return json(200, {
        control_type: "endpoint_block_ip",
        execution_mode: "managed",
        executor: "endpoint_agent",
        summary: "Bloquear 203.0.113.7 saliente en PC-01",
        risk_level: "high",
        allowed,
        blockers: allowed ? [] : [{ code: "network_control_protected_address", message: "Dirección protegida." }],
        warnings: [],
        protection: { checked: true, blocked: !allowed, matches: [], checked_entries: 3 },
        executor_availability: CAPABILITY.availability[0],
        effect: "El equipo no podrá hablar con la IP.",
        limitations: ["No cubre otros equipos."],
        material_hash: HASH,
        required_approvals: 2,
      });
    }
    if (path === "/network-response/incidents/inc-1/controls") {
      return json(201, detail(control("new", "pending_approval")));
    }
    return json(404, { error: { code: "not_found", message: path } });
  });
}

function renderWizard(onCreated = vi.fn()) {
  render(
    <MemoryRouter>
      <WithRole role="analyst">
        <ContainmentWizard incident={INCIDENT} onClose={vi.fn()} onCreated={onCreated} />
      </WithRole>
    </MemoryRouter>,
  );
  return onCreated;
}

async function next() {
  const button = screen.getByRole("button", { name: "Siguiente" });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
}

describe("ContainmentWizard", () => {
  it("tiene 12 pasos", () => {
    expect(WIZARD_STEPS).toHaveLength(12);
  });

  it("recorre los 12 pasos desde una propuesta y envía a aprobación sin aplicar nada", async () => {
    vi.stubGlobal("fetch", wizardFetch(true));
    const onCreated = renderWizard();
    fireEvent.click(await screen.findByLabelText("IP de un indicador malicioso"));
    await next(); // -> propuestas
    fireEvent.click(await screen.findByRole("radio", { name: /Bloquear 203.0.113.7 en PC-01/ }));
    await next(); // -> tipo
    expect(screen.getByRole("radio", { name: /Bloquear una IP en el equipo/ })).toBeChecked();
    await next(); // -> objetivo
    expect(screen.getByRole("textbox", { name: "Dirección IP" })).toHaveValue("203.0.113.7");
    await next(); // -> alcance
    expect(screen.getByRole("combobox", { name: "Equipo" })).toHaveValue("asset-1");
    await next(); // -> ejecutor
    expect(await screen.findByText(/Helper con heartbeat reciente/)).toBeInTheDocument();
    await next(); // -> modo
    fireEvent.click(screen.getByRole("radio", { name: /Gestionado/ }));
    await next(); // -> duración
    await next(); // -> justificación
    fireEvent.change(screen.getByRole("textbox", { name: "Justificación" }), {
      target: { value: "Conexiones a C2 confirmadas por TI" },
    });
    await next(); // -> vista previa
    expect(await screen.findByText("Bloquear 203.0.113.7 saliente en PC-01")).toBeInTheDocument();
    await next(); // -> confirmación
    expect(screen.getByText(/no elimina un compromiso/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Siguiente" })).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: /He revisado/ }));
    await next(); // -> crear
    fireEvent.click(screen.getByRole("button", { name: "Enviar a aprobación" }));
    expect(await screen.findByText(/Nada se ha aplicado todavía/)).toBeInTheDocument();
    expect(onCreated).toHaveBeenCalled();
    const create = calls.find((c) => c.path === "/network-response/incidents/inc-1/controls");
    expect(create?.body).toMatchObject({
      control_type: "endpoint_block_ip",
      execution_mode: "managed",
      target: { address: "203.0.113.7" },
      direction: "outbound",
      asset_id: "asset-1",
      submit: true,
      source: { type: "threat_match", id: "m1" },
    });
    expect((create?.body as { idempotency_key: string }).idempotency_key).toMatch(/^wiz-/);
  });

  it("una vista previa bloqueada por dirección protegida no deja continuar", async () => {
    vi.stubGlobal("fetch", wizardFetch(false));
    renderWizard();
    fireEvent.click(await screen.findByLabelText("IP de un indicador malicioso"));
    await next();
    fireEvent.click(await screen.findByRole("radio", { name: /Bloquear 203.0.113.7 en PC-01/ }));
    for (let i = 0; i < 5; i += 1) await next();
    await next(); // modo manual por defecto
    await next();
    fireEvent.change(screen.getByRole("textbox", { name: "Justificación" }), {
      target: { value: "Conexiones a C2 confirmadas por TI" },
    });
    await next();
    expect(await screen.findByText("Dirección protegida.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Siguiente" })).toBeDisabled();
    expect(calls.some((c) => c.path.endsWith("/controls"))).toBe(false);
  });
});
