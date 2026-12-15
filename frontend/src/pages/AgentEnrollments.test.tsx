// @vitest-environment jsdom
// Vive en pages/ y no junto al componente porque comprueba explícitamente que el token no
// llega al almacenamiento del navegador, y tests/security.test.ts prohíbe nombrar esas APIs en
// el código de gestión de agentes.
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WithRole } from "../test/auth";
import type { EnrollmentToken, Role } from "../api/types";
import { AgentsPage } from "./AgentsPage";
import { formatCountdown, secondsLeft } from "../components/agents/EnrollmentsPanel";

// Valor de prueba: forma correcta, nunca emitido por un servidor. Solo viaja dentro del ZIP.
const TOKEN = "sentra_et_TEST-not-a-real-token_0123456789abcdef";
const ZIP_BYTES = new TextEncoder().encode(`PK-fake-zip token=${TOKEN}`);
const NOW = Date.now();
const iso = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();

function enrollment(overrides: Partial<EnrollmentToken> = {}): EnrollmentToken {
  return {
    token_id: "22222222-2222-2222-2222-222222222222",
    state: "active",
    created_at: iso(-60_000),
    expires_at: iso(14 * 60_000),
    consumed_at: null,
    revoked_at: null,
    last_used_at: null,
    max_uses: 1,
    use_count: 0,
    expected_platform: "windows",
    expected_hostname: "PC01",
    note: null,
    created_via: "dashboard",
    last_asset_id: null,
    site_id: null,
    site_name: null,
    kind: "package",
    created_by: "admin",
    expected_architecture: "x64",
    display_name: "Portátil de Ana",
    label: null,
    server_url: "https://sentra.example.local",
    reissued_from: null,
    ...overrides,
  };
}

const TARGETS = [
  { platform: "windows", architecture: "x64", supported: true, verified: true, formats: ["zip"], note: "Windows.", installer_available: false, installer_version: null },
  { platform: "windows", architecture: "arm64", supported: false, verified: false, formats: [], note: "Sin ARM64.", installer_available: false, installer_version: null },
  { platform: "linux", architecture: "amd64", supported: true, verified: true, formats: ["tar.gz"], note: "Linux.", installer_available: true, installer_version: "0.8.0" },
  { platform: "linux", architecture: "arm64", supported: true, verified: false, formats: ["tar.gz"], note: "Sin CI.", installer_available: false, installer_version: null },
  { platform: "macos", architecture: "arm64", supported: true, verified: true, formats: ["pkg"], note: "macOS.", installer_available: false, installer_version: null },
  { platform: "macos", architecture: "x86_64", supported: true, verified: true, formats: ["pkg"], note: "macOS Intel.", installer_available: false, installer_version: null },
];

type Handler = (init: RequestInit) => Response;
let routes: Record<string, Handler>;
let calls: { method: string; path: string; init: RequestInit }[];

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function zip(): Response {
  return new Response(ZIP_BYTES, {
    status: 201,
    headers: {
      "Content-Type": "application/zip",
      "Content-Disposition": 'attachment; filename="SENTRA-Agent-Windows-PC01-x64.zip"',
      "X-Sentra-SHA256": "ab".repeat(32),
    },
  });
}

let saved: { name: string; size: number }[];

beforeEach(() => {
  calls = [];
  saved = [];
  routes = {
    "GET /agents": () => json(200, { summary: { total: 0, online: 0, offline: 0, pending: 0, revoked: 0, archived: 0 }, items: [] }),
    "GET /console": () =>
      json(200, { enrollment_token_ttl_minutes: 15, suggested_server_urls: ["https://sentra.example.local"], server_url_configured: false }),
    "GET /console/enrollment-tokens": () => json(200, { items: [] }),
    "GET /console/enrollment-packages": () => json(200, { items: [enrollment()] }),
    "GET /console/enrollment-platforms": () =>
      json(200, { ttl_minutes: 15, targets: TARGETS, server_url: null, server_url_locked: false }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      const path = new URL(input, "http://localhost").pathname.replace("/api/v1", "");
      calls.push({ method, path, init });
      const handler = routes[`${method} ${path}`];
      return handler ? handler(init) : json(404, { error: { code: "not_found", message: `no route ${path}` } });
    }),
  );
  // saveBlob crea un enlace temporal: se intercepta el clic para comprobar qué se guarda.
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: vi.fn(() => "blob:test"), revokeObjectURL: vi.fn() }));
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    saved.push({ name: this.download, size: 0 });
  });
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function renderPage(role: Role = "admin") {
  return render(
    <MemoryRouter>
      <WithRole role={role}>
        <AgentsPage />
      </WithRole>
    </MemoryRouter>,
  );
}

async function panel() {
  renderPage();
  return screen.findByRole("region", { name: "Enrolamientos por equipo" });
}

async function openCreate() {
  const section = await panel();
  fireEvent.click(within(section).getByRole("button", { name: "+ Nuevo enrolamiento" }));
  return screen.getByRole("dialog", { name: "Nuevo enrolamiento por equipo" });
}

describe("EnrollmentsPanel", () => {
  it("lists enrollments without any token and explains when the lifetime starts", async () => {
    const section = await panel();
    expect(await within(section).findByText("Portátil de Ana")).toBeInTheDocument();
    expect(within(section).getByText("PC01")).toBeInTheDocument();
    expect(section.textContent).toContain("empieza al generarlo, no al ejecutar el instalador");
    expect(section.textContent).not.toContain("sentra_et_");
    // Contador de caducidad visible y accesible.
    expect(within(section).getByLabelText(/Caduca en 1[34]:\d\d/)).toBeInTheDocument();
  });

  it("is hidden for analysts and viewers (the backend also answers 403)", async () => {
    for (const role of ["analyst", "viewer"] as Role[]) {
      renderPage(role);
      await screen.findByRole("heading", { name: "Agentes" });
      expect(screen.queryByRole("region", { name: "Enrolamientos por equipo" })).toBeNull();
      cleanup();
    }
    expect(calls.some((c) => c.path === "/console/enrollment-packages")).toBe(false);
  });

  it("marks unsupported architectures as unavailable and unverified ones as such", async () => {
    const dialog = await openCreate();
    const arch = await within(dialog).findByLabelText("Arquitectura");
    await waitFor(() => expect(within(arch).getByRole("option", { name: /ARM64 \(no disponible\)/ })).toBeDisabled());
    fireEvent.change(within(dialog).getByLabelText("Plataforma"), { target: { value: "linux" } });
    expect(within(arch).getByRole("option", { name: /ARM64 \(sin verificar\)/ })).toBeEnabled();
    fireEvent.change(within(dialog).getByLabelText("Plataforma"), { target: { value: "macos" } });
    expect(within(arch).getByRole("option", { name: "Intel x86_64" })).toBeEnabled();
  });

  it("generates the package, downloads the ZIP once and never keeps the token", async () => {
    let sent: Record<string, unknown> = {};
    routes["POST /console/enrollment-packages"] = (init) => {
      sent = JSON.parse(String(init.body)) as Record<string, unknown>;
      return zip();
    };
    const dialog = await openCreate();
    const submit = within(dialog).getByRole("button", { name: "Generar y descargar paquete" });
    expect(submit).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("Nombre descriptivo del equipo"), { target: { value: "PC de Ana" } });
    fireEvent.change(within(dialog).getByLabelText(/^Hostname esperado/), { target: { value: "PC01" } });
    await waitFor(() => expect(submit).toBeEnabled());
    fireEvent.click(submit);

    const notice = await screen.findByText(/Paquete descargado:/);
    expect(sent).toEqual({
      display_name: "PC de Ana",
      platform: "windows",
      architecture: "x64",
      hostname: "PC01",
      server_url: "https://sentra.example.local",
    });
    expect(sent).not.toHaveProperty("ttl_minutes");
    const post = calls.find((c) => c.method === "POST" && c.path === "/console/enrollment-packages");
    expect(post?.init.cache).toBe("no-store");
    expect(saved.map((s) => s.name)).toEqual(["SENTRA-Agent-Windows-PC01-x64.zip"]);
    const box = notice.closest("[role=status]") as HTMLElement;
    expect(box.textContent).toContain("-EnrollmentPackage");
    expect(box.textContent).toContain("sentra-enrollment-PC01.conf");
    // El token solo estaba dentro del ZIP: ni en la página ni en el almacenamiento del navegador.
    expect(document.body.textContent).not.toContain(TOKEN);
    expect(JSON.stringify({ ...localStorage })).not.toContain("sentra_et_");
    expect(JSON.stringify({ ...sessionStorage })).not.toContain("sentra_et_");
  });

  it("shows the API error and does not pretend a download happened", async () => {
    routes["POST /console/enrollment-packages"] = () =>
      json(422, { error: { code: "enrollment_server_url_not_allowed", message: "server_url must be the configured AGENT_SERVER_URL" } });
    const dialog = await openCreate();
    fireEvent.change(within(dialog).getByLabelText("Nombre descriptivo del equipo"), { target: { value: "x" } });
    fireEvent.change(within(dialog).getByLabelText(/^Hostname esperado/), { target: { value: "PC01" } });
    const submit = within(dialog).getByRole("button", { name: "Generar y descargar paquete" });
    await waitFor(() => expect(submit).toBeEnabled());
    fireEvent.click(submit);
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("AGENT_SERVER_URL");
    expect(saved).toEqual([]);
  });

  it("refuses an invalid hostname before calling the server", async () => {
    const dialog = await openCreate();
    fireEvent.change(within(dialog).getByLabelText("Nombre descriptivo del equipo"), { target: { value: "x" } });
    fireEvent.change(within(dialog).getByLabelText(/^Hostname esperado/), { target: { value: "pc ana" } });
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Hostname no válido");
    expect(within(dialog).getByRole("button", { name: "Generar y descargar paquete" })).toBeDisabled();
  });

  it("uses the configured server URL read-only when the server locks it", async () => {
    routes["GET /console/enrollment-platforms"] = () =>
      json(200, { ttl_minutes: 15, targets: TARGETS, server_url: "https://sentra.corp", server_url_locked: true });
    let sent: Record<string, unknown> = {};
    routes["POST /console/enrollment-packages"] = (init) => {
      sent = JSON.parse(String(init.body)) as Record<string, unknown>;
      return zip();
    };
    const dialog = await openCreate();
    const url = within(dialog).getByLabelText(/^Servidor SENTRA autorizado/);
    await waitFor(() => expect(url).toHaveValue("https://sentra.corp"));
    expect(url).toHaveAttribute("readonly");
    fireEvent.change(within(dialog).getByLabelText("Nombre descriptivo del equipo"), { target: { value: "x" } });
    fireEvent.change(within(dialog).getByLabelText(/^Hostname esperado/), { target: { value: "PC01" } });
    const submit = within(dialog).getByRole("button", { name: "Generar y descargar paquete" });
    await waitFor(() => expect(submit).toBeEnabled());
    fireEvent.click(submit);
    await screen.findByText(/Paquete descargado:/);
    expect(sent).not.toHaveProperty("server_url");
  });

  it("revokes a pending enrollment only after confirmation", async () => {
    routes["POST /console/enrollment-tokens/22222222-2222-2222-2222-222222222222/revoke"] = () =>
      json(200, enrollment({ state: "revoked" }));
    const section = await panel();
    fireEvent.click(await within(section).findByRole("button", { name: "Revocar" }));
    const dialog = screen.getByRole("dialog", { name: "Revocar enrolamiento pendiente" });
    expect(dialog.textContent).toContain("no afecta a ningún agente ya registrado");
    expect(calls.some((c) => c.path.endsWith("/revoke"))).toBe(false);
    fireEvent.click(within(dialog).getByRole("button", { name: "Revocar enrolamiento" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/revoke"))).toBe(true));
  });

  it("reissues a new package and downloads it; consumed ones link to the asset instead", async () => {
    routes["GET /console/enrollment-packages"] = () =>
      json(200, {
        items: [
          enrollment(),
          enrollment({ token_id: "33333333-3333-3333-3333-333333333333", state: "consumed", last_asset_id: "a1", display_name: "Equipo ya usado" }),
        ],
      });
    routes["POST /console/enrollment-packages/22222222-2222-2222-2222-222222222222/reissue"] = () => zip();
    const section = await panel();
    const usedRow = (await within(section).findByText("Equipo ya usado")).closest("tr") as HTMLElement;
    expect(within(usedRow).queryByRole("button", { name: "Generar nuevo" })).toBeNull();
    expect(within(usedRow).getByRole("link", { name: "Ver activo" })).toHaveAttribute("href", "/assets/a1");
    const row = within(section).getByText("Portátil de Ana").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Generar nuevo" }));
    const dialog = screen.getByRole("dialog", { name: "Generar un enrolamiento nuevo" });
    expect(dialog.textContent).toContain("nunca se reactiva ni se prorroga");
    fireEvent.click(within(dialog).getByRole("button", { name: "Generar y descargar" }));
    await screen.findByText(/Paquete descargado:/);
    expect(saved.map((s) => s.name)).toEqual(["SENTRA-Agent-Windows-PC01-x64.zip"]);
  });

  it("shows the details with the audit events and normalized reasons", async () => {
    routes["GET /console/enrollment-packages/22222222-2222-2222-2222-222222222222"] = () =>
      json(200, {
        ...enrollment(),
        asset_hostname: null,
        events: [
          { created_at: iso(-60_000), action: "enrollment_created", result: "success", actor: "admin", reason: null },
          { created_at: iso(-30_000), action: "enrollment_rejected", result: "denied", actor: "system", reason: "hostname_mismatch" },
        ],
      });
    const section = await panel();
    fireEvent.click(await within(section).findByRole("button", { name: "Detalles" }));
    const dialog = screen.getByRole("dialog", { name: "Detalle del enrolamiento" });
    const events = await within(dialog).findByRole("list", { name: "Eventos del enrolamiento" });
    expect(events.textContent).toContain("Intento rechazado (hostname distinto)");
    expect(dialog.textContent).toContain("no se puede ver ni descargar de nuevo");
  });
});

describe("countdown helpers", () => {
  it("never goes below zero and pads seconds", () => {
    expect(secondsLeft(new Date(Date.now() - 5000).toISOString(), Date.now())).toBe(0);
    expect(formatCountdown(65)).toBe("1:05");
    expect(formatCountdown(900)).toBe("15:00");
  });
});
