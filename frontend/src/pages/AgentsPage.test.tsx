// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WithRole } from "../test/auth";
import type { Agent, EnrollmentToken, Role } from "../api/types";
import { AgentsPage } from "./AgentsPage";

// Test value only: the right shape, never issued by a server.
const TOKEN = "sentra_et_TEST-not-a-real-token_0123456789abcdef";
const NOW = Date.now();
const iso = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();

function agent(overrides: Partial<Agent>): Agent {
  return {
    asset_id: crypto.randomUUID(),
    agent_id: crypto.randomUUID(),
    display_name: "pc",
    hostname: "pc",
    primary_ip: "192.168.50.10",
    os_name: "Linux",
    os_version: "Ubuntu 24.04",
    architecture: "x86_64",
    platform: "linux",
    agent_version: "0.1.0",
    installation_method: null,
    monitoring_method: "agent",
    status: "online",
    credential_status: "active",
    enrolled_at: iso(-86_400_000),
    credential_issued_at: iso(-86_400_000),
    revoked_at: null,
    last_seen_at: iso(-10_000),
    asset_state: "active",
    archived_at: null,
    lifecycle_version: 0,
    site_id: "00000000-0000-0000-0000-00000000d5f1",
    site_name: "Principal",
    credential_source: "enrollment_token",
    rotation_pending: false,
    rotation_requested_at: null,
    rotation_reason: null,
    transport: "https",
    transport_at: null,
    insecure_transport_at: null,
    ingest_throttled_at: null,
    ingest_rejections: 0,
    ...overrides,
  };
}

const AGENTS = [
  agent({ hostname: "ravenslg", display_name: "ravenslg", os_name: "Windows", platform: "windows" }),
  agent({ hostname: "linux-off", status: "offline", last_seen_at: iso(-3_600_000) }),
  agent({ hostname: "linux-revoked", status: "offline", credential_status: "revoked", revoked_at: iso(-60_000) }),
  agent({ hostname: "linux-new", status: "unknown", last_seen_at: null }),
];
const [RAVENSLG, OFFLINE, REVOKED] = AGENTS as [Agent, Agent, Agent, Agent];
const SUMMARY = { total: 4, online: 1, offline: 1, pending: 1, revoked: 1, archived: 0 };

function tokenRow(overrides: Partial<EnrollmentToken> = {}): EnrollmentToken {
  return {
    token_id: "11111111-1111-1111-1111-111111111111",
    state: "active",
    created_at: iso(0),
    expires_at: iso(15 * 60_000),
    consumed_at: null,
    revoked_at: null,
    last_used_at: null,
    max_uses: 1,
    use_count: 0,
    expected_platform: "linux",
    expected_hostname: null,
    note: null,
    created_via: "dashboard",
    last_asset_id: null,
    site_id: null,
    site_name: null,
    kind: "token",
    created_by: null,
    expected_architecture: null,
    display_name: null,
    label: null,
    server_url: null,
    reissued_from: null,
    ...overrides,
  };
}

type Handler = (init: RequestInit) => { status?: number; body: unknown };

let routes: Record<string, Handler>;
let calls: { method: string; path: string; init: RequestInit }[];

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

beforeEach(() => {
  calls = [];
  routes = {
    "GET /agents": () => ({ body: { summary: SUMMARY, items: AGENTS } }),
    "GET /console": () => ({
      body: {
        enrollment_token_ttl_minutes: 15,
        suggested_server_urls: ["https://192.168.50.201:8443"],
        server_url_configured: false,
      },
    }),
    "GET /console/enrollment-tokens": () => ({ body: { items: [] } }),
    "GET /console/enrollment-packages": () => ({ body: { items: [] } }),
    "GET /console/enrollment-platforms": () => ({
      body: { ttl_minutes: 15, targets: [], server_url: null, server_url_locked: false },
    }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      const path = new URL(input, "http://localhost").pathname.replace("/api/v1", "");
      calls.push({ method, path, init });
      const handler = routes[`${method} ${path}`];
      if (!handler) return json(404, { error: { code: "not_found", message: `no route ${path}` } });
      const { status = 200, body } = handler(init);
      return json(status, body);
    }),
  );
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

async function openWizard() {
  renderPage();
  const add = await screen.findByRole("button", { name: "+ Añadir agente" });
  await waitFor(() => expect(add).toBeEnabled());
  fireEvent.click(add);
  return screen.getByRole("dialog", { name: "Añadir agente" });
}

async function generateToken() {
  routes["POST /console/enrollment-tokens"] = () => ({
    status: 201,
    body: { ...tokenRow(), token: TOKEN },
  });
  routes["GET /console/enrollment-tokens"] = () => ({ body: { items: [tokenRow()] } });
  const dialog = await openWizard();
  fireEvent.click(within(dialog).getByRole("button", { name: "Continuar" }));
  fireEvent.click(within(dialog).getByRole("button", { name: "Generar token de instalación" }));
  await within(dialog).findByLabelText("Token de instalación");
  return dialog;
}

describe("AgentsPage", () => {
  it("shows the loading state first", () => {
    renderPage();
    expect(screen.getByRole("status")).toHaveTextContent("Cargando agentes…");
  });

  it("renders summary cards and every agent state", async () => {
    renderPage();
    expect(await screen.findByText("ravenslg")).toBeInTheDocument();
    const stats = screen.getByRole("region", { name: "Agentes por estado" });
    for (const [label, value] of [["Total", 4], ["En línea", 1], ["Sin conexión", 1], ["Revocados", 1]] as const) {
      expect(within(stats).getByText(label).nextSibling).toHaveTextContent(String(value));
    }
    const rows = screen.getAllByRole("row").slice(1);
    const stateOf = (name: string) => rows.find((r) => r.textContent?.includes(name))!;
    expect(within(stateOf("ravenslg")).getByText("En línea")).toBeInTheDocument();
    expect(within(stateOf("linux-off")).getByText("Sin conexión")).toBeInTheDocument();
    expect(within(stateOf("linux-revoked")).getAllByText("Revocado").length).toBeGreaterThan(0);
    expect(within(stateOf("linux-new")).getByText("Pendiente")).toBeInTheDocument();
    expect(within(stateOf("linux-revoked")).getByRole("button", { name: "Reactivar…" })).toBeInTheDocument();
  });

  it("filters by state from the summary cards", async () => {
    renderPage();
    await screen.findByText("ravenslg");
    fireEvent.click(screen.getByRole("button", { name: /Revocados/ }));
    expect(screen.queryByText("ravenslg")).not.toBeInTheDocument();
    expect(screen.getByText("linux-revoked")).toBeInTheDocument();
  });

  it("shows an error state when the agent list cannot be loaded", async () => {
    routes["GET /agents"] = () => ({ status: 500, body: { error: { code: "internal_error", message: "boom" } } });
    renderPage();
    expect(await screen.findByRole("alert")).toHaveTextContent("boom");
  });

  it("explains when management cannot be loaded and disables the actions (admin)", async () => {
    routes["GET /console"] = () => ({
      status: 500,
      body: { error: { code: "internal_error", message: "boom" } },
    });
    renderPage("admin");
    expect(await screen.findByText(/no está disponible ahora mismo: boom/, { selector: ".banner" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "+ Añadir agente" })).toBeDisabled();
    expect(screen.getAllByRole("button", { name: "Revocar" })[0]).toBeDisabled();
    expect(calls.some((c) => c.path === "/console/enrollment-tokens")).toBe(false);
  });

  // Fase 4G: viewer y analyst consultan los agentes pero no ven ninguna acción de gestión
  // ni los tokens de instalación (y el backend respondería 403 de todos modos).
  it.each(["viewer", "analyst"] as const)("%s: solo lectura, sin acciones ni tokens", async (role) => {
    renderPage(role);
    expect(await screen.findByText("ravenslg")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "+ Añadir agente" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revocar" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reactivar…" })).not.toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Tokens de instalación" })).not.toBeInTheDocument();
    expect(calls.some((c) => c.path.startsWith("/console"))).toBe(false);
  });

  it("admin: ve las acciones y los tokens", async () => {
    renderPage("admin");
    expect(await screen.findByRole("button", { name: "+ Añadir agente" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Tokens de instalación" })).toBeInTheDocument();
  });
});

describe("Add agent wizard", () => {
  it("offers Linux (default) and Windows, no longer as coming soon", async () => {
    const dialog = await openWizard();
    expect(within(dialog).getByRole("radio", { name: /Linux/ })).toHaveAttribute("aria-checked", "true");
    const windows = within(dialog).getByRole("radio", { name: /Windows/ });
    expect(windows).toBeEnabled();
    expect(dialog).not.toHaveTextContent("Próximamente");
    fireEvent.click(windows);
    expect(windows).toHaveAttribute("aria-checked", "true");
  });

  it("Windows: one-time windows token, PowerShell installer, token never in a command", async () => {
    routes["POST /console/enrollment-tokens"] = () => ({
      status: 201,
      body: { ...tokenRow({ expected_platform: "windows" }), token: TOKEN },
    });
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByRole("radio", { name: /Windows/ }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Continuar" }));
    expect(dialog).toHaveTextContent("Plataforma Windows · un solo uso");
    fireEvent.change(within(dialog).getByPlaceholderText("https://sentra.example.local"), {
      target: { value: "http://localhost:8000" },
    });
    expect(dialog).toHaveTextContent("localhost/127.0.0.1 es el propio equipo Windows");
    fireEvent.change(within(dialog).getByPlaceholderText("https://sentra.example.local"), {
      target: { value: "https://192.168.50.201:8443" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Generar token de instalación" }));
    await within(dialog).findByLabelText("Token de instalación");

    const create = calls.find((c) => c.method === "POST" && c.path === "/console/enrollment-tokens")!;
    expect(JSON.parse(create.init.body as string)).toEqual({ expected_platform: "windows", max_uses: 1 });
    const commands = () => within(dialog).getAllByText((_, el) => el?.tagName === "PRE").map((el) => el.textContent);
    const text = commands().join("\n");
    expect(text).not.toContain(TOKEN);
    expect(text).toContain(
      "powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-sentra-agent.ps1 -Server 'https://192.168.50.201:8443'",
    );
    expect(text).not.toContain("-Reenroll");
    expect(text).toContain("Get-Service SentraAgent");
    expect(dialog).toHaveTextContent("como administrador");
    expect(dialog).not.toHaveTextContent("Paquete Debian");

    fireEvent.click(within(dialog).getByRole("tab", { name: "Archivo (-TokenFile)" }));
    expect(commands().join("\n")).toContain("-TokenFile .\\enrollment.token");
    expect(commands().join("\n")).not.toContain(TOKEN);
  });

  it("macOS: token restringido a macos, pasos con macosInstallSteps y aviso de paquete sin firmar", async () => {
    routes["POST /console/enrollment-tokens"] = () => ({
      status: 201,
      body: { ...tokenRow({ expected_platform: "macos" }), token: TOKEN },
    });
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByRole("radio", { name: /macOS/ }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Continuar" }));
    expect(dialog).toHaveTextContent("Plataforma macOS · un solo uso");
    fireEvent.click(within(dialog).getByRole("button", { name: "Generar token de instalación" }));
    await within(dialog).findByLabelText("Token de instalación");

    const create = calls.find((c) => c.method === "POST" && c.path === "/console/enrollment-tokens")!;
    expect(JSON.parse(create.init.body as string)).toEqual({ expected_platform: "macos", max_uses: 1 });
    expect(dialog).toHaveTextContent("no está firmado ni notarizado");
    const commands = () => within(dialog).getAllByText((_, el) => el?.tagName === "PRE").map((el) => el.textContent);
    expect(commands().join("\n")).toContain("sudo installer -pkg ./sentra-agent-*-macos-arm64-unsigned.pkg -target /");
    expect(commands().join("\n")).toContain("sudo launchctl print system/com.sentra.agent");
    // El token nunca va en un comando: el instalador de macOS solo admite --token-file.
    expect(commands().join("\n")).not.toContain(TOKEN);
    expect(dialog).not.toHaveTextContent("Paquete Debian");

    fireEvent.change(within(dialog).getByLabelText("Arquitectura"), { target: { value: "x86_64" } });
    fireEvent.change(within(dialog).getByLabelText("Paquete"), { target: { value: "tarball" } });
    expect(commands().join("\n")).toContain("tar xzf sentra-agent-*-macos-x86_64.tar.gz");
    expect(commands().join("\n")).toContain("--token-file ./enrollment.token");
  });

  it("muestra macOS como plataforma de agentes y de tokens", async () => {
    routes["GET /agents"] = () => ({
      body: {
        summary: { ...SUMMARY, total: 1 },
        items: [agent({ hostname: "mac-ana", os_name: "Darwin", platform: "macos" })],
      },
    });
    routes["GET /console/enrollment-tokens"] = () => ({ body: { items: [tokenRow({ expected_platform: "macos" })] } });
    renderPage();
    const row = (await screen.findByText("mac-ana")).closest("tr")!;
    expect(within(row).getByText("macOS")).toBeInTheDocument();
    const tokens = await screen.findByRole("region", { name: "Tokens de instalación" });
    await waitFor(() => expect(within(tokens).getByText("macOS")).toBeInTheDocument());
  });

  it("suggests the server URL, refuses HTTP to another machine and validates it (7D.1 H04)", async () => {
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByRole("button", { name: "Continuar" }));
    const url = within(dialog).getByPlaceholderText("https://sentra.example.local");
    const generate = () => within(dialog).getByRole("button", { name: "Generar token de instalación" });
    expect(url).toHaveValue("https://192.168.50.201:8443");
    expect(generate()).toBeEnabled();
    fireEvent.change(url, { target: { value: "http://192.168.50.201:8000" } });
    expect(dialog).toHaveTextContent("El agente exige HTTPS fuera del propio equipo");
    expect(generate()).toBeDisabled();
    fireEvent.change(url, { target: { value: "http://localhost:8000" } });
    expect(dialog).toHaveTextContent("localhost/127.0.0.1 es el propio equipo Linux");
    expect(dialog).not.toHaveTextContent("El agente exige HTTPS");
    fireEvent.change(url, { target: { value: "https://sentra.lan" } });
    expect(dialog).not.toHaveTextContent("El agente exige HTTPS");
    expect(generate()).toBeEnabled();
    fireEvent.change(url, { target: { value: "no es una url" } });
    expect(generate()).toBeDisabled();
  });

  it("generates a one-time Linux token, shows it once with the expiry warning", async () => {
    const dialog = await generateToken();

    const create = calls.find((c) => c.method === "POST" && c.path === "/console/enrollment-tokens")!;
    expect(JSON.parse(create.init.body as string)).toEqual({ expected_platform: "linux", max_uses: 1 });
    expect(create.init.headers).not.toHaveProperty("X-Sentra-Console");
    expect(create.init.credentials).toBe("include");
    expect(dialog).toHaveTextContent("Este token solo puede utilizarse una vez y expira en 15 minutos.");
    expect(within(dialog).getByLabelText("Token de instalación")).toHaveTextContent(TOKEN);
    expect(dialog).toHaveTextContent("Esperando a que el equipo se registre");
  });

  it("sends the expected hostname when given", async () => {
    routes["POST /console/enrollment-tokens"] = () => ({ status: 201, body: { ...tokenRow(), token: TOKEN } });
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByRole("button", { name: "Continuar" }));
    fireEvent.change(within(dialog).getByPlaceholderText("p. ej. pc-ana"), { target: { value: " pc-ana " } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Generar token de instalación" }));
    await within(dialog).findByLabelText("Token de instalación");
    const create = calls.find((c) => c.method === "POST")!;
    expect(JSON.parse(create.init.body as string)).toMatchObject({ expected_hostname: "pc-ana" });
  });

  it("recommended command keeps the token out of the command line; quick one includes it", async () => {
    const dialog = await generateToken();
    const commands = () => within(dialog).getAllByText((_, el) => el?.tagName === "PRE").map((el) => el.textContent);

    expect(commands().join("\n")).not.toContain(TOKEN);
    expect(commands().join("\n")).toContain("--token-file ./enrollment.token");
    expect(commands().join("\n")).toContain("--server 'https://192.168.50.201:8443'");

    fireEvent.click(within(dialog).getByRole("tab", { name: "Método rápido (--token)" }));
    expect(commands().join("\n")).toContain(`--token '${TOKEN}'`);
    expect(dialog).toHaveTextContent("historial de la shell");
  });

  it("copies the installation command to the clipboard", async () => {
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const dialog = await generateToken();

    const install = within(dialog).getByText(/install-sentra-agent\.sh/, { selector: "pre" });
    fireEvent.click(within(install.parentElement!).getByRole("button", { name: "Copiar" }));

    await waitFor(() => expect(writeText).toHaveBeenCalledWith(install.textContent));
    expect(await within(install.parentElement!).findByRole("button", { name: "Copiado ✓" })).toBeInTheDocument();
  });

  it("never persists or logs the token, and forgets it when closed", async () => {
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    const logs = (["log", "info", "debug", "warn", "error"] as const).map((level) =>
      vi.spyOn(console, level).mockImplementation(() => undefined),
    );
    const dialog = await generateToken();
    fireEvent.click(within(dialog).getByRole("tab", { name: "Método rápido (--token)" }));

    expect(setItem).not.toHaveBeenCalled();
    for (const spy of logs) {
      expect(JSON.stringify(spy.mock.calls)).not.toContain(TOKEN);
    }
    expect(window.location.href).not.toContain(TOKEN);
    expect(document.cookie).not.toContain(TOKEN);

    fireEvent.click(within(dialog).getAllByRole("button", { name: "Cerrar" })[0]!); // the ✕
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain(TOKEN);
  });

  it("shows when the new host has registered", async () => {
    routes["POST /console/enrollment-tokens"] = () => ({ status: 201, body: { ...tokenRow(), token: TOKEN } });
    routes["GET /console/enrollment-tokens"] = () => ({
      body: { items: [tokenRow({ state: "consumed", use_count: 1, last_asset_id: OFFLINE.asset_id })] },
    });
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByRole("button", { name: "Continuar" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Generar token de instalación" }));

    expect(await within(dialog).findByText("Equipo registrado.")).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: "Ver el activo" })).toHaveAttribute(
      "href",
      `/assets/${OFFLINE.asset_id}`,
    );
    expect(within(dialog).queryByLabelText("Token de instalación")).not.toBeInTheDocument();
  });

  it("shows the API error when the token cannot be created", async () => {
    routes["POST /console/enrollment-tokens"] = () => ({
      status: 403,
      body: { error: { code: "forbidden", message: "Only from the server" } },
    });
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByRole("button", { name: "Continuar" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Generar token de instalación" }));
    expect(await within(dialog).findByText(/No se pudo generar el token: Only from the server/)).toBeInTheDocument();
  });
});

describe("Revocation", () => {
  it("revokes an agent only after confirmation", async () => {
    routes[`POST /console/agents/${RAVENSLG.asset_id}/revoke`] = () => ({
      body: { ...RAVENSLG, credential_status: "revoked" },
    });
    renderPage();
    await screen.findByText("ravenslg");
    const row = screen.getAllByRole("row").find((r) => r.textContent?.includes("ravenslg"))!;
    await waitFor(() => expect(within(row).getByRole("button", { name: "Revocar" })).toBeEnabled());

    fireEvent.click(within(row).getByRole("button", { name: "Revocar" }));
    let dialog = screen.getByRole("dialog", { name: "Revocar agente" });
    expect(dialog).toHaveTextContent(
      "El agente ravenslg dejará de poder enviar telemetry, heartbeat, inventory y events.",
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancelar" }));
    expect(calls.some((c) => c.method === "POST")).toBe(false);

    fireEvent.click(within(row).getByRole("button", { name: "Revocar" }));
    dialog = screen.getByRole("dialog", { name: "Revocar agente" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Revocar agente" }));

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    const revoke = calls.filter((c) => c.method === "POST");
    expect(revoke.map((c) => c.path)).toEqual([`/console/agents/${RAVENSLG.asset_id}/revoke`]);
    expect(revoke[0]!.init.headers).not.toHaveProperty("X-Sentra-Console");
  });

  it("keeps the dialog open with the error when revocation fails", async () => {
    routes[`POST /console/agents/${RAVENSLG.asset_id}/revoke`] = () => ({
      status: 500,
      body: { error: { code: "internal_error", message: "database down" } },
    });
    renderPage();
    await screen.findByText("ravenslg");
    const row = screen.getAllByRole("row").find((r) => r.textContent?.includes("ravenslg"))!;
    await waitFor(() => expect(within(row).getByRole("button", { name: "Revocar" })).toBeEnabled());
    fireEvent.click(within(row).getByRole("button", { name: "Revocar" }));
    const dialog = screen.getByRole("dialog", { name: "Revocar agente" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Revocar agente" }));

    expect(await within(dialog).findByRole("alert")).toHaveTextContent("database down");
  });

  it("reinstating a revoked agent leads to an identity recovery authorization (7D.1 H01)", async () => {
    const revoked = REVOKED;
    routes[`POST /console/agents/${revoked.asset_id}/reinstate`] = () => ({
      body: { ...revoked, credential_status: "re_enrollment_required" },
    });
    routes[`GET /console/agents/${revoked.asset_id}/recovery-tokens`] = () => ({ body: { items: [] } });
    renderPage();
    await screen.findByText("linux-revoked");
    const row = screen.getAllByRole("row").find((r) => r.textContent?.includes("linux-revoked"))!;
    await waitFor(() => expect(within(row).getByRole("button", { name: "Reactivar…" })).toBeEnabled());
    fireEvent.click(within(row).getByRole("button", { name: "Reactivar…" }));
    const confirm = screen.getByRole("dialog", { name: "Reactivar agente" });
    expect(confirm).toHaveTextContent("Requiere volver a registrarse");
    fireEvent.click(within(confirm).getByRole("button", { name: "Reactivar" }));

    const recovery = await screen.findByRole("dialog", { name: "Recuperar identidad de linux-revoked" });
    expect(recovery).toHaveTextContent("ya no puede volver a registrar un agente existente");
    expect(screen.queryByRole("dialog", { name: "Añadir agente" })).toBeNull();
  });

  it("authorizes a recovery only with a reason and explicit confirmation, and shows the token once", async () => {
    const lost = agent({
      hostname: "pc-win",
      display_name: "pc-win",
      platform: "windows",
      status: "offline",
      credential_status: "re_enrollment_required",
    });
    const RECOVERY = "sentra_et_rec_TEST-not-a-real-token_0123456789";
    routes["GET /agents"] = () => ({ body: { summary: SUMMARY, items: [lost] } });
    routes[`GET /console/agents/${lost.asset_id}/recovery-tokens`] = () => ({ body: { items: [] } });
    routes[`POST /console/agents/${lost.asset_id}/recovery-tokens`] = () => ({
      status: 201,
      body: {
        recovery_id: "22222222-2222-2222-2222-222222222222",
        asset_id: lost.asset_id,
        agent_id: lost.agent_id,
        state: "active",
        reason: "Reinstalación tras cambio de disco",
        expected_hostname: "pc-win",
        created_by: "admin",
        created_at: iso(0),
        expires_at: iso(15 * 60_000),
        consumed_at: null,
        revoked_at: null,
        token: RECOVERY,
      },
    });
    renderPage();
    await screen.findByText("pc-win");
    const row = screen.getAllByRole("row").find((r) => r.textContent?.includes("pc-win"))!;
    const button = within(row).getByRole("button", { name: "Recuperar…" });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);

    const dialog = screen.getByRole("dialog", { name: "Recuperar identidad de pc-win" });
    const submit = within(dialog).getByRole("button", { name: "Autorizar recuperación" });
    expect(submit).toBeDisabled();
    fireEvent.change(within(dialog).getByRole("textbox", { name: /Motivo/ }), {
      target: { value: "Reinstalación tras cambio de disco" },
    });
    expect(submit).toBeDisabled(); // falta la confirmación explícita
    fireEvent.click(within(dialog).getByRole("checkbox", { name: /Confirmo que este equipo es/ }));
    expect(submit).toBeEnabled();
    fireEvent.click(submit);

    expect(await within(dialog).findByTestId("recovery-token")).toHaveTextContent(RECOVERY);
    expect(dialog).toHaveTextContent("no se volverá a mostrar");
    const create = calls.find((c) => c.method === "POST" && c.path.endsWith("/recovery-tokens"))!;
    expect(JSON.parse(create.init.body as string)).toEqual({
      reason: "Reinstalación tras cambio de disco",
      confirm: true,
      expected_hostname: "pc-win",
    });
    // Nada de tokens de instalación ordinarios para un agente que ya existe.
    expect(calls.some((c) => c.method === "POST" && c.path === "/console/enrollment-tokens")).toBe(false);
  });

  it("flags agents on cleartext HTTP and legacy-key credentials without hiding them", async () => {
    const http = agent({ hostname: "pc-http", transport: "http_remote" });
    routes["GET /agents"] = () => ({
      body: { summary: { ...SUMMARY, insecure_transport: 1, legacy_key: 2 }, items: [http] },
    });
    renderPage();
    await screen.findByText("pc-http");
    expect(screen.getByText(/1 agente habla con Sentra por HTTP en claro/)).toBeInTheDocument();
    expect(screen.getByText(/2 agentes se registraron/)).toBeInTheDocument();
    const row = screen.getAllByRole("row").find((r) => r.textContent?.includes("pc-http"))!;
    expect(within(row).getByText("HTTP en claro")).toHaveClass("badge--warn");
  });

  it("warns about agents throttled by the ingest quota (7D.2 H06)", async () => {
    const noisy = agent({ hostname: "pc-noisy", ingest_throttled_at: new Date().toISOString(), ingest_rejections: 3 });
    routes["GET /agents"] = () => ({ body: { summary: { ...SUMMARY, throttled: 1 }, items: [noisy] } });
    renderPage();
    await screen.findByText("pc-noisy");
    expect(screen.getByText(/1 agente ha superado su cuota de ingesta/)).toBeInTheDocument();
  });

  it("shows no quota banner when no agent is throttled", async () => {
    renderPage();
    await screen.findAllByRole("row");
    expect(screen.queryByText(/cuota de ingesta/)).not.toBeInTheDocument();
  });

  it("lists installation tokens without their value and revokes an active one", async () => {
    routes["GET /console/enrollment-tokens"] = () => ({
      body: {
        items: [
          tokenRow({ expected_hostname: "pc-ana" }),
          tokenRow({ token_id: "2", state: "consumed", last_asset_id: RAVENSLG.asset_id }),
          tokenRow({ token_id: "3", state: "expired" }),
          tokenRow({ token_id: "4", state: "revoked" }),
        ],
      },
    });
    routes["POST /console/enrollment-tokens/11111111-1111-1111-1111-111111111111/revoke"] = () => ({
      body: tokenRow({ state: "revoked" }),
    });
    renderPage();
    const panel = await screen.findByRole("region", { name: "Tokens de instalación" });
    await within(panel).findByText("pc-ana");
    for (const state of ["Activo", "Usado", "Caducado", "Revocado"]) {
      expect(within(panel).getByText(state)).toBeInTheDocument();
    }
    expect(within(panel).getAllByRole("button", { name: "Revocar" })).toHaveLength(1); // only active
    expect(panel.textContent).not.toContain("sentra_et_");

    fireEvent.click(within(panel).getByRole("button", { name: "Revocar" }));
    const dialog = screen.getByRole("dialog", { name: "Revocar token de instalación" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Revocar token" }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/revoke"))).toBe(true),
    );
  });

  // Fase 5C.1: credencial y activo son estados distintos; los archivados se ocultan.
  it("separates credential and asset state and hides archived agents by default", async () => {
    const archived = agent({
      hostname: "old-pc",
      credential_status: "revoked",
      asset_state: "archived",
      archived_at: iso(-60_000),
    });
    routes["GET /agents"] = () => ({ body: { summary: { ...SUMMARY, archived: 1 }, items: [...AGENTS, archived] } });
    routes["GET /assets/duplicates"] = () => ({
      body: {
        items: [
          {
            asset: { ...dupAsset(RAVENSLG), agent_version: "0.2.0" },
            candidate: { ...dupAsset(REVOKED), credential_status: "revoked" },
            reasons: ["same_hostname", "same_ip"],
            confidence: "medium",
            reconcilable: true,
            reconcile_blockers: [],
          },
        ],
      },
    });
    renderPage();
    await screen.findByText("ravenslg");
    expect(screen.getByRole("columnheader", { name: "Activo" })).toBeInTheDocument();
    expect(screen.queryByText("old-pc")).toBeNull();
    fireEvent.click(screen.getByRole("checkbox", { name: /Mostrar archivados/ }));
    expect(await screen.findByText("old-pc")).toBeInTheDocument();
    expect(screen.getByText("Archivado")).toBeInTheDocument();
    expect(await screen.findByText(/parece corresponder a un activo existente/)).toBeInTheDocument();
  });
});

function dupAsset(a: Agent) {
  return {
    asset_id: a.asset_id,
    display_name: a.display_name,
    hostname: a.hostname,
    primary_ip: a.primary_ip,
    mac_address: null,
    os_name: a.os_name,
    monitoring_method: "agent",
    agent_version: a.agent_version,
    credential_status: a.credential_status,
    archived: false,
    last_seen_at: a.last_seen_at,
    first_seen_at: a.enrolled_at,
    version: 0,
  };
}
