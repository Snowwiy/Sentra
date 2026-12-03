// Textos y reglas de presentación de la Fase 7G (SOAR y respuesta de red controlada).
//
// La consola nunca afirma más de lo que el servidor sabe: "applied" solo significa que el
// ejecutor comprobó la regla en el punto de control, y "unknown" se muestra como estado
// incierto que una persona debe comprobar. Nunca se dice que una amenaza quedó neutralizada:
// un bloqueo de red limita un camino, no elimina un compromiso.
import type { NrExecutor, NrMode, NrScenario, NrState } from "../api/types";

export const NR_STATE_LABELS: Record<NrState, string> = {
  draft: "Borrador (sin enviar)",
  pending_approval: "Pendiente de aprobación",
  approved: "Aprobado (sin aplicar)",
  rejected: "Rechazado",
  cancelled: "Cancelado",
  expired: "Caducado sin aplicar",
  queued: "En cola para aplicar",
  applying: "Aplicándose",
  verifying: "Comprobándose",
  applied: "Aplicado y comprobado",
  failed: "No aplicado (falló)",
  unknown: "Estado incierto: compruébalo",
  reverting: "Retirándose",
  reverted: "Retirado",
  revert_failed: "Retirada fallida: revisa el punto de control",
  simulated: "Simulado (no se aplicó nada)",
};

export const NR_STATE_BADGES: Record<NrState, string> = {
  draft: "badge badge--muted",
  pending_approval: "badge badge--warn",
  approved: "badge badge--info",
  rejected: "badge badge--muted",
  cancelled: "badge badge--muted",
  expired: "badge badge--muted",
  queued: "badge badge--info",
  applying: "badge badge--info",
  verifying: "badge badge--info",
  applied: "badge badge--ok",
  failed: "badge badge--crit",
  unknown: "badge badge--warn",
  reverting: "badge badge--info",
  reverted: "badge badge--muted",
  revert_failed: "badge badge--crit",
  simulated: "badge badge--muted",
};

/** Grupos de la bandeja: lo que pide una decisión o una comprobación va primero. */
export const NR_INBOX_GROUPS: { key: string; label: string; states: NrState[] }[] = [
  { key: "attention", label: "Requieren atención", states: ["unknown", "revert_failed", "failed"] },
  { key: "decision", label: "Pendientes de decisión", states: ["pending_approval", "approved"] },
  { key: "active", label: "En curso o vigentes", states: ["queued", "applying", "verifying", "applied", "reverting"] },
  { key: "drafts", label: "Borradores", states: ["draft"] },
  {
    key: "closed",
    label: "Cerrados",
    states: ["reverted", "rejected", "cancelled", "expired", "simulated"],
  },
];

export const NR_EXECUTOR_LABELS: Record<NrExecutor, string> = {
  endpoint_agent: "Equipo (helper del agente)",
  perimeter_adapter: "Firewall perimetral",
  dns_adapter: "DNS",
  manual: "Plan manual",
};

export const NR_MODE_LABELS: Record<NrMode, string> = {
  manual: "Plan manual (una persona lo aplica fuera de Sentra)",
  dry_run: "Simulación (prueba sin aplicar)",
  managed: "Gestionado (Sentra lo pide al ejecutor tras la aprobación)",
};

export const NR_SCENARIO_LABELS: Record<NrScenario, string> = {
  ioc_ip: "IP de un indicador malicioso",
  persistent_comms: "Comunicaciones persistentes",
  endpoint_compromise: "Equipo comprometido",
  dns_anomaly: "Anomalía DNS",
  siem_high_priority: "Evento SIEM de prioridad alta",
  ndr_correlated: "Correlación NDR",
  unauthorized_access: "Acceso no autorizado",
};

export const NR_SCENARIOS = Object.keys(NR_SCENARIO_LABELS) as NrScenario[];

export const NR_DIRECTION_LABELS: Record<string, string> = {
  inbound: "Entrante",
  outbound: "Saliente",
  both: "Ambos sentidos",
};

export const NR_MANUAL_METHODS: Record<string, string> = {
  cable_disconnected: "Cable desconectado",
  switch_port_disabled: "Puerto del switch deshabilitado",
  vlan_moved: "Movido a otra VLAN",
  wifi_blocked: "Bloqueado en la Wi-Fi",
  router_rule: "Regla en el router",
  other: "Otro",
};

/** Motivos de result.outcome que el servidor usa para explicar un estado. */
const OUTCOME_TEXT: Record<string, string> = {
  applied_unverified: "El firewall aceptó la petición, pero Sentra no puede leerla de vuelta: compruébalo.",
  revert_unverified: "Se pidió quitar la dirección, pero Sentra no puede confirmarlo: compruébalo y regístralo.",
  interrupted: "El servidor se detuvo durante la aplicación: el resultado real se desconoce.",
  expiry_unconfirmed: "Caducó y el equipo no confirmó la retirada de la regla.",
  dry_run_mismatch: "La simulación devolvió un resultado inesperado.",
  expired_on_device: "La regla caducó en el equipo y el helper la retiró.",
  applied_manually: "Una persona informó de que lo aplicó fuera de Sentra; Sentra no puede verificarlo.",
};

export function outcomeText(result: Record<string, unknown> | null): string | null {
  // error_code va primero: explica por qué un control quedó incierto o fallido.
  for (const key of ["error_code", "outcome"]) {
    const value = result?.[key];
    if (typeof value === "string" && OUTCOME_TEXT[value]) return OUTCOME_TEXT[value];
  }
  return null;
}

export function describeNrTarget(controlType: string, target: Record<string, unknown>): string {
  const text = (key: string) => (target[key] === undefined || target[key] === null ? "" : String(target[key]));
  switch (controlType) {
    case "endpoint_block_ip":
    case "perimeter_block_ip":
      return text("address");
    case "endpoint_block_flow":
      return `${text("address")} ${text("protocol").toUpperCase()}/${text("port")}`;
    case "dns_block_domain":
      return text("domain");
    case "vlan_quarantine":
      return text("quarantine_vlan") ? `VLAN ${text("quarantine_vlan")}` : "VLAN de cuarentena";
    case "manual_containment":
      return NR_MANUAL_METHODS[text("method")] ?? text("method");
    default:
      return JSON.stringify(target);
  }
}

/** Estados en los que el control está o puede estar en la red. */
export const NR_REVERTIBLE: NrState[] = ["applied", "unknown", "revert_failed"];

export function isNrConflict(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "status" in err &&
    (err as { status?: number }).status === 409
  );
}
