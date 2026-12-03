// Utilidades de test: una sesión fija por rol, sin pasar por /auth/me. Solo la importan los
// *.test.tsx; no forma parte del bundle de la aplicación.
import type { ReactNode } from "react";
import type { Permission, Role } from "../api/types";
import { AuthContext, type AuthValue } from "../auth/AuthContext";

// Igual que backend/app/core/permissions.py (ROLE_PERMISSIONS).
export const ROLE_PERMISSIONS: Record<Role, Permission[]> = {
  viewer: [
    "monitoring:read",
    "ai:use",
    "incidents:read",
    "rules:read",
    "vulnerabilities:read",
    "threat_intel:read",
    "response:read",
    "reports:read",
    // Fase 7A: ver el catálogo de herramientas del analista.
    "tools:read",
    "ndr:read",
    // Fase 7F: fuentes SIEM y agregados.
    "siem:read",
    // Fase 7G: bandeja e historial de controles de red.
    "network_controls:read",
  ],
  analyst: [
    "monitoring:read",
    "alerts:manage",
    "detections:manage",
    "discovery:run",
    "ai:use",
    "incidents:read",
    "incidents:manage",
    "rules:read",
    "rules:test",
    "vulnerabilities:read",
    "vulnerabilities:manage",
    "threat_intel:read",
    "threat_intel:triage",
    "assets:duplicates_read",
    "response:read",
    "response:execute",
    "reports:read",
    "reports:generate",
    "network:poll",
    // Fase 6E: telemetría, forense (leer, adquirir, descargar) y vista previa de aislamiento.
    "telemetry:read",
    "forensics:read",
    "forensics:acquire",
    "forensics:download",
    "containment:preview",
    // Fase 7A: ver y ejecutar herramientas del analista.
    "tools:read",
    "tools:execute",
    "ndr:read",
    "ndr:evidence",
    "ndr:triage",
    // Fase 7F: SIEM, fuentes y eventos.
    "siem:read",
    "siem:evidence",
    // Fase 7G: proponer controles de red (nunca aplicarlos).
    "network_controls:read",
    "network_controls:request",
  ],
  admin: [
    "monitoring:read",
    "alerts:manage",
    "detections:manage",
    "assets:manage",
    "assets:duplicates_read",
    "discovery:run",
    "discovery:tune",
    "agents:manage",
    "enrollment:manage",
    "users:manage",
    "audit:read",
    "ai:use",
    "ai:manage",
    "incidents:read",
    "incidents:manage",
    "incidents:admin",
    "rules:read",
    "rules:test",
    "rules:manage",
    "vulnerabilities:read",
    "vulnerabilities:manage",
    "vulnerabilities:admin",
    "threat_intel:read",
    "threat_intel:triage",
    "threat_intel:manage",
    "response:read",
    "response:execute",
    "response:manage",
    "reports:read",
    "reports:generate",
    "reports:admin",
    "sites:manage",
    "sensors:manage",
    "network:poll",
    "network:manage",
    "snmp_credentials:manage",
    "topology:manage",
    // Fase 6E: admin tiene todos los permisos nuevos.
    "dhcp:manage",
    "telemetry:read",
    "forensics:read",
    "forensics:acquire",
    "forensics:download",
    "forensics:manage",
    "containment:preview",
    "containment:isolate",
    "containment:release",
    // Fase 7A: herramientas del analista (también las ejecuciones ajenas) y aprobar controles de red.
    "tools:read",
    "tools:execute",
    "tools:manage",
    "network_controls:approve",
    // Fase 7B: operaciones de mantenimiento y asociaciones manuales de identidad (solo admin).
    "maintenance:manage",
    "identity:manage",
    // Fase 7E: NDR (agregados, evidencia y aprobación de captura).
    "ndr:read",
    "ndr:evidence",
    "ndr:triage",
    "ndr:manage",
    // Fase 7F: SIEM (fuentes, eventos y gestión).
    "siem:read",
    "siem:evidence",
    "siem:manage",
    // Fase 7G: SOAR (todo).
    "network_controls:read",
    "network_controls:request",
    "network_controls:policy",
    "network_controls:execute",
    "network_adapters:manage",
  ],
};

export function authValue(role: Role): AuthValue {
  const permissions = new Set(ROLE_PERMISSIONS[role]);
  return {
    status: "authenticated",
    user: { user_id: "00000000-0000-0000-0000-000000000001", username: role, role, last_login_at: null },
    serverVersion: "test",
    error: undefined,
    notice: undefined,
    can: (permission) => permissions.has(permission),
    login: async () => undefined,
    logout: async () => undefined,
    retry: () => undefined,
  };
}

export function WithRole({ role, children }: { role: Role; children: ReactNode }) {
  return <AuthContext.Provider value={authValue(role)}>{children}</AuthContext.Provider>;
}
