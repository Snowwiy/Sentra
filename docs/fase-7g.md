# Fase 7G: SOAR y respuesta de red controlada

Sentra propone, prepara, pide aprobación, aplica con ejecutores acotados, verifica y retira un
número pequeño de controles de red, con evidencia completa y sin abrir ninguna vía de
ejecución arbitraria. Todo lo disruptivo está apagado por defecto y pasa por personas.

> **Estado honesto.** Todo se probó en la nube con dobles de prueba (helper con cortafuegos
> falso, servidor TLS local en lugar de OPNsense, respuestas simuladas en la UI). **Ninguna
> regla se ha aplicado en un Windows, un Linux ni un firewall reales.** La QA física está en
> [fase-7g-windows-qa.md](fase-7g-windows-qa.md) y [fase-7g-linux-qa.md](fase-7g-linux-qa.md).

Versiones: servidor y frontend 0.10.0, agente 0.8.0 (helper `sentra-netcontrol`), sensor 0.9.0
sin cambios. Migraciones 0060 a 0063 (cabeza 0063, siguiente libre 0064). Sin dependencias
nuevas.

## Documentos

- [fase-7g-architecture.md](fase-7g-architecture.md): catálogo cerrado, estados, modos y protección.
- [fase-7g-approvals.md](fase-7g-approvals.md): aprobación dual ligada a la huella material.
- [fase-7g-endpoint-controls.md](fase-7g-endpoint-controls.md): helper `sentra-netcontrol` (Windows Defender Firewall, nftables), firma y anti-replay.
- [fase-7g-network-adapters.md](fase-7g-network-adapters.md): adaptadores perimetrales (OPNsense experimental).
- [fase-7g-playbooks.md](fase-7g-playbooks.md): escenarios SOAR, borradores y playbooks `contain_*`.
- [fase-7g-response-console.md](fase-7g-response-console.md): consola SOAR y asistente de 12 pasos.
- [fase-7g-security.md](fase-7g-security.md): amenazas, permisos y pruebas de seguridad.
- [fase-7g-migrations.md](fase-7g-migrations.md): migraciones y vuelta atrás.
- [fase-7g-windows-qa.md](fase-7g-windows-qa.md), [fase-7g-linux-qa.md](fase-7g-linux-qa.md): QA física pendiente.
- [fase-7g-known-issues.md](fase-7g-known-issues.md): limitaciones conocidas.

## Subfases

| Subfase | Qué añade | Estado |
| --- | --- | --- |
| 7G.1 | Catálogo cerrado de 6 controles, contrato v2 sobre `network_control_requests` (7A.6 sigue igual), máquina de estados, evidencia, direcciones protegidas, API `/network-response` | Implementado y probado con simulación |
| 7G.2 | Aprobación por personas distintas (2 para riesgo alto o crítico), ligada al hash material; caducidades; revalidación al despachar | Implementado y probado con simulación |
| 7G.3 | Helper privilegiado `sentra-netcontrol` separado del de aislamiento: órdenes firmadas HMAC por equipo, anti-replay, caducidad local, reglas propias (grupo de Windows Defender Firewall, tabla `inet sentra_netcontrol`), conciliación por heartbeat; macOS solo manual | Implementado y probado con dobles; **QA física pendiente** |
| 7G.4 | Interfaz cerrada de adaptadores perimetrales; OPNsense experimental (alias), pfSense y DNS `unsupported`; credenciales cifradas con clave externa y rotación; TLS estricto y allowlist anti-SSRF | Implementado y probado con servidor TLS local; **sin firewall real** |
| 7G.5 | 7 escenarios con reglas fijas sobre la evidencia del caso, borradores sin enviar, 7 playbooks `contain_*`; caducidad, conciliación, recuperación tras reinicio, reglas huérfanas, alertas de reversión | Implementado y probado con simulación |
| 7G.6 | Consola SOAR (`/soar`): bandeja por estados, detalle con decisiones y línea de tiempo, asistente de 12 pasos desde el caso, ejecutores | Implementado; vitest con respuestas simuladas, **sin navegador real** |
| 7G.7 | Live SOC: huecos de commit recuperados sin Redis y canal `containment`; pruebas de seguridad; rendimiento sintético; documentación de QA | Implementado y probado en la nube |

## Decisiones de seguridad (Jesus, 2026-12-03)

Helper `sentra-netcontrol` opcional y nunca instalado ni activado por el instalador; dos
administradores distintos del solicitante para riesgo alto o crítico, sin forma de bajarlo;
helper y OPNsense limitados a laboratorio (no disponibles con `ENVIRONMENT=production`) hasta
superar la QA física. Detalle en [fase-7g-security.md](fase-7g-security.md). Aplicado en 7G-Fix1.

## Ajustes nuevos (todos opcionales, fijados en `backend/tests/conftest.py`)

| Variable | Defecto | Uso |
| --- | --- | --- |
| `NETWORK_RESPONSE_ENABLED` | false | Sin él solo hay planes manuales y vista previa |
| `NETWORK_RESPONSE_MAX_DURATION_MINUTES` | 240 | Duración máxima de un control |
| `NETWORK_RESPONSE_PROTECTED_CIDRS` | "" | Redes que nunca se bloquean (además de las de la consola) |
| `NETWORK_RESPONSE_SERVER_ADDRESSES` | "" | Direcciones del servidor Sentra (protegidas) |
| `NETWORK_RESPONSE_MAX_ACTIVE_PER_ASSET` | 20 | Controles vivos por activo |
| `NETWORK_RESPONSE_REQUEST_TTL_MINUTES` | 240 | Plazo para decidir |
| `NETWORK_RESPONSE_APPROVAL_TTL_MINUTES` | 60 | Plazo para despachar lo aprobado |
| `NETWORK_RESPONSE_HIGH_RISK_APPROVALS` | 2 | Aprobadores distintos para riesgo alto o crítico (2 o 3, nunca menos) |
| `NETWORK_RESPONSE_SIGNING_KEY_FILE` | "" | Claves de firma de órdenes al helper (vacío = nada llega a un equipo) |
| `NETWORK_ADAPTER_KEY_FILE` | "" | Clave que cifra credenciales de adaptadores |
| `NETWORK_ADAPTER_ALLOWED_HOSTS` | "" | Allowlist de destinos de adaptadores (vacío = ninguno) |
| `NETWORK_ADAPTER_TIMEOUT_SECONDS` | 10 | Tiempo máximo por petición a un adaptador |
| `LIVE_GAP_SECONDS` | 60 | Live SOC: búsqueda de filas confirmadas tarde |

CLI nuevas: `netcontrol-keygen`, `netcontrol-agent-key`, `network-adapter-keygen`,
`network-adapter-rekey`.

## Permisos

| Permiso | Roles | Qué permite |
| --- | --- | --- |
| `network_controls:read` | viewer, analyst, admin | Ver controles, bandeja y canal `containment` |
| `network_controls:request` | analyst, admin | Vista previa, propuestas, borradores, pedir y cancelar |
| `network_controls:approve` | admin | Aprobar o rechazar (nunca lo propio) |
| `network_controls:execute` | admin | Despachar, simular, retirar, informar de medidas manuales |
| `network_controls:policy` | admin | Direcciones protegidas |
| `network_adapters:manage` | admin | Adaptadores perimetrales |

## Rendimiento sintético (`qa/perf_soar.py`, nube, PostgreSQL 16)

| Medida | Resultado |
| --- | --- |
| Huellas materiales | ~150 000/s |
| Comprobación de direcciones protegidas con 2000 entradas | ~2 000/s |
| Firmas HMAC / verificaciones de órdenes | ~130 000/s / ~160 000/s |
| Live SOC, consulta de los 5 canales (p50) | 8,4 ms sin huecos, 9,1 ms con seguimiento |

Son medidas de laboratorio en la nube, no de un servidor de producción.
