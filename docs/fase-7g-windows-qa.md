# Fase 7G: QA en Windows (pendiente)

Solo en un equipo de laboratorio autorizado y aislado, nunca en el PC de desarrollo con datos
reales ni en la red de casa sin un plan de vuelta atrás. Nada de esto se ha ejecutado todavía.
Antes de empezar: copia de la base (docs/backup-restore.md) y acceso local al equipo de prueba
(teclado y pantalla), por si una regla deja el equipo sin red.

## 1. Suites y migraciones

| Paso | Esperado |
| --- | --- |
| `cd backend; .venv\Scripts\python.exe -m pytest` | Todo en verde (en la nube ver TEST-RESULTS.md) |
| `ruff check .; ruff format --check .; mypy app tests; mypy --platform win32 app tests` | Limpio |
| `cd agent; pytest; ruff check .; mypy .; mypy --platform win32 .` | Limpio |
| `cd frontend; npm test; npm run typecheck; npm run lint; npm run build` (Node 22 y 24) | Limpio |
| `alembic upgrade head` en una base de pruebas propia; `downgrade 0059`; `upgrade head` | 0063 (head) |

## 2. Consola (navegador)

| Paso | Esperado |
| --- | --- |
| Menú Seguridad → SOAR como viewer, analyst y admin | Bandeja visible; pestaña Ejecutores solo admin |
| Caso con un equipo → Controles de red → Preparar contención → recorrer los 12 pasos en modo manual | Borrador o pendiente de aprobación; nada aplicado |
| Aprobar con el mismo usuario que lo pidió | Botón deshabilitado; API 409/403 |
| Segundo admin aprueba (riesgo alto pide 2) | `approved` tras la segunda aprobación |
| Live SOC con la bandeja abierta en otra pestaña | Eventos "Contención de red" al cambiar estados |
| Pantalla de móvil (`qa/ui_responsive.cjs` o DevTools) | Pasos del asistente en varias líneas, sin scroll horizontal |

## 3. Helper `sentra-netcontrol` (equipo de laboratorio, agente 0.8.0)

1. `python -m app.cli netcontrol-keygen --file C:\SentraKeys\netcontrol.keys` en el servidor
   y fijar `NETWORK_RESPONSE_SIGNING_KEY_FILE`.
2. `python -m app.cli netcontrol-agent-key --agent-id <uuid> --out netcontrol.keys` y copiarlo a
   `%ProgramData%\Sentra\NetControl\` con permisos solo para SYSTEM y Administradores.
3. Crear `netcontrol.toml` desde la plantilla con `enabled = true`; registrar el servicio
   `SentraNetControl` (LocalSystem) a mano (fase-7g-endpoint-controls.md).
4. `NETWORK_RESPONSE_ENABLED=true` en el servidor y reiniciar.

| Paso | Esperado |
| --- | --- |
| Heartbeat del agente | Ficha del activo con el helper `ready` |
| Control `endpoint_block_ip` en `dry_run` contra 203.0.113.7 y Simular | `simulated`; ninguna regla creada (`Get-NetFirewallRule -Group "Sentra Network Control"` vacío) |
| Mismo control `managed`, 15 min, aprobado y despachado | Reglas `SentraNC-<rule_id>-out` en el grupo; `Test-NetConnection 203.0.113.7 -Port 443` falla; estado `applied` |
| Retirar | Reglas retiradas; `reverted` |
| Control de 5 min sin retirar | El helper retira al caducar; `reverted` con `expired_on_device` |
| Borrar la regla a mano con `Remove-NetFirewallRule` | Siguiente heartbeat: `unknown` y alerta "Control de red incierto" |
| Parar el servicio del helper durante un despacho | `unknown` o `failed`, nunca `applied` |
| Intentar bloquear la IP del servidor Sentra o el gateway | Rechazado por direcciones protegidas |
| Desinstalar el agente | Reglas y servicio retirados |

## 4. Perímetro (OPNsense de laboratorio, si existe)

1. En OPNsense: alias `sentra_block` (tipo host) y una regla que lo use; usuario de API con
   permisos mínimos sobre alias.
2. `network-adapter-keygen`, `NETWORK_ADAPTER_KEY_FILE`, `NETWORK_ADAPTER_ALLOWED_HOSTS` con el
   nombre exacto del firewall.
3. SOAR → Ejecutores: crear, credencial, Probar, Habilitar.

| Paso | Esperado |
| --- | --- |
| Probar con CA incorrecta | `error` con `tls_error` |
| `perimeter_block_ip` aprobado y despachado | La IP aparece en el alias; control `unknown` (`applied_unverified`) |
| Retirar y comprobar en el alias | `unknown` (`revert_unverified`); Registrar retirado → `reverted` |
| URL a `https://127.0.0.1` o a un host fuera de la allowlist | Rechazado al guardar |

## Resultado

Anotar fecha, versión de Windows, Python y Node, y cada paso como OK o fallo con su salida.
