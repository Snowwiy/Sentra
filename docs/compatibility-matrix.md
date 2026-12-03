# Matriz de compatibilidad (Fase 7G, Sentra 0.10.0)

Servidor y frontend 0.10.0; agente 0.8.0; sensor 0.9.0 sin cambios. Migraciones 0060-0063
(cabeza 0063). Detalle en docs/fase-7g.md.

| Componente | Versión 7G | ¿Cambia? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.10.0 | Sí | API `/network-response`, ejecutores, adaptadores, SOAR, canal Live SOC `containment` |
| Frontend | 0.10.0 | Sí | Página SOAR, asistente de contención en el caso, canal de contención en Live SOC |
| Agente | 0.8.0 | Sí | Helper opcional `sentra-netcontrol` (desactivado por defecto) y su estado en el heartbeat |
| Sensor | 0.9.0 | No | La respuesta de red no usa el sensor |

| Cliente | Servidor 0.9.0 | Servidor 0.10.0 |
| --- | --- | --- |
| Agente 0.7.1 | Completo | Completo, sin helper: los controles de equipo solo como plan manual (ejecutor no disponible) |
| Agente 0.8.0 | Completo: el servidor ignora el estado del helper | Completo |
| Frontend 0.9.0 | Completo | Compatible: no muestra SOAR; los controles 7G no aparecen en la lista 7A.6 |
| Frontend 0.10.0 | SOAR recibe 404 | Completo |
| Sensor 0.9.0 | Completo | Completo |
| Cursor Live SOC de 7F (`d-a-i-s`) | Completo | Válido; el canal `containment` empieza en el presente |

## Fase 7F (Sentra 0.9.0)

| Componente | Versión 7F | ¿Cambia? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.9.0 | Sí | Ingesta SIEM, conectores, correlación, hunting, investigación, Live SOC (SSE) |
| Frontend | 0.9.0 | Sí | Página SIEM (fuentes, eventos, búsqueda) y Live SOC |
| Agente | 0.7.1 | No | La integración SIEM no usa el agente |
| Sensor | 0.9.0 | Sí | Receptor Syslog y lector de ficheros opcionales (`[siem]`), apagados por defecto |

| Cliente | Servidor 0.8.0 | Servidor 0.9.0 |
| --- | --- | --- |
| Sensor 0.8.0 | Completo | Completo, sin SIEM (no declara la capacidad) |
| Sensor 0.9.0 | Completo, sin SIEM: el servidor no aprueba entradas y el sensor no escucha | Completo |
| Frontend 0.8.0 | Completo | Compatible: no muestra SIEM ni Live SOC |
| Frontend 0.9.0 | SIEM y Live SOC reciben 404 | Completo |
| Agente 0.7.1 | Completo | Completo |

# Matriz de compatibilidad (Fase 7E, Sentra 0.8.0)

Servidor, frontend y sensor 0.8.0; agente 0.7.1 sin cambios. Migraciones 0053-0056 (cabeza
0056). Detalle en docs/fase-7e.md.

| Componente | Versión 7E | ¿Cambia? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.8.0 | Sí | NDR: ingesta de lotes, anomalías, correlación, TI, Sigma DNS, plan de respuesta |
| Frontend | 0.8.0 | Sí | Página "Red (NDR)" |
| Agente | 0.7.1 | No | NDR no usa el agente |
| Sensor | 0.8.0 | Sí | Captura pasiva opcional (`[ndr]`), apagada por defecto |

| Cliente | Servidor 0.7.1 | Servidor 0.8.0 |
| --- | --- | --- |
| Sensor 0.7.0 | Completo | Completo, sin NDR (no declara la capacidad) |
| Sensor 0.8.0 | Completo, sin NDR: el servidor no envía configuración NDR y el sensor no captura | Completo |
| Frontend 0.7.1 | Completo | Compatible: no muestra NDR |
| Frontend 0.8.0 | La página NDR recibe 404 | Completo |
| Agente 0.7.1 | Completo | Completo |

# Matriz de compatibilidad (Fase 7D.2, Sentra 0.7.1)

Servidor, frontend y agente 0.7.1; sensor 0.7.0 sin cambios. Migración 0052 (cabeza 0052).
Detalle en docs/fase-7d2.md.

| Componente | Versión 7D.2 | ¿Cambia? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.7.1 | Sí | Cuotas de ingesta por agente y globales (429 + Retry-After), auditoría de purgas, `capacity-report` |
| Frontend | 0.7.1 | Sí | Aviso de agentes limitados y campo "Cuota de ingesta"; override de minimatch |
| Agente | 0.7.1 | Sí | Jitter sobre Retry-After; registro claro del 429 |
| Sensor | 0.7.0 | No | Sus rutas no tienen cuota nueva |

| Cliente | Servidor 0.7.0 | Servidor 0.7.1 |
| --- | --- | --- |
| Agente 0.6.x / 0.7.0 | Completo | Compatible: ya respetaban Retry-After y conservan el buffer |
| Agente 0.7.1 | Completo (nunca recibe 429 de cuota) | Completo |
| Frontend 0.7.0 | Completo | Compatible: ignora los campos nuevos |
| Frontend 0.7.1 | Los campos de cuota faltan: se muestra "Sin limitar" | Completo |
| Sensor 0.7.0 | Compatible | Compatible |

# Matriz de compatibilidad (Fase 7D.1, Sentra 0.7.0)

Servidor, frontend y agente 0.7.0; sensor 0.7.0 sin cambios. Migración 0051 (cabeza 0051).
Detalle en docs/fase-7d1.md.

| Componente | Versión 7D.1 | ¿Cambia? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.7.0 | Sí | Registro, rotación y recuperación separados; allowlist de evidencias; permisos de contenido en copias; transporte por petición |
| Frontend | 0.7.0 | Sí | Recuperación, rotación, transporte, avisos de contenido protegido; asistente solo HTTPS |
| Agente | 0.7.0 | Sí | Solo HTTPS (http a loopback), sin redirecciones, respuestas acotadas, rotación |
| Sensor | 0.7.0 | No | Ya exigía HTTPS y rechazaba redirecciones |

| Cliente | Servidor 0.6.2 | Servidor 0.7.0 |
| --- | --- | --- |
| Agente 0.6.x por HTTPS | Completo | Completo (no rota solo) |
| Agente 0.6.x por HTTP remoto | Completo | Sigue enviando datos; marcado como inseguro, rotación pendiente hasta HTTPS |
| Agente 0.6.x reinstalado con token ordinario | Recupera la identidad | 403 `agent_recovery_required`: hace falta autorización de recuperación |
| Agente 0.7.0 (por HTTPS) | Funciona; ese servidor nunca pide rotación | Completo |
| Frontend 0.6.x | Completo | Compatible: ignora los campos nuevos; un token de su asistente de re-registro ya no sirve para un agente existente |
| Frontend 0.7.0 | Las acciones nuevas devuelven 404 | Completo |
| Sensor 0.7.0 | Compatible | Compatible |

# Matriz de compatibilidad (Fase 7C, Sentra 0.6.0, 7C-Security-Fix1 0.6.1 y 7C-Fix2 0.6.2)

7C-Fix2 (0.6.2): cambios aditivos. `ai_invalid_response` añade `details[0].reason`; un frontend
0.6.1 sigue mostrando el mensaje general. `AI_REASONING_EFFORT` vacío por defecto (no se envía
nada nuevo al proveedor). Sin migraciones; agente y sensor sin cambios.

7C-Security-Fix1 (0.6.1): el asistente de la consola exige revisión previa
(`POST /ai/console/context`) y la huella en `POST /ai/console/assist`; un frontend 0.6.0 contra
un servidor 0.6.1 recibe `console_context_review_required` al pedir un análisis. Servidor y
frontend se actualizan juntos (mismo parche). Sin migraciones; agente y sensor sin cambios.

`0.6.0` es la versión del servidor y del frontend. Sin migraciones ni cambios de protocolo de
agente o sensor: todos los cambios de 7C son aditivos.

| Componente | Versión 7C | ¿Cambia? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.6.0 | Sí | `/lookup/{kind}`, `/ai/console/assist`, campos nuevos en `/ai/status` y `/dashboard/security-overview`, informes v3, dos señales de identidad. Sin migraciones (cabeza 0050) |
| Frontend | 0.6.0 | Sí | Requiere servidor 0.6.0 para los selectores, el asistente y el panel nuevo |
| Agente | 0.6.2 | No | |
| Sensor | 0.7.0 | No | |

| Cliente | Servidor 0.5.0 | Servidor 0.6.0 |
| --- | --- | --- |
| Frontend 0.5.0 | Completo | Compatible: ignora los campos nuevos |
| Frontend 0.6.0 | Selectores y asistente fallan con 404; el panel nuevo se muestra vacío | Completo |
| Agentes y sensores actuales | Compatibles | Compatibles |
| Informes v1/v2 ya generados | Iguales | Iguales, byte a byte |

# Fase 7B y 7B-Fix1 (Sentra 0.5.0)

`0.5.0` es la versión del servidor y del frontend. La API sigue siendo `/api/v1` y los cambios
de 7B son aditivos.

| Componente | Versión 7B | ¿Cambia? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.5.0 | Sí | Migraciones 0048-0049; fórmula de riesgo v6; PER-001 v2, CORR-002 v4. 7B-Fix1: migración 0050, riesgo v7, PER-001 v3, CORR-002 v5 |
| Frontend | 0.5.0 | Sí | Requiere servidor 0.5.0 para Consola, Mantenimiento, atribución e identidad |
| Agente | 0.6.1 / 0.6.2 (7B-Fix1) | Sí | 0.6.1: canal `PowerShellCore/Operational` (4104 de PowerShell 7). 0.6.2: tipo, ejecutable y firma de cada servicio de Windows |
| Sensor | 0.7.0 | No | |

| Cliente | Servidor 0.4.0 | Servidor 0.5.0 |
| --- | --- | --- |
| Agentes hasta 0.5.x | Compatibles | Compatibles; sus 4104 sin contexto dan `insufficient_evidence` en la atribución |
| Agente 0.6.0 | Completo | Completo, sin eventos de PowerShell 7 |
| Agente 0.6.1 | Compatible: el servidor 0.4.0 ya guardaba el canal PowerShellCore | Completo; con 7B-Fix1 las instancias de servicio por usuario quedan `probable` |
| Agente 0.6.2 (7B-Fix1) | Compatible: descarta los campos nuevos de servicios | Completo con 7B-Fix1 (verificación de instancias por usuario). Actualizar antes el servidor |

- Endpoints nuevos: `/maintenance-operations*`, `/detections/{id}/attribution*`,
  `/assets/{id}/identity/profile`, `/assets/{id}/identity/candidates`, `/identity/compare`,
  `/identity/links*`, `/network/wlan/clients/{id}*`, `/search`.
- Campos nuevos: `identity_state` y `mac_randomized` en activos, `attribution_verdict` en
  detecciones, `breakdown.components` y `breakdown.reductions` en riesgo, `sort=risk` en
  `GET /assets`, base de correlación Wi-Fi `manual`.
- Permisos nuevos: `maintenance:manage`, `identity:manage` (solo admin).
- Herramientas nuevas del catálogo: `attribution.explain`, `detections.related`,
  `identity.candidates`.

- 7B-Fix1 (aditivo): `POST /detections/correlation-review/preview` y `/apply`;
  `model`, `assigned_name` y `missing` en el perfil de identidad; `coverage` en el grafo de
  topología; `hypothesis` en candidatos y pares de duplicados; `observed_from` en puertos;
  cambio `image_changed`. Sin permisos nuevos ni ajustes nuevos ([fase-7b-fix1.md](fase-7b-fix1.md)).

---

## Histórico: Fase 7A (Sentra 0.4.0)

`0.4.0` es la versión del servidor y del frontend. La API sigue siendo `/api/v1` y los cambios
de 7A son aditivos: endpoints nuevos, campos opcionales nuevos, valores nuevos en
enumeraciones de respuesta y una versión nueva del job de discovery avanzado (v3) que solo
reciben los sensores que la declaran.

## Componentes

| Componente | Versión 7A | ¿Cambia? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.4.0 | Sí | Migraciones 0044-0047 |
| Frontend | 0.4.0 | Sí | Requiere servidor 0.4.0 para el hub Red, tareas, controles y gráficas |
| Agente | 0.6.0 | Sí | Contexto del 4104 (ruta, hash, PID, SID, palabras clave; nunca el contenido) |
| Sensor | 0.7.0 | Sí | Capacidad `network.discovery.fingerprint` (huellas HTTP/TLS, servicios mDNS) |

## Cruces

| Cliente | Servidor 0.3.0 | Servidor 0.4.0 |
| --- | --- | --- |
| Agentes 0.1.x-0.5.0 | Compatibles | Compatibles; sus 4104 dan la detección SCR-001 agregada de antes con `missing_context = agent_without_script_context` |
| Agente 0.6.0 | Compatible: los campos nuevos del 4104 se guardan como datos del evento y no se usan | Completo |
| Sensores 0.1.x-0.6.x | Compatibles | Compatibles; reciben discovery avanzado v1/v2 como antes, sin huellas |
| Sensor 0.7.0 | Compatible: no se le pide v3 | Completo con `DISCOVERY_FINGERPRINT=true` (por defecto) |

## Clientes de la API

- Endpoints nuevos: `/tools*` (catálogo, ejecuciones, vista previa, confirmación,
  cancelación), `PATCH /assets/{id}/device-type`, `POST /assets/{id}/risk/incident`,
  `/incidents/{id}/tasks`, `/tasks*`, `/incidents/{id}/network-controls`, `/network-controls*`,
  `GET /dashboard/security-overview`.
- Campos nuevos: `owner_user_id` al crear o promover un caso; `tasks_total`, `tasks_open` y
  `network_controls_open` en el detalle de un incidente; `require_sha256` y `port` en las
  excepciones de detección; detalles anidados (`script`, `process`, `owner`, `explanation`)
  en SCR-001, CORR-002 y NET-001.
- Excepciones: `SCR-001`, `CORR-002` y `NET-001` solo admiten excepciones exactas con
  caducidad (422 `exclusion_too_broad`); ningún intérprete del sistema puede exceptuarse entero.
- Valores nuevos de `device_type`: `ip_camera`, `dvr_nvr`, `network_device`.
- Permisos nuevos: `tools:read`, `tools:execute`, `tools:manage`, `network_controls:approve`.

---

## Histórico: Fase 6E (Sentra 0.3.0)

`0.3.0` es la versión del servidor y del frontend. La API sigue siendo `/api/v1` y todos los
cambios de 6E son aditivos: endpoints nuevos, campos opcionales nuevos en el heartbeat y en los
resultados de jobs de sensor, valores nuevos en enumeraciones de respuesta.

## Componentes

| Componente | Versión 6E | ¿Cambia? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.3.0 | Sí | Migraciones 0039-0043 |
| Frontend | 0.3.0 | Sí | Requiere servidor 0.3.0 para las vistas nuevas |
| Agente | 0.5.0 | Sí | Actividad, árbol de procesos, forense, cliente del helper de aislamiento |
| Helper de aislamiento | 0.5.0 (mismo paquete del agente) | Nuevo, opcional | Desactivado por defecto; Windows y Linux |
| Sensor | 0.6.0 | Sí | Job `dhcp_leases` (capacidad `dhcp.leases.file`) |

## Cruces

| Cliente | Servidor 0.2.0 | Servidor 0.3.0 |
| --- | --- | --- |
| Agentes 0.1.x-0.4.0 | Compatibles | Compatibles sin cambios: sin actividad, sin forense, sin aislamiento (la UI lo explica) |
| Agente 0.5.0 | Compatible: `/agents/activity` da 404 y el agente deja de enviar actividad; los campos nuevos del heartbeat se descartan solos | Completo |
| Sensores 0.1.x-0.5.x | Compatibles | Compatibles; sin lecturas DHCP (`dhcp_sensor_unavailable`) |
| Sensor 0.6.0 | Compatible (el servidor ignora `dhcp.leases.file`) | Completo |

## Clientes de la API

- Endpoints nuevos: `/topology/snapshots`, `/topology/diff`, `/topology/changes`,
  `/topology/history/*`, `/dhcp/*`, `/assets/{id}/identity*`, `/assets/{id}/process-tree`,
  `/assets/{id}/process-instances/{instance_id}`, `/assets/{id}/activity`,
  `/assets/{id}/telemetry-status`, `/endpoint/metrics`, `/detection-exclusions`,
  `/investigations/*`, `/assets/{id}/isolation*`, `/isolation/sessions`,
  `POST /agents/activity`.
- `ExecutionRequest` admite `investigation_id` (opcional).
- Catálogo de Response: acciones `forensic_*`; `isolate_host` y `release_isolation` pasan de
  `not_implemented` a disponibles, pero solo desde el flujo de aislamiento.
- Enumeraciones ampliadas: fuente de nombre `dhcp_lease`; regla de alerta `isolation_state`;
  reglas de detección `BEH-001`..`BEH-006`.
- Permisos nuevos: `dhcp:manage`, `telemetry:read`, `forensics:read|acquire|download|manage`,
  `containment:preview|isolate|release`.

---

## Histórico: Fase 6D (Sentra 0.2.0)

`0.2.0` es la versión del software del servidor (backend). La API sigue siendo `/api/v1`: no hay
`/api/v2` ni migración automática de contratos. Los cambios de 0.2.0 son aditivos (endpoints de
topología, campos nuevos en respuestas, valores nuevos en enumeraciones de respuesta) y los
contratos de agentes y sensores no cambian.

## Componentes

| Componente | Versión 6D | ¿Cambia en 6D? | Notas |
| --- | --- | --- | --- |
| Servidor (backend) | 0.2.0 | Sí | Migración 0038; `server_version` en `/auth/me` y OpenAPI |
| Frontend | 0.2.0 | Sí | Requiere servidor 0.2.0 para topología y diagnóstico SNMP |
| Sensor | 0.5.1 | Sí (corrección) | Solo el colector SNMP (KeyError); sin cambios de protocolo |
| Agente | 0.4.0 | No | Sin cambios |

## Agentes y sensores enrolados

| Cliente | Contra servidor 0.2.0 |
| --- | --- |
| Agentes 0.1.x-0.4.0 | Compatibles sin cambios (mismo protocolo; credenciales e identidades conservadas) |
| Sensores 0.1.x-0.2.x | Compatibles: discovery básico/avanzado v1 como antes |
| Sensores 0.3.x-0.4.x | Compatibles: SNMP y WLAN como antes |
| Sensor 0.5.0 | Compatible; un fallo interno de su colector SNMP llega como `internal` con el mensaje «snmp error: KeyError», que el servidor muestra como error interno del colector. Se recomienda 0.5.1 |
| Sensor 0.5.1 | Compatible (recomendado) |

Un servidor 0.1.x con un sensor 0.5.1: compatible (el sensor no envía nada nuevo).

## Clientes de la API

- Respuestas con campos nuevos: `NetworkDeviceRead.snmp_status`, `monitoring_paused_at`,
  `monitoring_pause_reason`; `AssetRead.name_status`; `breakdown.trace` y
  `details.nominal_breakdown` en el riesgo. Un cliente que ignore campos desconocidos no se ve
  afectado.
- Enumeraciones de respuesta ampliadas: `monitoring_status` admite `paused`; el `trigger` de una
  consulta SNMP admite `check`.
- Endpoints nuevos: `/topology/*`, `POST /network/devices/{id}/compatibility-check`,
  `POST /network/devices/{id}/monitoring/resume`.
- Permiso nuevo: `topology:manage` (solo admin). La lectura de topología usa `monitoring:read`.
- Informes: las plantillas nuevas son v2; los informes v1 ya generados no cambian y siguen
  verificándose con su SHA-256.
- Detecciones: las correlaciones pasan a versión 2 (cooldown = ventana de la correlación).
  `occurrence_count` de detecciones nuevas crece más despacio; las ya abiertas conservan su
  contador.
