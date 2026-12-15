# Sentra development status

Handoff document: enough to continue the project without prior conversation context.
Last updated: 2026-12-08 (Enrollment-Fix1: pruebas del agente compatibles con Windows sin privilegio de enlaces simbólicos y con consolas no UTF-8; `read_package` rechaza reparse points, archivos no regulares y sustituciones entre comprobación y apertura y lee con límite; `Test-PackageIntegrity` rechaza rutas con `\` o `:`; sin migración, versiones ni dependencias nuevas). Anterior: 2026-12-08 (Enrolamiento seguro e individualizado de agentes, pendiente de 7G, sobre `92c2bb3` = 7G + Fix1 + Fix2; no es 7H: el panel genera por equipo un ZIP `SENTRA-Agent-<Plataforma>-<HOST>-<arch>.zip` con una credencial de un solo uso ligada a plataforma, arquitectura, hostname, site y administrador emisor, vigencia fija de 15 minutos, consumo atómico, HTTPS obligatorio al enrolar, manifiesto y SHA256SUMS, instalador oficial opcional desde `AGENT_ARTIFACTS_DIR`, auditoría de creación, entrega, rechazos con motivo, consumo, caducidad, revocación y reemisión; instaladores Windows, Linux y macOS con `-EnrollmentPackage`/`--enrollment-package`; migración 0064 (siguiente libre 0065), sin cambio de versiones ni dependencias; `PHYSICAL_QA_PASSED` sigue en `False`; docs/agent-enrollment.md). Anterior: 2026-11-30 (Fase 7G: SOAR y respuesta de red controlada. Catálogo cerrado de controles sobre `network_control_requests` (contrato 2, 7A.6 intacto), máquina de estados con `unknown` ante la duda, direcciones protegidas, aprobación por personas distintas ligada a la huella material, helper privilegiado `sentra-netcontrol` (Windows Defender Firewall, nftables) con órdenes firmadas y anti-replay, adaptador perimetral OPNsense experimental con credenciales cifradas y anti-SSRF (pfSense y DNS `unsupported`), escenarios y playbooks `contain_*` que solo crean borradores, consola SOAR con asistente de 12 pasos, Live SOC con canal `containment` y recuperación de huecos de commit sin Redis; migraciones 0060-0063 (siguiente libre 0064), servidor y frontend 0.10.0, agente 0.8.0, sensor sin cambios; todo probado solo con simulación; docs/fase-7g.md). Anterior: 2026-11-24 (Fase 7F: integración SIEM y Live SOC. Fuentes externas autorizadas por site y apagadas por defecto (Syslog TCP/TLS/UDP opt-in en el sensor, ficheros EVE de Suricata, Zeek JSON, `alerts.json` de Wazuh de solo lectura, JSON propio e importación) normalizadas al contrato `sentra.siem.event` v1 con lotes idempotentes, cuotas y retención; atribución conservadora, enlaces explicados con NDR, detecciones y otras fuentes sin doble conteo (SIEM-EXT-001, `probable_match`); hunting tipado con timeout, búsquedas guardadas, relacionados, línea de tiempo, exportación con hashes, añadir a caso y resumen con IA local; stream SSE `/live/stream` y página Live SOC; migraciones 0057-0059 (siguiente libre 0060), permisos siem:read/evidence/manage, servidor, frontend y sensor 0.9.0, agente sin cambios; docs/fase-7f.md). Anterior: 2026-11-24 (Fase 7E: Network Detection & Response. Captura pasiva aprobada por sensor (AF_PACKET, Npcap, libpcap) con flujos y metadatos ARP/DHCP/DNS/TLS sin payload, anomalías NDR-* con veredicto observed/suspicious/probable/confirmed, líneas base y beaconing (job ndr-engine), correlación con activos, switch, detecciones NET-NDR-001, riesgo e incidentes, TI, MITRE y Sigma `category: dns`, página Red (NDR) y plan de respuesta con controles solo registrados; migraciones 0053-0056 (siguiente libre 0057), permisos ndr:read/evidence/triage/manage, servidor, frontend y sensor 0.8.0, agente sin cambios; docs/fase-7e.md). Anterior: 2026-11-09 (Fase 7D.2: cuotas de ingesta por agente autenticado en PostgreSQL, 429 con Retry-After, agente 0.7.1 con jitter sobre Retry-After, purgas auditadas e informe de capacidad, minimatch 11.0.5 por override, CI con acciones por SHA, pip-audit, npm audit, SBOM e higiene de secretos, guía de Rulesets; migración 0052, servidor, frontend y agente 0.7.1, sensor sin cambios; docs/fase-7d2.md). Anterior: 2026-11-07 (Fase 7D.1: identidad, acceso y transporte. Registro, rotación y recuperación de agentes separados, allowlist central de evidencias de endpoint, historial de herramientas con permisos actuales, agente solo por HTTPS sin redirecciones y con respuestas acotadas; migración 0051, servidor, frontend y agente 0.7.0, sensor sin cambios; docs/fase-7d1.md). Anterior: 2026-10-30 (7C-Fix2: `AI_REASONING_EFFORT` opcional para modelos "thinking" en llama.cpp, motivo concreto de `ai_invalid_response` sin contenido, sin reintento de respuestas cortadas; revisión de CORR-002/PER-001 sin cambios de reglas y hueco del 7045 documentado; servidor y frontend 0.6.2, sin migraciones). Anterior: 2026-10-29 (7C-Security-Fix1: asistente de la consola solo con modelo en loopback, apagado por defecto, revisión del documento con huella antes de enviar, sin secretos, tools:execute y auditoría; servidor y frontend 0.6.1, sin migraciones). Anterior: 2026-10-29 (Fase 7C: modelo open-weight opcional con asistente de la Analyst Console, selectores contextuales sin ids tecleados, rediseño de consola y panel, informes v3 con gráficas circulares e identidad sin SNMP; servidor y frontend 0.6.0, agente 0.6.2 y sensor 0.7.0 sin cambios, sin migraciones). Anterior: 2026-10-27 (Fase 7B-Fix1: CORR-002 v5 con relación causal demostrable, PER-001 v3 con instancias de servicio por usuario verificables, riesgo v7, identidad y topología con lo que falta explícito, hipótesis de duplicados, consola con contexto; migración 0050, agente 0.6.2). Anterior: 2026-10-26 (Fase 7B: atribución verificable de detecciones con operaciones de mantenimiento autorizadas, riesgo v6 sin doble conteo causal, identidad de dispositivos por niveles con MAC privadas y asociación manual auditada, tabla SOC de dispositivos con panel lateral, Analyst Console sobre el motor 7A; servidor y frontend 0.5.0, agente 0.6.1, sensor 0.7.0). Anterior: 2026-10-24 (Fase 7A: Analyst Tool Engine, inteligencia de dispositivos sin agente, hub Red, tareas y controles de red en los casos, gráficas del dashboard y contexto de PowerShell; servidor y frontend 0.4.0, agente 0.6.0, sensor 0.7.0).

## Current state

MVP working end to end on the developer's Windows PC with real data:
PC → Sentra Agent → API → PostgreSQL → Web (verified in the browser, including an API
outage during which the agent buffered samples and delivered them on reconnection).

| Component | State |
|-----------|-------|
| Backend API (FastAPI) | Done: agents (enrollment with one-time tokens or legacy shared key + per-agent tokens; admin API for enrollment tokens behind ADMIN_API_KEY), assets, telemetry + history, inventory + change detection, process snapshots, events (filters), alerts (lifecycle, filters, detail), retention, health; hybrid monitoring: agentless network discovery (allowlisted networks only), exposed ports with baseline, agent/discovery reconciliation, exposure correlation |
| Database (PostgreSQL 18 native, Alembic) | Done: migrations 0001–0064 |
| Agent (Python, Windows-first) | Done: identity + token (DPAPI-encrypted at rest), heartbeat (+ host refresh), telemetry, inventory incl. disks, network connections, gateways/DNS, local accounts, service pid, software install date/architecture (15 min; on Linux also systemd services and dpkg/rpm packages), process snapshots (60 s), Windows Event Log System/Application/Security/PowerShell (60 s), compatibility with older servers (drops unknown fields), buffering persisted across restarts, backoff + jitter + Retry-After, re-enrollment, revocation handling (403), rotating logs with secret redaction |
| Agent management (dashboard) | Done: Agentes page (summary, agents with credential status, installation tokens), Add agent wizard (Linux one-time token, install command, live registration), revoke / reinstate with confirmation, Agent section in asset detail. Admin operations through `/api/v1/console` (sesión + rol admin desde cualquier equipo, Fase 4G) |
| Autenticación del dashboard | Fase 4G: usuarios locales (Argon2id), roles admin/analyst/viewer con permisos centralizados, sesiones de servidor en cookie HttpOnly (caducidad, inactividad, rotación, revocación), CSRF (Origin + token), límites de intentos en login y registro de agentes, página Usuarios, auditoría (`audit_events`), bootstrap y recuperación por CLI (`create-admin`, `reset-password`). Migración 0017. [authentication.md](authentication.md) |
| Motor de detección | Fase 4H: señales normalizadas en la ingesta (sin bloquearla), job `detection-engine` con 19 reglas simples y 4 correlaciones (CORR-001..004), detecciones persistentes con severidad y confianza separadas, evidencias, explicación y recomendaciones por plantilla, deduplicación, cooldown y línea base; alerta `security_detection` solo desde `DETECTION_ALERT_MIN_SEVERITY`; páginas Detecciones y detalle con timeline; reconocer/resolver con `detections:manage` y auditoría. Agente: campos estructurados por lista permitida, 4624 interactivo/RDP y canal de Defender. Migración 0018. [detection-engine.md](detection-engine.md) |
| Risk Engine | Fase 4I: score 0-100 por activo con nivel (umbrales `RISK_LEVEL_THRESHOLDS`) y confianza separados; fórmula determinista (severidad × confianza × ocurrencias × correlación × estado × antigüedad, sin doble conteo, rendimientos decrecientes, criticidad y tipo acotados, saturación) con ledger de contribuciones que suma el score; cola `dirty_at` alimentada por detecciones, ack/resolve, puertos y criticidad (nunca por heartbeat) y job `risk-engine` con decay; historial solo en cambios materiales; alerta `risk_critical` al cruzar hacia crítico con cooldown; criticidad de activo solo admin (`assets:manage`, auditada). Página Riesgo, sección Riesgo del activo con tendencia 24h/7d/30d y columna Riesgo en Activos. Migración 0019. [risk-engine.md](risk-engine.md) |
| AI Security Insights | Fase 4J: capa de interpretación opcional (`AI_ENABLED=false` por defecto) sobre 4H/4I. Proveedor desacoplado (`AIProvider`) con implementación OpenAI-compatible por stdlib (local o externo; externos bloqueados salvo `AI_ALLOW_EXTERNAL`), context builder con lecturas cerradas y acotadas, plantillas versionadas, salida JSON validada, grounding con referencias cortas traducidas a ids reales (IDs inventados descartados; respuesta sin evidencia válida rechazada), redacción opcional reversible, caché con huella de datos y estado stale, rate limit por usuario/global y tope de concurrencia, auditoría `ai_analysis_*`. Permiso `ai:use` (todos los roles, junto a `monitoring:read`). UI: página AI Insights con Ask Sentra AI y resumen SOC, "Analizar con IA" en el activo, "Explicar con IA" en la detección, "Analizar riesgo" en Riesgo. Migración 0020. Fase 4J.1 (local-first): modo recomendado Local AI (Ollama, llama.cpp, vLLM...), LAN solo con `AI_LOCAL_NETWORKS`, verificación de la IP real antes de enviar, externos solo con `AI_ALLOW_EXTERNAL` y https, sin fallback cloud, estado del proveedor con health check (`state`, `mode_label`) en `/ai/status` y en la UI. [ai-security-insights.md](ai-security-insights.md) |
| Gestor de modelos locales | Fase 4J.2: Configuración → IA local → Modelos. Perfil de hardware (CPU, RAM, GPU NVIDIA/AMD/Intel, VRAM, disco) bajo demanda; abstracción `LocalAIRuntime` (llama.cpp, Ollama, vLLM, genérico) que solo habla con `AI_BASE_URL` local; registro de GGUF dentro de `AI_MODEL_DIRECTORIES` con cabecera validada y SHA-256; estimación de memoria (pesos + KV cache + overhead, offload, margen); motor de recomendación determinista con perfiles y "Recommended for Sentra"; selección con health check sin fallback cloud; benchmark local acotado y cancelable. Permiso `ai:manage` (solo admin). Migración 0021. [local-model-manager.md](local-model-manager.md) |
| Gestión de incidentes | Fase 4K: incidentes `INC-000001` (secuencia, no PK) que agrupan por referencia detecciones, correlaciones, alertas y activos; state machine centralizada (open → triage → investigating ⇄ contained → resolved → closed, reopen explícito, merged terminal); severidad, prioridad (sugerida, no 1:1) y confianza (de la evidencia) separadas; creación manual o desde detección/alerta; incidentes relacionados sugeridos con motivos (sin deduplicación automática); asignación (analyst a sí mismo, admin a otros; nunca viewer ni inactivos); notas append-only; timeline unificado con cursor; evidencia agrupada; resolución con categoría obligatoria, feedback de falsos positivos, duplicado (referencia) vs fusión (admin); snapshot de riesgo 4I; concurrencia optimista (`version`, 409 `incident_conflict`); IA de solo lectura (`summary`, `timeline`, `evidence`, `next_steps`). Permisos `incidents:read` / `incidents:manage` / `incidents:admin`, auditoría `incident_*`. UI: Incidentes, detalle con 8 pestañas, panel en detección/alerta y vista SOC en el dashboard. Migración 0022. [incident-management.md](incident-management.md) |
| Asset Context | Fase 4L: contexto de negocio por activo sin duplicar Asset (`asset_context`, `asset_tags`, `asset_context_changes`): criticidad 4I con justificación y autor, rol (sugerencia 4E aparte, nunca sobrescribe), entorno, owner, equipo, sensibilidad, zona lógica, exposición a Internet tri-estado, estado de gestión reutilizado y tags normalizadas con límites; procedencia por campo (manual/agent/discovery/inferred, listo para snmp/lldp/manufacturer/threat_intel); un evento de auditoría con diff por operación; concurrencia optimista (409 `asset_context_conflict`); riesgo con factores de contexto acotados (×1,25, solo con evidencia, `FORMULA_VERSION` 2) y visibles en la explicación; contexto y snapshots en incidentes; impacto separado de la severidad en detecciones; contexto grounded y seudonimizado en la IA; resumen de amenaza interno. Edición solo admin. UI: pestaña Contexto, filtros compactos en Activos. Migración 0023. [asset-context.md](asset-context.md) |
| Reglas personalizadas y Sigma | Fase 5A: Detecciones → Reglas. Reglas `builtin` (las 23 de 4H, solo lectura), `custom` y `sigma` con UID estable (`SENTRA-CUSTOM-nnnnnn`, `SENTRA-SIGMA-nnnnnn`), versiones inmutables (restaurar crea versión nueva), estado admin (draft/active/disabled/retired) separado del de compilación (valid/partial/invalid/unsupported). Formato declarativo `sentra-rule/1` (operadores acotados, regex segura, umbral con agrupación, campos `asset.*` del contexto 4L) compilado y ejecutado por el mismo motor 4H (sin motor paralelo): índice por tipo/canal/id de evento, evaluación en memoria, savepoint solo al coincidir, recarga en caliente por huella sin Redis. Importador Sigma de subconjunto (YAML seguro, siempre en borrador, `unsupported` con motivo). Validar, prueba sintética e histórica (solo lectura, `statement_timeout`, advisory lock, límite por usuario) sin efectos. `rules:read` (todos), `rules:test` (analyst), `rules:manage` (admin), auditoría de cada cambio y prueba. [custom-detection-rules.md](custom-detection-rules.md), [sigma-support.md](sigma-support.md) |
| Vulnerabilidades y exposición | Fase 5B: catálogo local offline-first `sentra-vuln-catalog/1` (importación por UI con previsualización y huella SHA-256, o CLI por lotes con lock; revisiones por fuente; sin feeds externos) y `VulnerabilityEngine` por activo con cola `dirty_at` (inventario, SO, puertos, contexto, catálogo; nunca por heartbeat). Matcher determinista y explicable: claves exactas de nombre/paquete/SO, editor, esquemas de versión `generic`/`semver`/`windows_build`/`dpkg`/`rpm`; estados técnicos confirmed/probable/potential/unknown/not_affected con confianza y `rationale`; las potenciales siempre aparte. Ciclo de vida automático (resuelto por inventario, por desinstalación tras N capturas completas, por catálogo; reapertura; evidencia antigua). Flujo humano con concurrencia optimista (409 `vulnerability_conflict`), resolver con `override_evidence`, riesgo aceptado admin-only con caducidad, falso positivo reevaluado ante cambio material. Exposición honesta (sensor LAN, escucha del agente, Internet solo si el contexto 4L lo confirma). Prioridad Sentra 0-100 con factores. Riesgo 4I fórmula v3 (vulnerabilidad agrupada con la exposición de su puerto, sin doble conteo). Alerta `vulnerability` solo en cambios relevantes; incidentes solo manuales; IA `vulnerability_analysis` de solo lectura; métricas sin CVE. Agente: `software_source` e `incomplete_sections`. `vulnerabilities:read` (todos), `:manage` (analyst), `:admin` (admin). UI: Vulnerabilidades, detalle con pestañas, Exposición, Catálogo (admin), pestaña del activo y columna en Software. Migración 0026. [vulnerability-management.md](vulnerability-management.md), [vulnerability-catalog.md](vulnerability-catalog.md) |
| Threat Intelligence | Fase 5C, offline-first: fuentes con adapter (`cisa_kev`, `first_epss`, `local_import`; TAXII solo documentado), sembradas desactivadas salvo `local-iocs`; descargas por red apagadas (`THREAT_INTEL_SYNC_ENABLED=false`), solo desde la URL del adapter o `THREAT_INTEL_SOURCE_URLS` (la API nunca acepta URLs) con defensas SSRF (IPs públicas o redes autorizadas, anti DNS rebinding, redirecciones revalidadas, tamaño y tiempos). Sincronización/importación con advisory lock por fuente, ETag/If-Modified-Since, staging con COPY y aplicación atómica por conjuntos, guardia de feed encogido y caché conservada ante fallos (`stale` sin borrar nada). KEV y EPSS (streaming, historial solo de cambios materiales) por CVE con procedencia y discrepancias lado a lado; `vulnerability_findings.intel_cve`; prioridad 5B fórmula v2 (KEV +10, EPSS alta +6/elevada +3, tope 14, mitad si stale). IOCs `sentra-ioc/1` y subset seguro de STIX 2.x con previsualización y sha256; matching exacto (IP, CIDR, dominio/hostname) con inicios de sesión 4624/4625, conexiones establecidas y activos, incremental por cursores y retroactivo por indicador; hashes/URLs/emails "unsupported". Triage con `version` y motivo, TI-001 solo por política (`high_confidence_malicious`), riesgo 4I fórmula v4 (multiplicador de explotabilidad de findings confirmados/probables y contribución de matches enlazada), incidentes manuales, IA con KEV/EPSS y matches como datos, auditoría y métricas sin IOCs. `threat_intel:read` (todos), `:triage` (analyst), `:manage` (admin). UI: Inteligencia (resumen, fuentes, indicadores, coincidencias, importar), detalle de indicador y de coincidencia, pestaña Inteligencia del finding, filtros KEV/EPSS, pestaña del activo y sección del incidente. CLI `threat-intel-import|sync|status`. Migración 0027. [threat-intelligence.md](threat-intelligence.md), [threat-intel-sources.md](threat-intel-sources.md), [stix-support.md](stix-support.md) |
| Ciclo de vida de activos y eventos Linux | Fase 5C.1: credencial del agente, activo y historial separados. Archivar (admin, motivo, oculto por defecto, fuera del resumen y del riesgo actual, restaurable sin reactivar la credencial; exige revocar antes), borrar solo descubiertos sin historial (delete-check con motivos, recomprobado con la fila bloqueada), duplicados con confianza alta/media/baja (identidad de máquina con hash por aplicación, hostname+MAC/IP; nunca solo hostname o solo IP), reconciliar = reasignar el agente nuevo al activo histórico (admin, validado por el servidor). Concurrencia con `lifecycle_version`. Agente Linux 0.2.1: journald acotado (sshd, sudo con saneado de secretos, cuentas/grupos, systemd, kernel, auditd opcional) por `journalctl` sin shell, cursor por fuente, cobertura informada (`no_permission` ≠ 0 eventos), grupo `systemd-journal`; reglas LIN-AUTH-001/002 y LIN-SYS-001, ACCT y SYS-002 con Linux; riesgo con cobertura Linux. Empaquetado sin CRLF (`.gitattributes` y build). Migración 0028. [agent-asset-lifecycle.md](agent-asset-lifecycle.md), [linux-events.md](linux-events.md) |
| Limpieza y reconciliación segura (Fase 5C.2) | Stale según el origen: un descubierto solo es stale con N scans completos y exitosos que cubrían su red sin verlo (fallidos, cancelados, parciales, direcciones con error de sondeo o discovery parado no cuentan) y un tiempo mínimo; gestionados (alguna vez con agente) y monitorizados nunca se borran automáticamente. Estados derivados (active/offline/stale/cleanup_candidate/archived), sin columnas nuevas en `assets`. Una única puerta de borrado físico (`hard_delete_decision`) que usan el preview, el ejecutor manual, la limpieza automática y DELETE, recomprobada con la fila bloqueada. Preview y ejecución de limpieza por lotes (KEEP/MARK_STALE/ARCHIVE_CANDIDATE/HARD_DELETE_ELIGIBLE/BLOCKED), con savepoint por activo. Limpieza automática opt-in (`ASSET_AUTO_CLEANUP=false`), solo descubiertos elegibles. Duplicados con evidencia, fuerza y confianza (IP, hostname o IP+hostname solos = baja y nunca automático); reconciliar con evidencia débil exige `acknowledge_weak_evidence`. Reconciliación transaccional con preview, linaje de agentes (`asset_agent_lineage`), disposición explícita del origen (archivado/borrado) y auditoría `agent_reassigned`. Heartbeat durante una reconciliación → 409 y reintento. UI: página Ciclo de vida (admin) y asistente de reconciliación en 6 pasos. Migración 0029. [agent-asset-lifecycle.md](agent-asset-lifecycle.md) |
| Response Engine y Playbooks (Fase 5D) | Motor único (`services/response_service.py`) para acciones estructuradas de un catálogo cerrado (`app/response/catalog.py`): 5 de agente (inventario, procesos, eventos, telemetría, diagnóstico) y 10 de servidor (riesgo, detecciones, contexto de amenaza, vulnerabilidades, discovery, timeline, bundle de evidencia, abrir incidente, nota, archivar); `isolate_host`, `kill_process` y `block_network_address` solo como `not_implemented` sin handler. Sin shell ni campos de comando. Política única (`policy.evaluate`) para preview, ejecución y cada paso de playbook; riesgo LOW/MEDIUM/HIGH/CRITICAL, MEDIUM+ exige `response:manage` y confirmación. Idempotencia por clave y dedupe de vivas por índice único. Cola de comandos tipados con TTL, lease, una reentrega para acciones idempotentes, aviso por heartbeat (`pending_commands`), poll y resultado con el token del agente, sin acceso entre activos, resultados duplicados/tardíos/falsificados rechazados; capacidades declaradas por el agente; agente offline → `blocked` (o `queued` con TTL); linaje 5C.2 respetado. Playbooks declarativos versionados (3 built-in), fail-stop, copia inmutable de los pasos por run. Solo manual. Resultados saneados y acotados (`RESPONSE_RESULT_MAX_KB`), auditoría `response_*`/`playbook_*` sin secretos ni texto de parámetros, timeline del incidente. `response:read` (todos), `:execute` (analyst), `:manage` (admin). Registro cerrado de herramientas para la futura Analyst Console. Agente 0.3.0. UI: Response, Playbooks, pestaña Response del activo, "Investigar" en incidente y detección. Migración 0030. [response-engine.md](response-engine.md), [playbooks.md](playbooks.md), [agent-response.md](agent-response.md) |
| Reporting y evidencias (Fase 5E) | Catálogo cerrado de 9 tipos (`app/reports/catalog.py`): resumen ejecutivo, técnico, incidente, activo, vulnerabilidades, riesgo, detecciones, actividad de Response y ciclo de vida/cambios. Formatos HTML autocontenido (CSP, sin scripts), PDF con escritor propio (sin dependencias ni Internet), CSV con fórmulas neutralizadas y paquete de evidencia ZIP con manifest y SHA-256. Snapshot en una transacción REPEATABLE READ de solo lectura (hora de corte común), guardado con su SHA-256 y renderizado solo desde el snapshot (determinista). Trabajos persistentes (`reports`, `report_artifacts`) con idempotencia, dedupe de vivas, colas acotadas, lease y recuperación de huérfanos, cancelación segura con lock de fila, plazo y límite de tamaño. Almacenamiento en `REPORT_OUTPUT_DIR` fuera del repo, escritura atómica, claves validadas, descarga solo por id con verificación de SHA-256. Retención opt-in (sin valor: se conserva todo). `reports:read` (todos), `:generate` (analyst), `:admin` (admin); permisos de dominio por tipo; 404 sin IDOR. Redacción de credenciales, auditoría `report_*` sin secretos, resumen determinista sin IA, herramientas cerradas para la Analyst Console. UI: Informes (catálogo, preview, generar, historial, detalle, descarga) y botones en Incidente, Activo, Detección y Response. Migración 0031. [reporting.md](reporting.md), [report-security.md](report-security.md), [report-storage.md](report-storage.md) |
| Multi-site y sensores distribuidos (Fase 5F) | Sites (ubicaciones, no tenants) con redes autorizadas; solapamiento de CIDR permitido entre sites y prohibido dentro de uno. Site por defecto `Local` con todos los datos anteriores (`sentra_default_site_id()` como valor por defecto de `assets.site_id` y `discovery_jobs.site_id`). Identidad de activo descubierto = site + IP; reconciliación y duplicados nunca cruzan sites; mover un activo es acción explícita de admin. Sensor distribuido (`sensor/`, stdlib, Linux systemd y servicio Windows) con conexiones solo salientes HTTPS, enrolamiento con token de un solo uso, credencial Bearer con hash en servidor, rotación en dos fases, revocar/deshabilitar. Jobs de catálogo cerrado (`discovery_basic`) dirigidos a un sensor, con lease, intentos, caducidad, recuperación y cancelación; resultados en lotes idempotentes por `batch_id`, validados (alcance, hora, tamaños) e ingeridos por el `ResultApplier` del servidor restringido al site; lotes perdidos = resultado parcial sin conclusiones negativas. Spool SQLite acotado en el sensor (offline, sin duplicados al reconectar). Filtro `site_id` en dashboard, activos, agentes, alertas, detecciones, incidentes, findings, riesgo, Response, discovery e informes. UI: Sites, Sensores, selector global de site y discovery remoto. `sites:manage` y `sensors:manage` solo admin. Migración 0032. [sites.md](sites.md), [distributed-sensors.md](distributed-sensors.md), [sensor-security.md](sensor-security.md), [sensor-deployment.md](sensor-deployment.md) |
| Advanced Network Discovery (Fase 6A) | Perfiles `quick`, `standard` (por defecto) y `deep` sobre el mismo motor: ICMP del sistema, TCP connect, tabla ARP, DNS inverso y confirmación directa (solo compara direcciones). Sin SYN, raw sockets, privilegios, banners ni fingerprinting. Límites en servidor (DISCOVERY_* + topes fijos) y en el sensor (revalida con los topes del heartbeat); reintentos solo de puertos sin respuesta en hosts vivos; presupuesto de consultas DNS; alcance y `max_hosts` por job. Ajustes de puertos y límites solo con `discovery:tune` (admin). Job de sensor `discovery_advanced` versionado con capability `network.discovery.advanced` (sensor 0.2.0); los sensores 0.1.x siguen con `discovery_basic`. Evidencia por job y dirección en `discovery_observations` (observed/inferred/unknown, confianza, RTT, cambios frente a la observación anterior); sin conclusiones negativas en scans parciales. `GET /discovery/profiles`, `GET /discovery/observations` (filtros y paginación en servidor). UI: perfil en el modal, observaciones en la vista del job y pestaña «Observaciones de red». Migración 0033. [advanced-network-discovery.md](advanced-network-discovery.md) |
| SNMP, LLDP, CDP y switches (Fase 6B) | Inventario SNMP de solo lectura de equipos de red registrados por un admin, ejecutado siempre por un sensor 0.3.0 del site del equipo (job `snmp_inventory` con nombres de módulo, nunca OIDs; catálogo cerrado en el sensor, sin SET). SNMPv3 authPriv (SHA-1/SHA-2 + AES) como opción principal; SNMPv2c solo con `SNMP_ALLOW_V2C=true`; sin SNMPv1. Perfiles de credenciales por site cifrados con AES-256-GCM (fichero de claves `SNMP_CREDENTIAL_KEY_FILE`, AAD perfil+site), secretos de solo escritura entregados solo en el start del job; rotación (cancela consultas abiertas), revocación, rotación de clave maestra (`snmp-keygen --add`, `snmp-rekey`). Módulos SNMPv2-MIB, ENTITY-MIB, IF-MIB (con ifStack para LAG), LLDP-MIB, CISCO-CDP-MIB, BRIDGE-MIB y Q-BRIDGE-MIB con límites de varbinds, filas, plazo y cancelación; registros en staging aplicados al cerrar. Clasificación switch/router/AP/cortafuegos con confianza y evidencias (nunca por puertos TCP ni sysDescr). Vecinos con procedencia y valoración `reported_by_device`, sin enlaces inferidos. MACs con VLAN y ubicación (`edge_candidate`, `uplink_or_shared`, `unknown`; nunca confirmada) y búsqueda por MAC sin fusionar sites. Estado y frescura derivados al leer (un equipo con evidencia antigua nunca se muestra online). Consulta manual o periódica opt-in (`SNMP_POLL_INTERVAL_MINUTES`); sin credencial = configuración pendiente. `network:poll` (analyst), `network:manage` y `snmp_credentials:manage` (admin). UI: Infraestructura (equipos, candidatos de 6A, perfiles, búsqueda de MAC) y detalle con interfaces, vecinos, VLANs, MACs e historial. Migración 0034. [snmp-network-intelligence.md](snmp-network-intelligence.md) |
| Consola responsive y navegación (Fase 6C.1–6C.2) | Sistema de diseño (tokens, tema oscuro azul/cian) y shell nuevo: menú lateral agrupado (expandido/compacto), barra superior con menú «Más» y drawer en móvil; preferencia «Estilo de navegación» (Automático / Menú lateral / Barra superior) en Configuración y en el menú de usuario, guardada en `localStorage` (`sentra.ui.*`, solo preferencias). Tablas con scroll contenido y apiladas como tarjetas en móvil; modales con foco atrapado. Auditoría con `qa/ui_responsive.cjs`: de 250/300 vistas con desbordamiento a 0. [ui-design-system.md](ui-design-system.md), [ui-audit-6c.md](ui-audit-6c.md) |
| Wi-Fi, AP y WLAN (Fase 6C.3) | Inventario de solo lectura: módulo SNMP `wlan` dentro de `snmp_inventory` (IEEE802dot11-MIB, AIRESPACE, UniFi; sensor 0.4.0 con capacidad `snmp.wlan`) y campo opcional `wireless` del agente (observación pasiva del SO). AP, BSS, SSID, clientes e historial con procedencia; MAC aleatoria nunca como identidad; ausencias solo tras consulta completa; autorización manual (`unknown`/`authorized`/`external`, sin «rogue»); vínculo AP ↔ activo con evidencia del mismo site. Configuraciones inseguras visibles pero sin efecto en el riesgo. 13 endpoints `/network/wlan`, UI «Wi-Fi» en Infraestructura. Migración 0035. [wlan-discovery.md](wlan-discovery.md) |
| Catálogos reales de vulnerabilidades (Fase 6C.4) | Fuentes NVD (API 2.0 y ficheros) y OSV (Debian, Ubuntu, AlmaLinux, Rocky, Red Hat) con procedencia por atributo; KEV/EPSS leídos de Threat Intelligence. Importación de fichero con previsualización, SHA-256 esperado, staging y aplicación transaccional por lotes; sincronización por red desactivada por defecto (`VULN_SOURCE_SYNC_ENABLED=false`), incremental, con límites, backoff, ETag/Last-Modified y la API key de NVD solo en servidor. Coincidencias `confirmed`/`probable`/`potential`/`unknown`/`not_affected` con razonamiento, CPE solo declarado, sin doble conteo (riesgo FORMULA_VERSION 5). Dashboard distingue «sin vulnerabilidades» de «catálogo insuficiente». Migración 0036. [vulnerability-sources.md](vulnerability-sources.md) |
| Agente macOS (Fase 6C.5) | Agente 0.4.0 para Apple Silicon e Intel: inventario (launchd, apps, recibos, cuentas, red), Unified Logging limitado, token en el keychain del sistema (Security.framework), LaunchDaemon, instalador/actualizador/desinstalador y `.pkg` sin firmar. Backend admite la plataforma `macos`. Validado solo con dobles en Linux; CI con runners macOS. [agent-macos-installation.md](agent-macos-installation.md) |
| Identidad, etiquetas y servicios (Corrección 6C) | Nombres observados con procedencia (`agent`/`device`/`dhcp`/`dns`/`generic`), confirmación del DNS inverso y vigencia; los nombres genéricos de SO (`linux.local`) nunca se eligen ni votan; un solo puerto o un fabricante ambiguo no deciden el tipo; contradicciones como evidencia `conflict`; una evidencia débil no pisa a una fuerte. Sensor 0.5.0 con sondas mDNS/NetBIOS/SSDP/UPnP (`discovery_advanced` v2, capacidad `network.discovery.names`). Etiqueta personalizada (`PATCH /assets/{id}/label`, admin, auditada, 409 por versión) que nada automático sobrescribe y gana en `display_name`. Puertos con «Abrir servicio» para HTTP/HTTPS y copia de destino para el resto. Migración 0037. [asset-identity-labels.md](asset-identity-labels.md) |
| SIEM y Live SOC (Fase 7F) | Conectores `sentra_json`, `syslog`, `suricata_eve`, `zeek_json` y `wazuh_alerts`; fuentes por site con `siem:manage`; el backend no abre puertos (Syslog y ficheros por el sensor 0.9.0 con spool propio); contrato normalizado con procedencia y hash del original; correlación explicada sin causalidad por tiempo; hunting tipado (`POST /siem/search`) e investigación; Live SOC por SSE con cursores por id, multi-worker sin Redis. Solo fixtures sintéticos: sin validar con integraciones reales ni en Windows (docs/fase-7f-windows-qa.md) |
| SOAR y respuesta de red (Fase 7G) | Catálogo cerrado (`endpoint_block_ip`, `endpoint_block_flow`, `perimeter_block_ip`, `dns_block_domain`, `vlan_quarantine`, `manual_containment`) con API `/network-response`, estados técnicos separados de la decisión humana, `unknown` ante la duda, direcciones protegidas, aprobación dual ligada al hash material, helper `sentra-netcontrol` del agente 0.8.0 (separado del de aislamiento), adaptador OPNsense experimental, 7 escenarios SOAR y playbooks `contain_*` que solo preparan borradores, página SOAR y asistente de contención en el caso, canal `containment` del Live SOC. `NETWORK_RESPONSE_ENABLED=false` por defecto. Sin pruebas físicas (docs/fase-7g.md) |
| Producción y servidor central | Fase 4M: despliegue nativo (Linux/systemd de referencia, Windows Server con WinSW) detrás de Caddy (TLS, frontend estático, CSP, HSTS solo con certificado válido); `ENVIRONMENT=production` valida y se niega a arrancar inseguro (`core/production.py`, sin secretos en los mensajes) y exige HTTPS; `TRUSTED_PROXIES` con X-Forwarded-For/Proto solo desde proxies de confianza (`core/proxy.py`); redacción central de logs (`core/redaction.py`), logs JSON con `request_id` y rotación propia en Windows; `/health` (liveness) y `/health/ready` (base, migraciones, apagado; la IA no cuenta); `/metrics` Prometheus protegido; rate limiting compartido en PostgreSQL (`rate_limit_hits`, migración 0024) para login, registro, IA, mutaciones y búsquedas por usuario; jobs singleton con advisory locks y benchmark único entre workers; pool y `statement_timeout` configurables; `GET /dashboard/summary` y `/assets` paginado en SQL (estado efectivo, subred, orden por IP/puertos...); CLI `production-check`, `migration-status`, `generate-secret`, `backup`, `verify-backup`, `restore`, `integrity-check`. Plantillas en `deploy/`. [production-deployment.md](production-deployment.md), [network-security.md](network-security.md), [backup-restore.md](backup-restore.md), [observability.md](observability.md) |
| Agent distribution (Linux) | Done: reproducible tarball + `.deb` (`agent/packaging/linux/build.sh`), one-command installer with one-time token, systemd service as unprivileged `sentra-agent` with hardening, upgrade keeping identity, uninstall / purge. Pending: validation under a real systemd at boot |
| Agent distribution (Windows) | Fase 4F: zip reproducible con Python embebido oficial (`agent/packaging/windows/build.py`, firma PSF verificada), instalador PowerShell con token de un solo uso (aviso oculto o `-TokenFile`), servicio Windows estándar `SentraAgent` (inicio automático retrasado, recuperación ante fallos) con cuenta virtual `NT SERVICE\SentraAgent` + Event Log Readers (Security sin administrador), enrolamiento hecho por el propio servicio (DPAPI de su cuenta), upgrade sin re-enrolar, `-Reenroll`, desinstalación / `-Purge`; `installation_method` en el dashboard (migración 0016, tras la 0015 de la Fase 4E). Pendiente: validación en Windows físico (checklist en docs/agent-windows-installation.md) |
| Frontend (React, Vite) | Done: dashboard (counts, assets, active alerts, recent activity), asset detail with tabs Overview / Processes / Services / Software / Network / Users / Events / Alerts (search, filters, sort, pagination, change history), alerts page with filters and detail; Network page (discovered/monitored/managed, filters, discovery runs) and Exposure tab. Fase 4D: descubrimiento desde la página Red (iniciar, progreso real, cancelar, resultado, historial, estado del scheduler) sin terminal |
| Alerts | Done: offline, sustained high CPU/RAM, critical disk, watched service stopped, critical events, error bursts, administrator changes; new asset / unknown device / disappeared / port exposed / port closed / monitoring lost (discovery; first run is a quiet baseline); states open/acknowledged/resolved (ack/resolve desde el dashboard o la CLI), dedup, occurrences, auto-resolve |
| Tests | Backend 1672 (real PostgreSQL, incl. model/migration drift, indexed foreign keys, frontend type contract checks, autenticación/RBAC/CSRF/auditoría and real TCP discovery on loopback), agent 315 (+21 skipped on Linux) (3 Windows-only; Linux packaging tests run the real installer under a fake root); sensor 259 (+2 skipped on Linux; incl. a real pysnmp SNMPv3 agent on loopback); frontend 438 tests (Vitest, incl. DOM tests of the Agentes, Red e Incidentes pages with Testing Library + jsdom) + tsc + ESLint + build; `qa/e2e_api.py` 313 contract checks (incl. detección simple, correlación, deduplicación y resolución; riesgo: activo limpio → detección alta → correlación → criticidad → resolver; IA: estado, 409 sin configurar, alcance y permisos; incidentes: detección → caso → cerrado con auditoría, detección relacionada adjuntada sin duplicar y dos sesiones con 409; contexto de activo: admin fija el contexto, auditoría, riesgo e incidente con contexto, viewer sin edición y dos admins con 409); `qa/perf_detections.py`, `qa/perf_risk.py`, `qa/perf_ai.py`, `qa/perf_incidents.py` y `qa/perf_asset_context.py` miden los motores con datos sintéticos; `qa/e2e_production.py` (Fase 4M: Caddy real con TLS, IA caída, PostgreSQL caído y recuperado, dos workers) y `qa/perf_dashboard.py` (dashboard con 10 000 activos); `qa/perf_custom_rules.py` (Fase 5A: 1000 reglas activas y 100 000 señales en 66 s, ~1500 señales/s, índice en 288 ms); `qa/e2e_vulnerabilities.py` (Fase 5B: 37 comprobaciones en 5 escenarios) y `qa/perf_vulnerabilities.py` (10 000 activos, catálogo de 100 000 registros importado en 88 s, 50 000 findings evaluados a 46 activos/s, lecturas de 130-250 ms); `qa/e2e_lifecycle.py` (Fases 5C.1 y 5C.2: reinstalación y reconciliación con preview y confirmación de evidencia débil, dos reconciliaciones concurrentes, token antiguo rechazado, preview de limpieza, archivar/restaurar, borrado rechazado, permisos y eventos Linux; 74/74 contra una instancia QA en la nube) |

## Architecture

```
Agent (per host) ──JSON + Bearer token──► API (FastAPI) ──SQLAlchemy──► PostgreSQL
                                                       ▲  └─ offline sweeper thread (alerts)
Web (React, polling 15 s, Vite proxy in dev) ──────────┘  /api/v1
```

- Backend layers in `backend/app/`: `api` (thin routers) → `services` (business logic) →
  `repositories` (ORM queries) → `models`; `schemas` are the Pydantic API contracts.
- Native Windows, no Docker, no Redis (explicit decision for this phase).
- Public identifiers are UUIDs; internal integer PKs never leave the API.
- All timestamps are UTC (`timestamptz`, connections forced to `timezone=utc`).
- Domains kept separate: telemetry (measurements), events (facts from host logs), alerts
  (Sentra rule findings).

## Data model

- `assets`: one per agent. `public_id`, `agent_id`, `agent_token_hash` (SHA-256), host info,
  `status` (last reported), `first_seen_at`, `last_seen_at`.
- `telemetry_samples`: append-only history. Index `(asset_id, recorded_at)`.
- `alerts`: rule, severity, open/acknowledged/resolved, details (JSONB), occurrences, source event
  (FK, SET NULL on event deletion). Partial unique index = one active (not resolved) alert per
  asset+rule.
- `asset_changes`: differences between consecutive inventories (service/software/account).
- `asset_process_snapshots`: latest process list per asset (one row, replaced; no history).
- `assets` also holds hosts without agent (`monitoring_method` discovered/agentless/agent;
  agent fields null for them) and the network view (MAC, reverse DNS, device type, network
  status, discovery times).
- `asset_ports`: TCP exposure per asset and port (open/closed, first/last seen), updated in
  place; history in `asset_changes` (category exposure/network).
- `discovery_jobs`: one row per discovery run and network; one queued or running job per network (0014: estado `queued`, progreso, latido, cancelación, origen y resultados del job).
- `asset_inventories`: one JSONB snapshot per asset (interfaces, disks, listening/established
  connections, users, processes, services, software, accounts, network); newer snapshots
  replace older only.
- `system_events`: host log events; unique `(asset_id, channel, record_id)` makes resends idempotent. `data` (0018): campos estructurados de la lista permitida del agente.
- `ai_local_models`, `ai_model_benchmarks`, `ai_local_settings` (Fase 4J.2): modelos locales registrados (metadata GGUF, ruta, checksum), resultados de benchmark y fila única con runtime elegido y modelo activo.
- `ai_insights` (Fase 4J): análisis de IA validados con referencias de evidencia resueltas, huella de datos (`data_version`) para caché y stale, versión de prompt, modelo y métricas técnicas; sin prompts, contexto ni claves.
- `incidents` (número por `incident_number_seq`, estado, severidad/prioridad/confianza, responsable, resolución, duplicado/fusión, snapshot de riesgo, `version`), `incident_detections` / `incident_alerts` / `incident_assets` (FK SET NULL + referencia mínima, sin copiar evidencias), `incident_notes` (append-only), `incident_activity` (historial del caso), `incident_feedback` (falsos positivos); `ai_insights.incident_id`. Fase 4K.
- `asset_context` (rol, entorno, owner, departamento, sensibilidad, zona, exposición, justificación de la criticidad, procedencia JSONB, `version`), `asset_tags`, `asset_context_changes` (historial por campo); `incident_assets.context_snapshot` / `resolved_context_snapshot`. Fase 4L.
- `asset_risk` (riesgo actual por activo, contribuciones JSONB y cola `dirty_at`), `risk_snapshots` (historial en cambios materiales), `risk_contributions` (contribuciones por snapshot); `assets.criticality` (low/medium/high/critical, por defecto medium). Fase 4I.
- `detection_rules` (UID, origen, estado admin y de compilación, versión actual, `revision` para concurrencia optimista), `detection_rule_versions` (contenido inmutable por versión, YAML Sigma original), `detection_rule_stats` (contadores por regla), `detection_rule_matches` (coincidencias de reglas con umbral, purgadas con las señales); `detections.rule_source` y `rule_category` (Fase 5A, migración 0025).
- `vulnerability_sources` (procedencia y revisión de cada catálogo importado), `vulnerabilities` (registros; único source + id), `vulnerability_affected` (productos/paquetes/SO con claves normalizadas, índice GIN), `vulnerability_findings` (uno por activo + vulnerabilidad + componente; estado técnico, estado de trabajo, `version`, exposición, prioridad, evidencia), `vulnerability_finding_history`, `asset_vulnerability_state` (cola `dirty_at` y huella por activo), `incident_vulnerabilities`; `ai_insights.vulnerability_finding_id`. Fase 5B, migración 0026.
- `threat_intel_sources` (adapter, confianza, estado, ETag, revisión), `threat_intel_syncs` (historial de sincronizaciones e importaciones), `vulnerability_intel` (KEV/EPSS por fuente y CVE, activo/inactivo, valor EPSS anterior al último cambio material), `threat_indicators` (único fuente + tipo + valor normalizado, red CIDR con índice GiST, `pending_match`), `threat_intel_matches` (uno por indicador + activo + observación + valor; triage con `version`), `threat_intel_changes` (historial de cambios materiales), `threat_intel_cursors` (cursores del matching incremental), `incident_threat_matches`; `vulnerability_findings.intel_cve`, `incident_vulnerabilities.intel_snapshot`/`resolved_intel_snapshot`. Fase 5C, migración 0027.
- `reports` (trabajo, filtros, alcance, resumen, snapshot JSONB con SHA-256, idempotencia, lease, estado) y `report_artifacts` (un fichero por informe: clave de almacenamiento validada, tamaño, SHA-256, `deleted_at`). Fase 5E, migración 0031.
- `sites` (estado, `is_default`, `version`), `site_networks` (CIDR autorizados por site, exclusión de solapamiento dentro del site), `sensors` (hash de credencial y de la pendiente de rotación, estado, versión, capabilities, salud acotada), `sensor_enrollment_tokens` (solo hash, un solo uso, caducidad), `sensor_jobs` (catálogo cerrado, lease, intentos, idempotencia, un job por discovery), `sensor_job_batches` (idempotencia por `batch_id` + SHA-256) y `sensor_observations` (evidencia con procedencia); `assets.site_id`, `discovery_jobs.site_id`/`execution_target`/`sensor_id`, `agent_enrollment_tokens.site_id`. Fase 5F, migración 0032.
- `discovery_observations` (una fila por job + dirección: site, ejecutor, sensor, activo, métodos, MAC, nombres, puertos, RTT, confianza, evidencia y cambios JSONB); `discovery_jobs.profile`; `sensor_observations.rtt_ms`/`forward_dns_match`. Fase 6A, migración 0033.
- `snmp_credential_profiles` (secreto cifrado, `secret_key_id`, `secret_revision`, estado), `network_devices` (equipo registrado: site, dirección de gestión, perfil, sensor, activo, identidad SNMP, clasificación con evidencias, último resultado), `network_device_polls` (historial de consultas, una abierta por equipo), `network_poll_records` (staging de registros SNMP), `network_entities`, `network_interfaces`, `network_neighbors`, `network_vlans`, `network_vlan_ports` y `network_mac_entries` (inventario con `present`, primera/última vez y procedencia). Fase 6B, migración 0034.
- `asset_agent_lineage` (Fase 5C.2, migración 0029): una fila por asociación activo↔agente terminada en una reconciliación (agente, motivo reasignado/reemplazado, activo relacionado, id de reconciliación, actor); sin credenciales. Stale y candidatos a limpieza se derivan de `network_misses` y las fechas existentes.
- `detection_signals` (estado de correlación, se purga tras `DETECTION_SIGNAL_RETENTION_HOURS`), `detections` (índice único parcial = una activa por activo+regla+clave), `detection_evidence` (máx. 100 por detección), `detection_baselines` (línea base de ejecutables por activo). Fase 4H.

## Key rules

- Agent auth: enrollment with a one-time token (`X-Enrollment-Token`, recommended: hash-only,
  15 min, single use, revocable, consumed atomically) or the legacy `AGENT_ENROLLMENT_KEY`
  (`X-Enrollment-Key`); returns a per-agent token once; all other agent calls need
  `Authorization: Bearer` with that token. Re-enrollment rotates the token.
- Enrollment tokens are managed from the dashboard (Agentes page, through `/console`), with
  `python -m app.cli create-enrollment-token` / `list-enrollment-tokens` /
  `revoke-enrollment-token`, or the admin API (`/agent-enrollment-tokens`, header
  `X-Admin-Key` = `ADMIN_API_KEY`; disabled if unset). The browser never gets the admin key.
- Dashboard: todo endpoint del dashboard exige sesión y un permiso (`require_permission`);
  las mutaciones además Origin + `X-CSRF-Token`. `DASHBOARD_ADMIN_ENABLED` y la consola
  local se eliminaron en la Fase 4G; `ADMIN_API_KEY` queda como legacy para scripts.
  Revoking keeps all history; reinstating requires a new one-time
  token (re-enrollment keeps the same asset).
- Status: `unknown` until first contact; `online` while reporting; `offline` when
  `last_seen_at` is older than `HEARTBEAT_TIMEOUT_SECONDS` (computed at read time; server clock).
- Alerts: CPU/RAM need `ALERT_SUSTAINED_SAMPLES` consecutive samples over threshold; disk alerts
  on one sample; offline opened by a 30 s sweeper, resolved on the next contact of any kind.
  Service alerts come from inventory (`ALERT_WATCHED_SERVICES`, disabled services skipped);
  event alerts from newly stored events (`ALERT_CRITICAL_EVENTS`, bursts) and resolve after
  `ALERT_EVENT_QUIET_MINUTES` without firing. No alert on a single CPU/RAM spike.
- `last_seen_at` only moves forward (`GREATEST`), so delayed requests cannot age an asset.

## Endpoints (`/api/v1`)

Agent (token): `POST /agents/register` (one-time token or enrollment key) · `POST /agents/heartbeat` ·
`POST /telemetry` · `POST /inventory` · `POST /events` · `POST /processes`.
Health: `GET /health` (liveness) · `GET /health/ready` (readiness) · `GET /metrics` (Prometheus,
apagado por defecto). Read (dashboard): `GET /dashboard/summary` · `GET /assets` (paginado) · `GET /assets/{id}` ·
`GET /assets/{id}/telemetry` · `GET /assets/{id}/inventory` · `GET /assets/{id}/changes` ·
`GET /assets/{id}/processes` · `GET /alerts` · `GET /alerts/{id}` · `GET /events` ·
`GET /agents` · `GET /assets/{id}/agent` · `GET /detections` · `GET /detections/{id}` ·
`POST /detections/{id}/acknowledge|resolve` (detections:manage) ·
`/detection-rules` (Fase 5A: lista con filtros, `/catalog`, `/{id}`, versiones, diff, export,
`/sigma-source`, `/audit`; `POST /validate`, `/test`, `/sigma/preview` con rules:test;
crear, `PATCH`, enable/disable/retire/unretire, restore, `/test/historical`, `/sigma/import`
con rules:manage) ·
`/vulnerabilities` (Fase 5B: `/overview`, `/findings` con filtros y orden, `/findings/{id}` con
`/history` y `/audit`, `/exposure`, `/catalog`; acciones `acknowledge|mitigating|resolve|incident`
con vulnerabilities:manage y `accept-risk|false-positive|reopen`, `/catalog/preview|import`,
`/evaluate` con vulnerabilities:admin; `GET /assets/{id}/vulnerabilities`) ·
`/threat-intel` (Fase 5C: `/overview`, `/sources` con `/syncs`, `/indicators`, `/matches`, `GET /vulnerabilities/findings/{id}/threat-intel` con threat_intel:read; `acknowledge|dismiss|reopen|incident` de un match con threat_intel:triage; fuentes, `enable|disable|archive|sync`, `/import/preview|import`, `/reevaluate` con threat_intel:manage) ·
`GET /risk/overview` · `GET /risk/assets` · `GET /risk/assets/{id}` (`/history`, `/contributions`);
`PATCH /assets/{id}/criticality` (assets:manage, solo admin) ·
`GET /ai/status` · `GET /ai/insights` · `GET /ai/insights/{id}`; `POST /ai/ask`,
`/ai/assets/{id}/analyze`, `/ai/detections/{id}/analyze`, `/ai/risk/assets/{id}/analyze`,
`/ai/soc/analyze` (ai:use, Fase 4J) · `/ai/local/*` (gestor de modelos locales, Fase 4J.2: lectura con ai:use, cambios con ai:manage; docs/local-model-manager.md).
Console (local dashboard): `GET /console` · `GET|POST /console/enrollment-tokens` ·
`GET /console/enrollment-platforms` · `GET|POST /console/enrollment-packages` · `GET /console/enrollment-packages/{id}` · `POST /console/enrollment-packages/{id}/reissue` (enrolamiento por equipo, docs/agent-enrollment.md) ·
`POST /console/enrollment-tokens/{id}/revoke` · `POST /console/agents/{id}/revoke|reinstate` ·
`POST /console/discovery/jobs` · `POST /console/discovery/jobs/{id}/cancel` (Fase 4D).
Operator CLI (`python -m app.cli`): `list-agents`, `revoke-agent`, `reinstate-agent`,
`ack-alert`, `resolve-alert`, `purge-old-data`, `discovery-scope`, `discover`, `run-detections`,
`run-risk [--all]`; Fase 4M: `production-check`, `migration-status`, `generate-secret`, `backup`,
`verify-backup`, `restore --target-db --confirm`, `integrity-check`.
Read (discovery): `GET /assets/{id}/exposure` · `GET /discovery/scope` · `GET /discovery/schedule` ·
`GET /discovery/jobs` · `GET /discovery/jobs/{id}`. `discover` en la CLI queda como herramienta
administrativa/debug: el uso normal es la página Red (docs/discovery.md).
Sites y sensores (Fase 5F): `/sites` (lectura con monitoring:read, cambios con sites:manage),
`/sensors` (lectura; tokens y acciones con sensors:manage), `POST /assets/{id}/site`,
protocolo del sensor en `/sensor/*` (enroll, heartbeat, jobs/poll, start, results, complete,
credential/rotate); `site_id` opcional en las listas (docs/sites.md, docs/distributed-sensors.md).
Advanced discovery (Fase 6A): `GET /discovery/profiles`, `GET /discovery/observations`;
`POST /console/discovery/jobs` acepta `profile`, `ports` y `limits` (docs/advanced-network-discovery.md).
Infraestructura (Fase 6B): `/network/snmp-profiles` (CRUD, `rotate`, `revoke`), `/network/devices` (CRUD, `archive`, `interfaces`, `neighbors`, `vlans`, `mac-entries`, `polls`), `/network/candidates`, `/network/polls/{id}/cancel`, `/network/mac-locations?mac=` (docs/snmp-network-intelligence.md).
Topología (Fase 6D): `GET /topology/graph`, `/topology/status`, `/topology/links`,
`/topology/links/{id}`, `/topology/nodes/{node_id}` (monitoring:read); `PATCH
/topology/links/{id}/review` y `POST /topology/rebuild` (topology:manage, solo admin). SNMP:
`POST /network/devices/{id}/compatibility-check`, `POST /network/devices/{id}/monitoring/resume`
(docs/topology-engine.md, docs/snmp-network-intelligence.md, docs/compatibility-matrix.md).
Fase 6E: historial `/topology/snapshots`, `/topology/diff` (+ `/export`), `/topology/changes`,
`/topology/history/*` (docs/topology-history.md); `/dhcp/sources`, `/dhcp/leases`,
`/assets/{id}/identity` (+ `/history`) (docs/dhcp-identity.md); `POST /agents/activity`,
`/assets/{id}/process-tree`, `/process-instances/{instance_id}`, `/activity`,
`/telemetry-status`, `/endpoint/metrics` (docs/process-tree.md); `/detection-exclusions`
(docs/behavioral-detection.md); `/investigations/*` (docs/forensic-investigation.md);
`/assets/{id}/isolation*`, `/isolation/sessions` (docs/safe-isolation.md).
Details: `docs/agent-protocol.md`.

## Run

```powershell
.\scripts\setup_windows.ps1      # venvs, deps, .env (random DB password + enrollment key, PG port)
.\scripts\init_database.ps1      # once: role + DBs + migrations (asks postgres password)
.\scripts\start_backend.ps1      # http://127.0.0.1:8000
.\scripts\start_frontend.ps1     # http://localhost:5173
.\scripts\start_agent.ps1        # reports this PC (reads the enrollment key from .env)
```

After pulling new migrations: `cd backend; .venv\Scripts\python.exe -m alembic upgrade head`.

## Tests

```powershell
cd backend; .venv\Scripts\python.exe -m pytest      # uses TEST_DATABASE_URL (sentra_test)
cd agent;   .venv\Scripts\python.exe -m pytest      # includes a real Event Log read on Windows
cd frontend; npm test; npm run typecheck; npm run lint; npm run build
```

## Known issues and limitations

- Enrollment-Fix1 (2026-12-08): la prueba con un enlace simbólico de archivo real se omite explícitamente en Windows si el proceso no tiene SeCreateSymbolicLinkPrivilege (WinError 1314) y queda pendiente de un runner Windows autorizado con esa capacidad; la junction real, las pruebas de tipo y tamaño y las unitarias de detección se ejecutan siempre. Las pruebas con PowerShell real y la corrección de `Test-PackageIntegrity` no se ejecutaron en la nube (sin PowerShell). `read_package` sigue componentes de directorio intermedios que sean enlaces (solo se comprueba el último componente); en Windows la detección de sustitución depende de que `st_ino` no sea 0.
- Enrolamiento por equipo (2026-12-08): sin instalación real ni QA física en Windows, Linux ni macOS (los instaladores se probaron con raíz simulada y la parte PowerShell no se ejecutó en la nube); sin firma de SENTRA sobre el ZIP (los SHA-256 son de integridad, no de autenticidad); macOS sin Developer ID ni notarización; Linux arm64 sin CI; la CA privada se instala en el almacén del sistema (el paquete no lleva CA); hostname coincidente no es attestation. Lista completa en docs/agent-enrollment.md (secciones 11 y 12) y modelo de amenazas en docs/agent-enrollment-threat-model.md.
- Fase 7G: nada probado en equipos, firewalls ni navegadores reales; OPNsense sin lectura de vuelta (bloqueos perimetrales quedan `unknown` hasta comprobarlos); helper opcional registrado a mano y, como OPNsense, solo de laboratorio (no disponible en producción); un reinicio vacía la tabla nft (control `unknown`). Lista completa en docs/fase-7g-known-issues.md.
- Fase 7F: conectores probados solo con fixtures sintéticos; sin API de Wazuh (credenciales: decisión pendiente); en Windows el lector de ficheros puede perder líneas en la rotación; límites del Live SOC por worker; ingesta medida en la nube en unos 270 eventos/s con todos los analizadores. Lista completa en docs/fase-7f-known-issues.md.
- Fase 7D.2: con `RATE_LIMIT_BACKEND=memory` (por defecto fuera de producción) las cuotas de
  ingesta son por proceso; con varios workers solo `database` da un límite global. La
  concurrencia de ingesta es siempre por worker. Los valores por defecto no se han medido aún
  contra la flota real de Jesus. H08 sigue abierto hasta aplicar y verificar el Ruleset de
  `main` en GitHub (docs/github-rulesets.md). `minimatch` va fijado por `overrides` hasta que
  eslint y typescript-eslint acepten la 11.x.
- Fase 7D.1: los agentes 0.6.x por HTTP siguen funcionando con la credencial en claro hasta
  migrarlos (decisión deliberada para no cortar la monitorización; el dashboard lo marca y
  la rotación se entrega al pasar a HTTPS). Un instalador 0.6.x aún puede dar de alta un
  equipo NUEVO por HTTP. `AGENT_SERVER_URL` http no se rechaza en el arranque. Los eventos
  del sistema operativo siguen con `monitoring:read` (no son telemetría 6E). Riesgos y
  matriz completos en docs/fase-7d1-auditoria.md.
- Fase 7C: el asistente solo se ha probado con un servidor OpenAI-compatible simulado
  (`qa/console_assist_fake_llm.py`); la calidad con modelos pequeños es limitada y Sentra
  descarta más respuestas por formato o grounding. Sin streaming. Los selectores no usan
  índices de texto completo (tope de 20 resultados). Las señales de identidad nuevas no
  fusionan nada y la rotación de MAC privada es solo un apoyo débil.
- Fase 6E (detalle en docs/fase-6e-known-issues.md): forense y aislamiento solo probados con
  agentes y helpers simulados; el aislamiento está desactivado por defecto en servidor y
  helper, sin macOS, con helper privilegiado separado (decidido el 2026-10-22); la
  telemetría por sondeo pierde procesos de menos de ~5 s sin Sysmon; sin colector DNS.
- Fase 6D (detalle en docs/fase-6d-known-issues.md): topología sin historial temporal (6E) ni
  retención de `topology_builds` ni purga de enlaces ausentes; reconstrucción manual sin
  enfriamiento (solo admin, serializada por site); informes v2 dibujan como máximo 3 sites y
  la topología del informe ignora `include_archived`; sin validar con hardware real (Archer
  GX90 con un sensor 0.5.1, switches LLDP reales, informe v2 en el visor PDF de Windows).
- SNMP (Fase 6D): un sensor 0.5.0 sigue enviando «snmp error: KeyError» ante un fallo interno
  del colector; el servidor lo muestra como error interno del colector (`collector_error`),
  nunca como diagnóstico del equipo. Actualizar a 0.5.1.

- Fase 6C: sin hardware real. WLAN con MIBs sintéticas (columnas AIRESPACE/UniFi por validar;
  Catalyst 9800 sin cubrir; VLAN de BSS siempre null). Catálogo sin descargas reales de NVD/OSV;
  la precisión depende de lo que informan los agentes (sin UBR en Windows, sin versión de
  distribución en Linux, sin epoch de rpm). `evaluation_state=vulnerabilities_found` también
  aparece con solo findings potenciales. macOS sin validar en un Mac físico (Keychain como
  root, launchd, TCC, formato del Unified Logging, permiso de Localización para Wi-Fi, `.pkg`).

- SNMP (Fase 6B): sin topología ni enlaces inferidos (6D), sin traps ni syslog; CDP solo
  IPv4; sin LLDP-MED, LLDP-V2-MIB ni tablas propietarias; equipos con una FDB por contexto
  SNMPv3 solo informan del contexto por defecto; AES-192/256 «Reeder» no soportado; la VLAN
  de una MAC se asume igual al FDB si el equipo no publica el mapa. Validado con agentes
  simulados y un agente pysnmp real en loopback; pendiente con switches reales. La
  comprobación de la DACL del fichero de claves no resuelve pertenencia a grupos (ante la
  duda, rechaza).
- Fix 1 de 6B: el test del Event Log real exigía solo warning/error/critical, pero desde la 4H
  el agente envía Security 4624 interactivo/RDP/caché como `info` (contrato documentado); el
  test valida ahora ese contrato y hay pruebas deterministas de niveles y cursor. El cierre del
  transporte pysnmp (y del agente SNMP de los tests) drena con tope las tareas del dispatcher,
  los sockets y el ejecutor de getaddrinfo antes de cerrar el bucle.
- Fix 2 de 6B: en Windows el backend comprueba por SID la DACL real del fichero de claves SNMP
  (descriptor abierto), de su directorio y de sus antecesores, rechaza enlaces y junctions y
  falla cerrado (app/core/file_acl.py); `snmp-keygen` y `--add` crean los ficheros con DACL
  protegida desde el primer byte y verifican antes de sustituir; `snmp-rekey` verifica cada
  blob. Nuevo ajuste opcional `SNMP_CREDENTIAL_KEY_READERS`. Sensor: el spool cierra su
  conexión SQLite si el arranque falla y en el apagado aunque falle el último envío; los tests
  cierran runners y spools (la conexión sin cerrar llegaba al GC durante el test de pysnmp).
- Fix 3 de 6B: `UrllibTransport` cierra el `HTTPError` que captura en las respuestas 4xx/5xx
  (es también la respuesta abierta); sin el cierre, Python 3.14+ avisa "Implicitly cleaning
  up" y la suite estricta del sensor fallaba en el test de loopback HTTP.
- Reporting (Fase 5E): horas siempre en UTC; PDF con fuentes estándar WinAnsi (caracteres
  fuera de cp1252 salen como "?"); sin DOCX; los posibles duplicados del informe de ciclo de
  vida reflejan el estado actual (misma lógica de 5C.2), no el de la hora de corte; el
  worker genera de uno en uno por vuelta en un solo proceso; los ficheros de
  REPORT_OUTPUT_DIR no entran en el `backup` de la base de datos. No probado aún en Windows
  real (visor PDF, Excel, ACL de la carpeta).
- Fase 4M: HTTPS mediante Caddy (no integrado en la API). En desarrollo por HTTP en la LAN
  la contraseña y la cookie viajan en claro. Probado en Linux con Caddy real y `tls internal`;
  pendiente en Windows Server real y con un certificado de la CA interna de la empresa.
- Fase 4M: `AI_MAX_CONCURRENT` y los contadores de `/metrics` (HTTP, jobs, pool) son por
  proceso; con N workers el runtime de IA puede recibir N x AI_MAX_CONCURRENT peticiones.
- Fase 4M: la restauración necesita que un administrador de PostgreSQL cree antes la base
  vacía (el rol `sentra` no tiene CREATEDB). `pg_dump`/`pg_restore` deben ser de la versión
  del servidor o más nuevos.
- Reglas personalizadas (Fase 5A): solo los campos que Sentra recoge (sin línea de comandos,
  proceso padre, hashes ni texto de scripts); `process` solo ve ejecutables nuevos por
  snapshot; los eventos Linux (5C.1) aún no llegan a las reglas personalizadas. Sigma es un subconjunto (sin `base64*`, `cidr`, `near`,
  correlaciones ni agregaciones distintas de `count()`). Las estadísticas por regla se
  vuelcan al final de cada lote del motor. Una regla poco selectiva
  baja mucho el rendimiento del motor (cada coincidencia escribe). No probado aún con eventos
  reales del PC de desarrollo.
- Vulnerabilidades (Fase 5B): solo lo que inventarían los agentes (matriz en
  docs/vulnerability-catalog.md). En Linux los paquetes no pasan de `probable` porque el agente
  no informa la versión de la distribución (backports); en Windows el SO solo se confirma si
  el agente informa la revisión UBR. Sin catálogo de ejemplo real (KEV/EPSS de 5C solo enriquecen):
  hay que importar uno. No probado aún con inventario real del PC ni con un catálogo grande
  real.
- Ciclo de vida y eventos Linux (Fase 5C.1): eventos Linux solo probados con un journalctl
  simulado (y uno real sin journal); pendiente journald real con sshd, sudo y auditd, la
  instalación real del .deb 0.2.1 (grupo systemd-journal) y la reconciliación del caso
  Ravenslg con los agentes reales. La identidad de máquina de Windows (MachineGuid) solo está
  probada por tipos (`mypy --platform win32`). Reglas personalizadas/Sigma y la inteligencia
  de amenazas no usan aún los eventos Linux. Reconciliar no copia el historial del activo
  nuevo (queda archivado con él).
- Limpieza y reconciliación (Fase 5C.2): probado solo con fixtures y una instancia QA en la
  nube; pendiente la reconciliación real DESKTOP-03IJGBE ← ravenslg (procedimiento en
  agent-asset-lifecycle.md) y revisar el preview de limpieza con el inventario real antes de
  activar `ASSET_AUTO_CLEANUP`. Reconciliar no re-asigna el historial del activo origen (queda
  archivado con él). El borrado manual de un descubierto exige ahora que sea candidato a
  limpieza (stale y fuera de la ventana de purga). Los activos monitorizados sin agente aún no
  existen (sin colectores agentless): su política es conservadora (solo archivar).
- Threat Intelligence (Fase 5C): no validado aún contra los feeds reales de CISA y FIRST
  (formato vigente, ETag, proxy); solo con ficheros sintéticos y un espejo HTTP local. El
  matching de dominios solo compara con nombres de activos (Sentra no recoge DNS); hashes,
  URLs y emails no se casan. El cursor de eventos avanza por id: un evento confirmado fuera
  de orden puede saltarse en la vuelta incremental. `intel_cve` se rellena al migrar solo
  cuando el id del finding es un CVE (los alias, en la siguiente evaluación).
- Agent runs in the foreground as the current user; no Windows service/installer. The Security
  event channel needs admin rights: as a standard user it is logged once as unreadable and
  skipped (privileges are never changed).
- Agent token in `%LOCALAPPDATA%\Sentra\Agent\identity.json`, DPAPI-encrypted (current user).
  No mTLS yet; API URLs other than loopback should be https (the agent warns).
- Retention is opt-in (`TELEMETRY_RETENTION_DAYS`, `EVENT_RETENTION_DAYS`,
  `CHANGE_RETENTION_DAYS`, `ALERT_RETENTION_DAYS` for resolved alerts; unset keeps everything)
  and deletes rows; there is no downsampling (aggregating old samples) yet.
- Free-text search over all events (no asset filter) scans the table: 0.8 s at 1M events.
  Per-asset search is 40 ms. A trigram index (pg_trgm) would fix it if it becomes a need.
- Alert thresholds are global environment variables, not per asset.
- Motor de detección (Fase 4H): Linux envía un subconjunto del journal desde la Fase 5C.1
  (ver docs/linux-events.md); sin líneas de comando no hay detección de PowerShell codificado;
  no se recogen tareas programadas (4698) ni el canal del firewall. El job evalúa unas 140
  señales/s en el peor caso medido; la búsqueda de texto en detecciones recorre la tabla
  (380 ms con 52 000). Pendiente validar en Windows real la consulta de 4624, los campos de
  Defender y los `EventData`. Desplegar el servidor antes que los agentes 4H.
- Risk Engine (Fase 4I): la exposición solo cuenta puertos sensibles vistos por discovery (sin
  datos de vulnerabilidades); Linux tiene como mucho confianza parcial (no envía eventos); la
  criticidad es manual (todo `medium` hasta que un admin la cambie); la primera evaluación
  tras desplegar no alerta. Pesos calibrados con escenarios sintéticos: revisar con datos
  reales. Primera evaluación de 1000 activos en ~9 s (docs/risk-engine.md).
- AI Security Insights (Fase 4J): rate limit y concurrencia en memoria por proceso; la
  redacción del texto libre es por valores conocidos y patrones (IPv4, rutas); Ask reconoce
  activos por nombre exacto; los insights no tienen retención automática; la calidad del texto
  depende del modelo (la validación garantiza formato y referencias, no el acierto). No
  probado todavía con un modelo real en el PC de desarrollo (solo FakeAIProvider y servidor
  HTTP local de pruebas).
- Gestor de modelos locales (Fase 4J.2): las cifras de memoria son estimaciones (el overhead
  real depende del runtime y del backend de GPU); VRAM de AMD/Intel en Windows sale del
  registro y puede faltar; el pico de memoria del benchmark es del sistema, no del proceso;
  Sentra no arranca llama-server ni vLLM (cambiar de modelo ahí exige reiniciarlos con `-m`);
  hardware, snapshot del runtime y cola de benchmark son en memoria por proceso. No probado
  aún con runtimes reales en el PC de desarrollo (solo servidores falsos en loopback).
- Incidentes (Fase 4K): sin SLA/MTTR, playbooks ni respuesta automática (decisión); el
  feedback de falsos positivos solo se guarda; la búsqueda de texto usa `ILIKE` sobre el
  título (67-86 ms con 10 000 casos; pg_trgm si crece); una detección puede adjuntarse a mano
  a dos casos activos (la promoción lo impide); sondeo cada 15 s, sin tiempo real.
- Asset Context (Fase 4L): sin edición masiva; owner y departamento son texto libre (sin
  directorio); el dashboard aún pide la lista completa de activos (~1,5 s con 10 000; la API
  ya pagina con `limit`/`offset` en 20-30 ms); los pesos de contexto son iniciales.
- Discovery: la cola del dashboard es en memoria por proceso (un job a la vez por worker);
  la configuración sigue en variables de entorno. No OUI vendor database; `GET /assets` is not paginated (about 850 KB and 120 ms
  with 1000 assets); agentless collectors are contracts only (no credential store yet).
- Local PostgreSQL listens on 5433 on the dev PC (setup detects it).

## Decisions

- Enrolamiento por equipo (2026-12-08, pedido por Jesus; amplía el paquete del 2026-12-03, nunca aplicado): reutiliza el token de un solo uso de la Fase 4A (solo hash, `FOR UPDATE`, 401 único) y la separación alta/recuperación de 7D.1; plataforma, arquitectura (por familia), hostname y nombre obligatorios; vigencia fija de 15 minutos sin prórroga (`PACKAGE_TTL` y CHECK en la base); solo lo emite una sesión del panel con `enrollment:manage` y deja de valer si su emisor deja de estar autorizado; la API `X-Admin-Key` no lo ofrece; con `AGENT_SERVER_URL` la URL del paquete está fijada (obligatorio en producción); un paquete exige HTTPS o loopback al enrolar; el servidor no guarda el ZIP ni existe descarga posterior; la reemisión crea un token nuevo y revoca el pendiente, nunca reactiva; un enrolamiento consumido no se reemite (se recupera con 7D.1); el instalador del ZIP sale solo de una carpeta local verificada con su `.sha256` (sin descargas por URL); formato `clave=valor` ASCII para PowerShell 5.1 y bash 3.2. Windows ARM64 no disponible, Linux arm64 sin verificar. Las decisiones de 7G (SentraNetControl opcional, doble aprobación, OPNsense y helper solo laboratorio con `PHYSICAL_QA_PASSED = False`) no se tocan.
- Fase 7F: las integraciones SIEM son opcionales y nunca núcleo; el backend no abre puertos de recepción; el hunting es un filtro tipado sin lenguaje de consulta; la correlación solo añade enlaces (una coincidencia de tiempo nunca enlaza); el nombre de host nunca es identidad; Wazuh solo por fichero hasta decidir el almacenamiento de credenciales; el Live SOC usa SSE sobre PostgreSQL sin Redis.
- Fase 6C: navegación configurable solo en el cliente (preferencias en `localStorage`, nunca
  datos sensibles); el menú filtra por permiso pero la autorización sigue en el backend. WLAN
  sin clasificación «rogue» ni efecto de configuraciones inseguras en el riesgo (pendiente de
  decisión). Catálogo: descarga por red y auto-sync opt-in, ninguna URL desde la UI, la UI deja
  ver el estado del catálogo a cualquier lector y reserva importar/sincronizar a
  `vulnerabilities:admin`. macOS: el daemon exige un Python que solo root pueda modificar
  (el de python.org se acepta solo endurecido o con `--allow-admin-writable-python`);
  `.pkg` sin firmar ni notarizar (requiere Apple Developer Program, de pago).

- Fase 6B: el servidor nunca habla SNMP ni envía OIDs; el sensor tiene el único catálogo y
  no contiene operaciones de escritura. pysnmp 7 (BSD-2, Python puro) como extra opcional del
  sensor, en vez de net-snmp por subprocess (credenciales en argumentos del proceso) o
  easysnmp (sin wheels Windows). Secretos con AES-256-GCM y fichero de claves en vez de DPAPI
  para que una copia de la base se pueda restaurar en otra máquina y varios workers compartan
  la clave. La interpretación (tipo de puerto, VLAN de una MAC, clasificación) solo en el
  servidor, con la evidencia en bruto guardada aparte.
- Fase 6A: un perfil es un conjunto cerrado de valores sobre el mismo motor, no otro
  scanner. El sensor revalida los límites con topes propios (un servidor anterior sin topes
  = rechazo). La evidencia se guarda aparte (`discovery_observations`) para no cambiar la
  semántica de activos, puertos y alertas del discovery básico. Bloqueo fijo discovery →
  job de sensor en complete/results/cancel (antes, cancel y complete simultáneos podían
  bloquearse mutuamente y devolver 503).

- Fase 5F: un site es una ubicación, no un tenant (RBAC global). Sensor por polling HTTPS
  saliente (sin WebSocket, MQTT, Kafka ni Redis) para funcionar tras NAT. El servidor crea
  los jobs y aplica los resultados con la misma lógica del discovery local; el sensor solo
  aporta observaciones. Discovery local solo en el site por defecto. Lotes que faltan al
  cerrar un job: se aplica como parcial en lugar de rechazar el cierre (el spool del sensor
  descarta envíos rechazados y bloquear el cierre dejaría el job colgado).
- Fase 5E: PDF con un escritor propio (stdlib) en lugar de ReportLab o HTML→PDF con un
  navegador: sin dependencias nuevas, determinista y sin superficie de JavaScript/URLs.
  Informes generados por un job en segundo plano con trabajos persistentes, no en la
  petición HTTP. Snapshot en la base de datos y fichero en disco fuera del repo.
- Offline computed on read (+ sweeper for alerts) instead of a status-writing scheduler.
- Token hashes with SHA-256 (tokens are 256-bit random; slow hashes add no security here).
- Agent buffers up to 120 samples (memory + `telemetry_buffer.json`); backoff interval → 300 s with jitter.
- Agent token at rest: DPAPI current-user scope via ctypes (no pywin32). Revocation via operator CLI (`python -m app.cli`) or the dashboard (rol admin).
- Descubrimiento desde la web (Fase 4D): jobs en cola ejecutados por un runner en segundo
  plano en el proceso de la API (uno a la vez), progreso y cancelación a través de la base
  de datos (funciona con varios workers), latido para detectar jobs huérfanos. Iniciar y
  cancelar requieren `discovery:run` (Fase 4G); sin worker ni cola externa (Redis).
- Identificación de dispositivos (Fase 4E, docs/discovery.md): motor puro con evidencias y
  confianza low/medium/high, recalculado con cada dato nuevo; el agente es autoritativo; el
  OUI es un fichero local del IEEE (sin API externa) y la NIC no se confunde con el
  fabricante del dispositivo. Migración 0015.
- Autenticación (Fase 4G): sesiones de servidor (token aleatorio, solo el hash en la base de
  datos) en vez de JWT, para poder revocarlas; Argon2id para contraseñas; política por
  longitud sin reglas de composición; permisos en una tabla central, no comprobaciones de
  rol; los usuarios se desactivan, no se borran; siempre queda al menos un admin activo.
- Detección (Fase 4H): reglas en código y textos por plantilla (sin IA ni APIs externas);
  la petición del agente solo escribe señales en un SAVEPOINT y un job evalúa las reglas,
  cada una aislada en su SAVEPOINT; Detección = conclusión, Alerta = notificación (solo
  severidad ≥ umbral); `GET /detection-rules` legible por cualquier rol (lo usa el filtro de
  la UI); el agente envía solo campos de una lista permitida y nunca el texto de scripts.
- Riesgo (Fase 4I): cálculo puro y determinista (`app/risk/calculator.py`) separado de la
  persistencia (`engine.py`), de la explicación (`explain.py`) y de la API; pesos en
  `app/risk/config.py` con `FORMULA_VERSION` en cada cálculo; cola en `asset_risk.dirty_at`
  con `FOR UPDATE SKIP LOCKED` y un savepoint por activo, sin Redis ni Celery; reconocida no
  es mitigada; criticidad como modificador multiplicativo acotado que nunca crea riesgo.
- IA (Fase 4J): interpretación, nunca decisión; el modelo no define severidad ni riesgo, no
  consulta la base de datos, no tiene herramientas ni ejecuta acciones. Un único protocolo
  (chat OpenAI-compatible) por stdlib en vez de SDKs por proveedor; local/externo por URL sin
  resolver DNS; insights persistidos (auditables, caché tras reinicios, stale por huella) en
  vez de caché en memoria; `ai:use` separado de `monitoring:read` para poder retirarlo por rol.
- Gestor de modelos locales (Fase 4J.2): runtime (`LocalAIRuntime`) separado del proveedor
  de análisis (`AIProvider`), reutilizando su cliente y su política de destinos; Sentra nunca
  lanza procesos del runtime; recomendación determinista sin LLM, la medición del benchmark
  pesa más que la estimación; sin descargas (solo diseño documentado); quitar registro nunca
  borra el fichero; el modelo activo sustituye a `AI_MODEL` solo con destino local.
- Incidentes (Fase 4K): relaciones por referencia (FK SET NULL + mínimo copiado) en vez de
  copiar evidencias; numeración por secuencia de PostgreSQL; concurrencia optimista con
  `version` y `SELECT … FOR UPDATE` (notas y adjuntos no cambian la versión); la fusión copia
  relaciones y el caso principal ve notas/actividad/insights de los absorbidos por CTE
  recursiva; duplicado es solo una referencia; la IA nunca cambia el caso.
- Asset Context (Fase 4L): tablas asociadas a `assets` en vez de columnas o una tabla de
  dispositivos; el rol inferido se calcula al leer y nunca se guarda (no puede pisar al
  admin); edición solo admin porque varios campos alimentan el riesgo; el contexto multiplica
  la evidencia con tope y nunca suma puntos fijos; owner/departamento siempre seudonimizados
  hacia proveedores de IA no locales.
- Reglas personalizadas (Fase 5A): formato declarativo propio (nunca código, SQL ni
  plantillas) y Sigma traducido a ese formato en vez de ejecutarlo; las reglas son objetos
  del mismo motor 4H; la base de datos es la fuente de verdad (huella por lote, sin Redis);
  una regla que falla no se desactiva sola; métricas por origen, nunca por regla; las
  importaciones Sigma entran en borrador y las no soportadas no se pueden activar.
- Vulnerabilidades (Fase 5B): catálogo local importado por un admin (offline-first, sin
  descargas); solo coincidencias exactas declaradas en el catálogo (sin fuzzy matching); un
  puerto abierto nunca es evidencia; el estado técnico y el de trabajo van separados; las
  potenciales nunca cuentan como confirmadas ni alertan; los incidentes se crean a mano; la
  vulnerabilidad entra en el riesgo 4I como señal agrupada con la exposición de su puerto.
- Threat Intelligence (Fase 5C): la inteligencia es contexto externo, nunca prueba de
  compromiso (vocabulario fijado y vigilado por un test); offline-first con red apagada por
  defecto y URLs solo en la configuración del servidor; procedencia por dato y conflictos
  visibles en vez de elegir una fuente; solo coincidencia exacta; una importación local no
  desactiva lo ausente; TI-001 solo por política; incidentes siempre manuales; EPSS sin
  historial diario (solo cambios materiales).
- Agent uses stdlib + psutil + built-in `wevtutil.exe` (no pywin32).
- Inventory as JSONB snapshot; normalize a section when SQL queries over it are needed.
- Retention opt-in and per data type (`services/retention_service.py`): batches of 5000 rows,
  each committed on its own, found through existing indexes. Only resolved alerts are
  purged. Every foreign key has an index (enforced by a test): without
  `ix_alerts_source_event` a 5000-event batch took 51 s with 100k alerts, 0.3 s with it. An asset silent for longer than the telemetry retention loses its last sample, so
  the dashboard shows its metrics as "—". On-demand: `python -m app.cli purge-old-data`.

## Recommended next phase

Fase 7G implementada sobre `5620bb9` (7F): migraciones 0060-0063, siguiente libre 0064; servidor y frontend 0.10.0, agente 0.8.0, sensor 0.9.0 sin cambios; sin dependencias nuevas; 13 ajustes opcionales fijados en conftest. Todo probado solo con simulación. Pendiente: QA física en Windows y Linux de laboratorio y con OPNsense (docs/fase-7g-windows-qa.md, docs/fase-7g-linux-qa.md). Decisiones de Jesus (2026-12-03, aplicadas en 7G-Fix1, restricciones de seguridad): `sentra-netcontrol` opcional y nunca instalado ni activado por el instalador (Windows no lo registra; el `.deb` deja la unidad en `/opt/sentra-agent/share/`); dos administradores distintos del solicitante para riesgo alto o crítico (`NETWORK_RESPONSE_HIGH_RISK_APPROVALS` 2 o 3, mínimo 2 en código); helper y OPNsense solo de laboratorio: con `ENVIRONMENT=production` no están disponibles hasta superar la QA física (`PHYSICAL_QA_PASSED`).

7G-Fix2 (2026-12-05, sobre 7G + 7G-Fix1, solo pruebas): `test_cli_writes_keys_without_printing_them` comprobaba el modo POSIX también en Windows, donde `st_mode` no refleja la DACL (0o100666 siempre); ahora en Windows verifica la DACL real del fichero exportado con `file_acl` (ubicación, descriptor abierto, sin herencia ni principales ajenos) y hay cobertura negativa portable. `test_stream_limits_per_user` y `test_revoked_session_ends_the_stream` usaban TestClient, que con Starlette 1.7 y httpx2 2.13 entrega el stream solo cuando termina; ahora usan un Uvicorn temporal en 127.0.0.1 (puerto 0, sin lifespan, misma app y misma base de QA). Sin cambios de producción, migraciones, versiones ni dependencias; `PHYSICAL_QA_PASSED` sigue en `False`. Lección: una prueba que necesite un stream SSE abierto mientras pasa otra cosa no puede usar TestClient.

Enrolamiento por equipo (2026-12-08, pendiente de 7G, sobre `92c2bb3` = 7G + 7G-Fix1 + 7G-Fix2; no es 7H): migración 0064, siguiente libre 0065; servidor, frontend y agente sin cambio de versión; sin dependencias nuevas; ajuste opcional nuevo `AGENT_ARTIFACTS_DIR` (fijado en conftest junto con `AGENT_SERVER_URL` y `ENROLLMENT_TOKEN_TTL_MINUTES`). Recupera el paquete del 2026-12-03 (nunca aplicado) y corrige un bloque de `install-sentra-agent.ps1` que esa variante dejaba dentro de `Install-IsolationHelper`. QA automatizada en la nube (unitaria e integración); sin instalación real ni QA física. Fix1 y Fix2 intactos: SentraNetControl no se instala ni activa, doble aprobación, `PHYSICAL_QA_PASSED = False`, pruebas NTFS y SSE sin cambios.

Enrollment-Fix1 (2026-12-08, sobre el enrolamiento por equipo): causas raíz y correcciones en el `README.md` del ZIP. (1) `test_links_and_huge_files_are_refused` se divide: unitarias portables de detección de enlaces y reparse points, tipo, tamaño y sustitución con archivos reales, e integración con enlace simbólico real (omitida solo ante WinError 1314) y junction real en Windows. (2) Las pruebas PowerShell capturan bytes y usan un contrato de resultado en ASCII estricto (`agent/tests/powershell_io.py`): antes Python 3.15 decodificaba como UTF-8 la salida CP850 de la consola ("dañado", byte 0xA4). Defectos reales corregidos: `read_package` (FIFO o dispositivo leídos sin límite, junctions aceptadas, carrera entre comprobación y apertura) y `Test-PackageIntegrity` (`..\` y `C:` en MANIFEST.sha256). Sin migración (0064 intacta, siguiente libre 0065), sin cambio de versiones ni dependencias.

Fase 7F implementada sobre main `4cf8950` (7E): migraciones 0057-0059, siguiente libre 0060; servidor, frontend y sensor 0.9.0, agente 0.7.1. Pendiente: QA en Windows y con Suricata, Zeek, Wazuh y Syslog reales (docs/fase-7f-windows-qa.md), decisión sobre la API de Wazuh. Lo que sigue (anterior a 7F):

Fase 7D.2 implementada sobre Dev `5ad952c` + 7D.1 (migración 0052, siguiente libre 0053;
servidor, frontend y agente 0.7.1; sensor 0.7.0 sin cambios; once ajustes opcionales
`AGENT_QUOTA_*`/`INGEST_*` fijados en conftest; sin dependencias de ejecución nuevas). Corrige
H06 (cuotas por identidad con cubos de tokens atómicos en PostgreSQL, clase `control` aparte
para que el heartbeat no se limite por datos, concurrencia por worker, 429 antes de escribir,
estado de limitación en `GET /agents` y métricas), H07 (`npm audit` 0/0 con `minimatch` 11.0.5,
`pip-audit` limpio) y deja H08 implementado en CI (acciones por SHA, `supply-chain`,
`repo-hygiene`, mypy win32, migraciones) con la guía docs/github-rulesets.md para aplicar el
Ruleset a mano. Purgas de retención auditadas (`retention_purge`) y
`python -m app.cli capacity-report [--exact]` de solo lectura. Pendiente en Windows: QA
integral conjunta 7D.1 + 7D.2 (qa/windows/), carga con varios agentes, Ruleset verificado.
Siguiente: retomar el roadmap funcional; trabajo posterior de seguridad en docs/fase-7d2.md.

Fase 7D.1 implementada sobre main `265f63f` = Dev `5ad952c` (migración 0051, siguiente libre
0052; servidor, frontend y agente 0.7.0; sensor 0.7.0 sin cambios; sin dependencias nuevas;
ajustes opcionales `AGENT_ENROLLMENT_KEY_EXPIRES_AT` y `AGENT_RECOVERY_TOKEN_TTL_MINUTES`
fijados en conftest). Corrige H01-H05 del informe de seguridad del 2026-11-05:

- H01: un token ordinario o la clave legacy solo dan de alta `agent_id` nuevos (403
  `agent_recovery_required`); rotación con la credencial vigente
  (`POST /agents/credentials/rotate`, pendiente hasta su primer uso); recuperación con una
  autorización de admin de un solo uso ligada al activo (dashboard o
  `python -m app.cli authorize-agent-recovery`). Ver docs/fase-7d1-recovery.md.
- H02/H03: política central `app/core/evidence_policy.py` (allowlist; sin `telemetry:read`
  solo campos operativos de lo que es de endpoint), aplicada a detecciones, incidentes,
  alertas, búsqueda, herramientas, IA e informes, con los permisos actuales del lector y
  permisos de contenido guardados en cada copia.
- H04/H05: agente 0.7.0 solo HTTPS (http solo a loopback), sin redirecciones, respuesta
  acotada en bytes y plazo; instaladores que se niegan antes de parar el servicio; el
  servidor marca a los agentes 0.6.x por HTTP sin cortarlos (docs/agent-https-migration.md).

Pendiente en hardware real: suites en Windows, Caddy con CA interna y agentes reales,
actualización 0.6.2 → 0.7.0 en los tres sistemas, recuperación en un equipo reinstalado.
`AGENT_SERVER_URL` del `.env` de Jesus debe pasar a `https://`. Siguiente: Fase 7D.2
(docs/fase-7d2-plan.md: cuotas por agente, minimatch, guía de protección de ramas, CI con
acciones por SHA, escaneo de dependencias y secretos, SBOM).

7C-Fix2 implementado sobre 7C + 7C-Security-Fix1 (servidor y frontend 0.6.2, sin migraciones:
siguiente libre 0051). `AI_REASONING_EFFORT` (vacío = no se envía), motivos de
`ai_invalid_response` en respuesta, auditoría y log, sin reintentar respuestas cortadas
(docs/fase-7c-fix2.md). Pendiente: probar con el llama.cpp real de Jesus y comprobar con
`qa/diagnose_service_detections.sql` si las PER-001 de instancias por usuario vienen del 7045
(hueco documentado, sin corregir).

7C-Security-Fix1 implementado sobre el árbol 7C (servidor y frontend 0.6.1, sin migraciones:
siguiente libre 0051). Política de privacidad estricta del asistente de la consola decidida
por Jesus el 2026-10-29: solo loopback, `AI_CONSOLE_ASSIST_ENABLED=false` por defecto,
`POST /ai/console/context` + huella obligatoria en `POST /ai/console/assist`, secretos fuera
y nada marcado por defecto, `tools:execute`, auditoría `ai_console_*`
(docs/fase-7c-security-fix1.md).

Fase 7C implementada sobre Dev `8319d57` (servidor y frontend 0.6.0, agente y sensor sin
cambios, sin migraciones: la siguiente libre sigue siendo 0051; sin dependencias nuevas;
cuatro ajustes opcionales de IA fijados en conftest). Resumen en docs/fase-7c.md:

- 7C.1 compatibilidad con modelos open-weight: razonamiento `<think>` descartado, JSON con
  prosa o en bloque, `AI_SYSTEM_PROMPT_MODE=user_prefix`, `AI_MAX_PROMPT_CHARS`, origen del
  modelo en `/ai/status`; sin Internet ni fallback (docs/open-weight-model.md).
- 7C.2 asistente de la consola (`POST /ai/console/assist`): resumen, riesgo, hipótesis y
  borrador sobre resultados de herramientas que el usuario ya ve, con grounding y separación
  visible entre sugerencia del modelo y datos de Sentra; nunca ejecuta nada.
- 7C.3 selectores contextuales (`GET /lookup/{kind}`, `EntityPicker`) en consola, informes,
  tareas de caso, excepciones y reconciliación; ambigüedad siempre como opciones
  (docs/contextual-selectors.md).
- 7C.4 consola en tres columnas y panel con indicadores, actividad de 24 h y activo de mayor
  riesgo con sus factores, sobre datos reales.
- 7C.5 informes plantilla v3 con panel de gráficas circulares (PDF y HTML); v1/v2 iguales byte
  a byte (docs/reporting.md).
- 7C.6 nombres de producto nuevos (Huawei, Samsung, tabletas, TV, bases, IoT) y señales
  `same_dhcp_client_id` y `private_mac_rotation`, sin fusión automática.

Validar en el PC: suites en Windows, asistente con un modelo real (llama.cpp u Ollama),
revisión visual de consola, panel e informes, identidad con dispositivos reales de la LAN.

Fase 7B-Fix1 implementada sobre la 7B final (servidor y frontend 0.5.0, agente 0.6.2, sensor
sin cambios, migración 0050, sin dependencias ni ajustes nuevos): servicios por usuario
clasificados con evidencia verificable, CORR-002 v5 causal y revisión explícita de las v4,
riesgo v7 (familia SCR-001, clases de riesgo, puertos vistos solo desde el propio equipo),
identidad con modelo, nombre asignado y datos que faltan, cobertura de la topología y enlaces
Wi-Fi por BSSID, hipótesis de duplicados y consola con contexto (docs/fase-7b-fix1.md).
Validar en el PC: docs/fase-7b-fix1-windows-qa.md. Siguiente migración libre: 0051.

Fase 7B implementada (servidor y frontend 0.5.0, agente 0.6.1, sensor sin cambios, migraciones
0048-0049, sin dependencias nuevas; un ajuste nuevo, `MAINTENANCE_AUTO_RECOGNITION`, activo por
defecto). Qué contiene y dónde está:

- 7B.0 auditoría del riesgo 99 de ravenslg con causa raíz, `python -m app.cli audit-7b` (solo
  lectura) y `scripts/collect_7b_evidence.ps1` (docs/fase-7b-auditoria.md).
- 7B.1 operaciones de mantenimiento autorizadas (permiso `maintenance:manage`), veredictos
  `verified_benign` / `suspicious_unverified` / `insufficient_evidence` / `confirmed_malicious`,
  PER-001 v2, CORR-002 v4, fórmula de riesgo v6 (docs/detection-attribution.md,
  docs/risk-attribution.md). Política de autorización: aprobación humana inicial y después
  reconocimiento automático solo de detecciones nuevas cuya evidencia casa exactamente; las
  históricas solo con vista previa y aplicar; si la evidencia deja de casar, la detección se
  reabre; NET-001 nunca se cierra por atribución.
- 7B.2 identidad por niveles con procedencia, MAC privadas, candidatos sin fusión automática,
  comparación de registros, asociación manual auditada (`identity:manage`), ficha de cliente
  Wi-Fi (docs/device-identity-wifi.md).
- 7B.3 Red → Dispositivos con columnas esenciales, selector de columnas, vista compacta,
  filtros persistentes, orden por riesgo en el servidor y panel lateral.
- 7B.4 Analyst Console en Seguridad → Consola (docs/analyst-console.md).

Validar en el PC: guía docs/fase-7b-windows-qa.md. Siguiente migración libre: 0050.

Fase 7A implementada (servidor y frontend 0.4.0, agente 0.6.0, sensor 0.7.0, migraciones
0044-0047). Qué contiene y dónde está documentado:

- 7A.1-7A.3 Analyst Tool Engine: registro cerrado de herramientas tipadas con permisos,
  alcance, riesgo, límites, auditoría y vista previa obligatoria antes de cualquier acción
  (docs/analyst-tool-engine.md). Sustituye a `app/response/tools.py`.
- 7A.4 inteligencia de dispositivos sin agente ni SNMP: servicios mDNS, huellas HTTP y TLS
  (sin desactivar la validación TLS en ningún sitio), clases cámara IP, DVR/NVR y dispositivo de
  red, tipo manual que nada pisa, sensor 0.7.0 (docs/device-intelligence.md).
- 7A.5 hub Red con pestañas; DHCP y Topología ya no tienen entrada propia en el menú y sus
  rutas redirigen.
- 7A.6 responsable al crear un caso (también desde el riesgo de un activo), tareas delegables y
  solicitudes de control de red con aprobación de admin; Sentra no aplica ningún control
  (docs/case-operations.md).
- 7A.7 `GET /dashboard/security-overview` y gráficas con datos reales; postura global con
  fórmula, población, pesos y datos ausentes documentados (docs/security-dashboard.md).
- 7A.8 contexto de PowerShell (agente 0.6.0), SCR-001 v2, CORR-002 v3, NET-001 v2 y
  excepciones exactas con caducidad (docs/powershell-detections.md).

Validar en el PC: aplicar el parche y las migraciones, actualizar agente y sensor, repetir la
instalación del agente y comprobar qué palabras marca PowerShell en el 4104, crear las
excepciones de ruta + hash y de API en 8000 si procede, revisar las gráficas con datos reales
y las huellas HTTP/TLS de cámaras, NAS y routers del laboratorio. Siguiente migración libre:
0048.

Fase 6E implementada (servidor y frontend 0.3.0, agente 0.5.0, sensor 0.6.0, migraciones
0039-0043): aplicar el parche y las migraciones, actualizar agentes y sensores, importar o leer
los leases DHCP del Archer GX90 (docs/dhcp-identity.md), revisar el árbol de procesos y las
detecciones BEH-* en un equipo real, abrir una investigación y descargar su paquete, y probar
el aislamiento solo en un equipo de laboratorio tras decidir el modelo de privilegios
(docs/safe-isolation.md). Pasos en docs/fase-6e-architecture.md y HANDOFF de la entrega.
Siguiente migración libre: 0044.

Fase 6D implementada (servidor y frontend 0.2.0, sensor 0.5.1, agente sin cambios): aplicar la
migración 0038; abrir Topología y pulsar «Reconstruir» en cada site; revisar enlaces y nodos;
actualizar el sensor del site del Archer GX90 a 0.5.1 y lanzar «Verificar compatibilidad»
(el diagnóstico debe ser `no_response`, `auth_failed` o `compatible`, nunca KeyError);
generar informes v2 (PDF y HTML) y comprobar gráficas, acentos y topología; revisar el riesgo
de ravenslg con la nueva trazabilidad (pasos en docs/fase-6d-architecture.md). Siguiente: 6E
historial temporal de topología.

Corrección 6C (identidad, etiquetas y servicios) implementada: aplicar la migración 0037,
lanzar un discovery y comprobar el caso de 192.168.50.78 (IoT probable, sin nombre inventado),
ponerle la etiqueta «Alexa Sala» como admin y revisar tabla, detalle, búsqueda e informe;
actualizar un sensor a 0.5.0 y comprobar `network.discovery.names`; abrir un servicio web
desde Red y copiar un destino SSH (pasos en docs/asset-identity-labels.md). Siguiente: 6D
Topología.

Fase 6C implementada: aplicar las migraciones 0035 y 0036, revisar la consola en los tres
estilos de navegación, probar un sensor 0.4.0 contra una controladora o AP real con
`snmp.wlan`, importar un fichero real de NVD y de OSV (o activar la sincronización), y validar
el agente macOS en un Mac arm64 y uno Intel (sección «Validación pendiente en un Mac físico» de docs/agent-macos-installation.md).
Siguiente: 6D Topología.

Fase 6B (SNMP, LLDP, CDP y switches) implementada: aplicar la migración 0034, crear el
fichero de claves (`snmp-keygen`), instalar un sensor 0.3.0 con el extra `snmp` en el site
del switch, crear un perfil SNMPv3 y registrar el switch; consultar y revisar identidad,
clasificación, interfaces, vecinos LLDP/CDP, VLANs y MACs; provocar un `auth_failed`, rotar
y revocar (QA manual completo en docs/snmp-network-intelligence.md). Siguiente: 6C Wi-Fi o
6D Topología.

Fase 6A (Advanced Network Discovery) implementada: aplicar la migración 0033, actualizar un
sensor a 0.2.0 y comprobar que declara `network.discovery.advanced`; lanzar `quick`,
`standard` y `deep` sobre una red de laboratorio autorizada desde el servidor y desde el
sensor, revisar la evidencia, cancelar uno a mitad y comprobar que no concluye nada
negativo; comprobar como analyst que no puede ajustar límites (pasos en el HANDOFF).
Siguiente: 6B SNMP/LLDP/CDP.

Fase 5F (multi-site y sensores distribuidos) implementada: aplicar la migración 0032 y
comprobar que todo queda en el site `Local`; crear Site A y Site B con la misma red, enrolar
un sensor en cada uno (Linux y Windows), lanzar un discovery en A y comprobar que el sensor
de B no lo recibe; cortar la red del sensor durante un scan y comprobar que entrega lo
pendiente al volver sin duplicados; revocar un sensor y ver el rechazo; filtrar Dashboard e
Informes por site (pasos completos en el HANDOFF de la fase).

Siguientes fases: 6A Advanced Network Discovery, 6B SNMP/LLDP/CDP, 6C Wi-Fi, 6D Topología,
6E detección de cambios e historial de topología. Después: 7A Analyst Tool Engine, 7B Analyst
Console, 7C capa de modelo open-weight autoalojado (implementada el 2026-10-29).

Fase 5E (Reporting y evidencias) completada. Comprobaciones en Windows si siguen pendientes: fijar
`REPORT_OUTPUT_DIR` fuera del repo (por ejemplo `D:\SentraData\reports`), generar cada tipo
en PDF y HTML con datos reales, abrir los PDF en el visor de Windows y en Edge, abrir un CSV
en Excel, verificar un paquete de evidencia (manifest y SHA-256) y revisar la auditoría.

Fase 5D (Response Engine y Playbooks) entregada: aplicar la migración 0030, actualizar un
agente Windows y uno Linux a 0.3.0 y comprobar en Response que declaran capacidades; lanzar
`collect_inventory` y el playbook "Investigar endpoint" sobre un activo real; parar el agente
y comprobar `blocked (agent_offline)`; como admin abrir un incidente desde una detección real
y repetir sin duplicarlo; revisar la auditoría.

Fase 5C.2 (limpieza de activos y reconciliación segura) entregada: aplicar la migración 0029,
abrir Administración → Ciclo de vida y revisar el preview con los activos reales (sin
ejecutar), hacer la reconciliación real DESKTOP-03IJGBE ← ravenslg siguiendo el
procedimiento de agent-asset-lifecycle.md (preview, confirmar evidencia, comprobar heartbeat
y auditoría) y dejar `ASSET_AUTO_CLEANUP=false` hasta validar varios ciclos de discovery.
Después: 5D (respuesta automatizada con humano en el bucle).

Fase 5C.1 (ciclo de vida de activos y eventos Linux) entregada: instalar el .deb 0.2.1 en
un Linux real (comprobar el grupo systemd-journal y la cobertura en Events), provocar fallos
SSH y un sudo para ver LIN-AUTH-001/002, reconciliar Ravenslg (agente 0.1.0 revocado con el
0.2.x nuevo) y archivar/borrar algún activo descubierto de prueba.

Fase 5C (Threat Intelligence) entregada: importar los ficheros reales de KEV y EPSS por la
CLI (o activar la sincronización con Internet o un espejo), revisar los findings con KEV/EPSS
y la prioridad, importar unos IOCs de prueba y comprobar los matches con inicios de sesión y
conexiones reales del PC, y medir con `qa/perf_threat_intel.py` en el hardware del servidor.

Fase 5B (vulnerabilidades y exposición) entregada: importar un catálogo pequeño con
productos reales del PC (ver docs/vulnerability-catalog.md), revisar los findings, sus
estados técnicos y la prioridad con inventario real Windows y Linux, y medir con
`qa/perf_vulnerabilities.py` en el hardware del servidor.

Fase 5A (reglas personalizadas y Sigma) entregada: escribir y probar reglas con eventos
reales del PC (prueba histórica antes de activar), importar unas pocas reglas Sigma de
`windows/builtin/security` y revisar cuáles quedan soportadas.

Fase 4M (producción y servidor central) entregada: desplegar en un servidor de prueba con
Caddy y la CA interna, ejecutar `production-check`, programar copias y hacer una restauración
de prueba; validar la CSP con el dashboard real y los agentes Windows/Linux por HTTPS.

Fase 4L (Asset Context) entregada. Antes de la siguiente fase, probar 4K/4L con datos
reales en el PC (contexto de servidores reales, flujo detección → incidente → cierre con
varios operadores) y la 4J/4J.2 con un runtime y modelo local reales; revisar los pesos del
riesgo y del contexto con datos reales.

1. Validación física de la Fase 4F (servicio Windows) y de la 4M en Windows Server.
2. Per-asset alert thresholds.
4. Downsampling for old telemetry (retention exists, opt-in); journald events on Linux
   (systemd services and dpkg/rpm packages are collected already).
