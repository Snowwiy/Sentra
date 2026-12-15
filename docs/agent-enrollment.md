# Enrolamiento seguro e individualizado de agentes

Estado: implementado y con QA automatizada (unitaria e integración) en la nube. **Sin QA de
instalación real ni QA física** en Windows, Linux ni macOS: ver «QA pendiente». Esta entrega
completa el enrolamiento por equipo pendiente de la Fase 7G; no es la Fase 7H.

Modelo de amenazas detallado: [agent-enrollment-threat-model.md](agent-enrollment-threat-model.md).

## 1. Qué es

Un administrador con `enrollment:manage` genera desde el panel (Agentes -> Enrolamientos por
equipo) un **paquete individualizado** para UN equipo: un ZIP
`SENTRA-Agent-<Plataforma>-<HOST>-<arch>.zip` con una credencial temporal de un solo uso que
solo vale para esa plataforma, esa arquitectura y ese hostname, durante 15 minutos desde que
se genera. El instalador oficial lo usa para enrolar el equipo; el agente recibe entonces su
**propia identidad** (agent_id y token individual) y la credencial temporal muere.

No es un mecanismo nuevo: reutiliza el token de enrolamiento de un solo uso de la Fase 4A
(`agent_enrollment_tokens`, solo hash, consumo atómico), la separación alta / recuperación /
rotación de la Fase 7D.1 (H01) y el transporte HTTPS de la 7D.1 (H04). El enrolamiento de
sensores distribuidos (Fase 5F) no cambia.

## 2. Arquitectura

```
Panel (React)                Backend (FastAPI)                         Equipo
-------------                -----------------                         ------
Nuevo enrolamiento  --POST /console/enrollment-packages (sesión+CSRF+enrollment:manage)-->
                             valida plataforma/arquitectura (app/core/agent_platforms.py)
                             valida servidor autorizado (AGENT_SERVER_URL)
                             emite token (256 bits) -> guarda SHA-256, 15 min, 1 uso
                             construye el ZIP en memoria (enrollment_package_service.py)
                             audita enrollment_created + enrollment_package_delivered
            <--- ZIP (única copia del token; Cache-Control: no-store) ---
saveBlob (sin estado)                                                   descomprime
                                                                        instalador oficial
                                                                        lee el .conf, valida
                                                                        plataforma, arch,
                                                                        hostname, caducidad,
                                                                        URL https
                             <--- POST /agents/register (X-Enrollment-Token, HTTPS) ---
                             lock FOR UPDATE + mismas comprobaciones
                             crea activo + identidad + consume (una transacción)
                             audita enrollment_consumed + agent_enrolled
                             --- agent_token propio (una vez) --->     guarda credencial
                                                                        protegida, borra .conf
```

Piezas:

| Capa | Archivo | Responsabilidad |
| --- | --- | --- |
| Backend | `app/core/agent_platforms.py` | Matriz real de plataformas/arquitecturas y familias de arquitectura |
| Backend | `app/services/enrollment_token_service.py` | Emisión, consumo atómico, rechazo auditado, caducidad, detalle |
| Backend | `app/services/enrollment_package_service.py` | ZIP en memoria, manifiesto, SHA256SUMS, instalador oficial verificado |
| Backend | `app/api/v1/routes/console.py` | Rutas de panel (sesión, CSRF, `enrollment:manage`) |
| Backend | `app/services/background.py` | Job `enrollment-expiry` (registro de caducidad, cada minuto) |
| BD | migración `0064` | Columnas, CHECK y índice parcial en `agent_enrollment_tokens` |
| Agente | `sentra_agent/enrollment_package.py`, `winsetup.py` | Lectura estricta del `.conf` (Windows) |
| Instaladores | `packaging/windows/install-sentra-agent.ps1`, `packaging/linux/install-sentra-agent.sh`, `packaging/macos/install-sentra-agent.sh` | `-EnrollmentPackage` / `--enrollment-package` |
| Frontend | `components/agents/EnrollmentsPanel.tsx` | Crear, listar, contador, detalle con eventos, revocar, generar nuevo |

## 3. Ciclo de vida del token

| Estado | Cuándo | ¿Enrola? |
| --- | --- | --- |
| `active` (pendiente) | Recién emitido, sin usar, sin revocar, antes de `expires_at` | Sí, solo el equipo autorizado |
| `consumed` | `use_count = max_uses (1)` en la transacción del alta | No, nunca más |
| `expired` | `now >= expires_at` (15 min desde la emisión) | No; no hay prórroga |
| `revoked` | Un administrador lo revocó o se generó uno nuevo | No |

El estado se **deriva** de las columnas (`revoked_at`, `use_count`, `expires_at`): no hay un
campo de estado que pueda quedar incoherente. Los intentos fallidos no son un estado: quedan
como eventos `enrollment_rejected` con motivo normalizado. Una instalación fallida después del
consumo no devuelve el token a `active`: el equipo ya tiene identidad y lo que necesita es una
recuperación (sección 8).

Propiedades:

- Generación: `secrets.token_urlsafe(32)` con prefijo `sentra_et_` (256 bits).
- Almacenamiento: solo SHA-256 (`token_hash`, único). No existe endpoint que devuelva el token.
- Vigencia: 15 minutos **fijos** desde la emisión (`PACKAGE_TTL`); la API rechaza `ttl_minutes`
  y la base lo refuerza (`expires_at <= created_at + 15 min`).
- Un solo uso: `max_uses = 1` (CHECK) y `use_count <= max_uses` (CHECK para todos los tokens).
- Consumo atómico: `SELECT ... FOR UPDATE` sobre la fila del token en la misma transacción que
  crea el activo; dos instalaciones simultáneas con el mismo token registran un único agente.
- Vinculación: plataforma, arquitectura (por familia: `x64`/`amd64`/`x86_64` o `arm64`/`aarch64`),
  hostname (sin distinguir mayúsculas), site y administrador emisor.
- Fallo seguro: arquitectura desconocida = incompatible; cualquier rechazo responde el mismo
  `401 Invalid enrollment token`, salvo transporte inseguro (`403 https_required`).
- Fuerza bruta: 256 bits de entropía y límite por IP de `/agents/register`
  (`AGENT_REGISTER_MAX_PER_MINUTE`).
- El token de enrolamiento **no autentica** ninguna otra llamada: heartbeat, telemetría y el resto
  usan el token individual del agente.

## 4. Endpoints

Todos exigen sesión del panel, CSRF en las mutaciones y `enrollment:manage`. La API legacy
`X-Admin-Key` no emite paquetes (esa clave no identifica a una persona).

| Método | Ruta | Respuesta |
| --- | --- | --- |
| GET | `/api/v1/console/enrollment-platforms` | Matriz de compatibilidad, TTL y si el servidor fija la URL |
| POST | `/api/v1/console/enrollment-packages` | `201 application/zip` (única copia del token). Cabeceras `X-Sentra-SHA256`, `X-Sentra-Enrollment-Id`, `X-Sentra-Expires-At` |
| GET | `/api/v1/console/enrollment-packages` | Últimos 100 enrolamientos por equipo (sin token) |
| GET | `/api/v1/console/enrollment-packages/{id}` | Metadatos y eventos de auditoría (sin token) |
| POST | `/api/v1/console/enrollment-packages/{id}/reissue` | Nuevo ZIP con el mismo alcance; revoca el anterior si seguía pendiente; 409 `enrollment_already_consumed` si ya se usó |
| POST | `/api/v1/console/enrollment-tokens/{id}/revoke` | Revoca un enrolamiento pendiente (409 si ya se consumió) |

Cuerpo de creación (`EnrollmentPackageCreate`, campos extra prohibidos):

```json
{
  "display_name": "Portátil de Ana",
  "platform": "windows",
  "architecture": "x64",
  "hostname": "PC01",
  "server_url": "https://sentra.empresa.lan",
  "site_id": "…",
  "label": "finanzas",
  "note": "Planta 2"
}
```

Errores propios: `422 enrollment_target_unsupported` (combinación sin agente real),
`422 enrollment_server_url_not_allowed` (URL distinta de `AGENT_SERVER_URL`, o producción sin
ella), `409 enrollment_already_consumed`, `404` (id desconocido o que no es un paquete).

## 5. Contenido del paquete

```
SENTRA-Agent-Windows-PC01-x64/
├── LEEME.txt                       instrucciones, compatibilidad y avisos
├── manifest.json                   alcance, caducidad, SHA-256 de cada archivo (sin token)
├── SHA256SUMS                      mismos hashes, formato sha256sum -c
├── sentra-enrollment-PC01.conf     clave=valor con server_url y token (permisos 0600)
└── installer/sentra-agent-<v>-windows-x86_64.zip   solo si AGENT_ARTIFACTS_DIR lo tiene
```

- El `.conf` es la única credencial. No contiene claves del servidor, contraseñas, claves del
  SOAR ni tokens de otros equipos.
- El instalador es **el mismo binario para todos los equipos**: no se recompila nada.
- `AGENT_ARTIFACTS_DIR` (opcional, ruta absoluta del servidor) contiene los artefactos tal
  como los deja el build con su `.sha256`. El servidor solo acepta archivos regulares con el
  nombre exacto del build, sin seguir enlaces ni recorrer subcarpetas, y descarta el artefacto si
  su hash no coincide. El servidor **nunca descarga** binarios de una URL.
- **Un SHA-256 sin firma no es autenticidad**: detecta daños o cambios accidentales. Quien pueda
  modificar el ZIP puede recalcular los hashes. La autenticidad depende de la cadena de firma del
  build (Authenticode de la PSF en el runtime de Windows; en macOS el `.pkg` sale sin firmar).
  No hay firma de SENTRA sobre el paquete: requisito pendiente (sección 11).
- El ZIP es una credencial sensible durante sus 15 minutos: no se envía por canales públicos.

## 6. Instalación

Comunes: el instalador valida formato, plataforma, arquitectura, hostname, caducidad y URL
`https://` **antes de tocar nada**; el token nunca va en la línea de comandos; el `.conf` se
borra al enrolar o si el servidor lo rechaza (si el servidor no responde se conserva para
reintentar). Ningún instalador modifica el firewall, Defender, UAC, Gatekeeper ni SIP, ni
instala o activa el helper de control de red.

### Windows (x64)

```powershell
# PowerShell como administrador, en la carpeta del ZIP descomprimido
Get-FileHash -Algorithm SHA256 .\installer\*.zip     # comparar con SHA256SUMS
Expand-Archive .\installer\sentra-agent-*-windows-x86_64.zip -DestinationPath .
cd .\sentra-agent-*-windows-x86_64
powershell -NoProfile -ExecutionPolicy Bypass -File .\install-sentra-agent.ps1 -EnrollmentPackage ..\sentra-enrollment-PC01.conf
```

El token pasa del `.conf` a `C:\ProgramData\Sentra\Agent\state\` (ACL: SYSTEM, Administradores y
la cuenta del servicio) por `winsetup stage-package`, que lee el archivo una sola vez. El
servicio enrola, cifra su token individual con DPAPI y borra el token temporal. Windows ARM64 no
está disponible (no hay runtime ni rueda psutil para ARM64 en el build).

### Linux (amd64; arm64 sin verificar)

```bash
sha256sum -c SHA256SUMS
tar xzf installer/sentra-agent-*-linux-x86_64.tar.gz && cd sentra-agent-*-linux-x86_64
sudo ./install-sentra-agent.sh --enrollment-package ../sentra-enrollment-SERVER01.conf
# Debian/Ubuntu con el .deb:  sudo sentra-agent-setup --enrollment-package ./sentra-enrollment-SERVER01.conf
```

Usuario de servicio `sentra-agent`, credencial con permisos POSIX `0600`, unidad systemd
`sentra-agent.service`. El `.deb` sigue sin registrar `sentra-netcontrol.service` (la plantilla
queda en `/opt/sentra-agent/share/`, decisión 1 de 7G). Arch/CachyOS: el tar.gz es el formato
aplicable (Python 3.12+ y systemd), pero sin QA; no hay paquete Arch ni RPM.

### macOS (Apple Silicon e Intel)

```bash
shasum -a 256 -c SHA256SUMS
tar xzf installer/sentra-agent-*-macos-arm64.tar.gz
sudo ./sentra-agent-*-macos-arm64/install-sentra-agent.sh --enrollment-package ./sentra-enrollment-MAC01.conf
```

launchd (`com.sentra.agent`), credencial en el Keychain del sistema. La arquitectura se mide en
el Mac (no en el proceso: bajo Rosetta 2 `uname -m` dice `x86_64`). El `.pkg` y el tar.gz **no
están firmados con Developer ID ni notarizados**: Gatekeeper puede bloquearlos y no se debe
desactivar. No se pide Full Disk Access; los permisos TCC que el agente pueda necesitar están
en docs/agent-macos-installation.md.

## 7. Modelo de confianza de la identidad

- La identidad del endpoint es su `agent_id` + token individual emitidos al enrolar, guardados
  con DPAPI (Windows), `0600` (Linux) o Keychain (macOS). Es independiente del token temporal.
- **Un hostname coincidente no prueba la identidad física del equipo.** Hostname, plataforma y
  arquitectura reducen errores de asignación, pero no son attestation de hardware. Quien robe el
  ZIP y renombre otro equipo con ese hostname dentro de los 15 minutos puede enrolarlo: se mitiga
  con vida corta, un solo uso, entrega por canal privado, auditoría y revocación inmediata.
- No se usa fingerprinting de hardware. El `machine_id_hash` existente (5C.1, HMAC del
  machine-id) sigue sirviendo para detectar duplicados, no para autorizar.
- Un `agent_id` ya registrado nunca se reasigna con un paquete: responde `403
  agent_recovery_required` **sin consumir** el token.

## 8. Revocación, recuperación y reinstalación

| Situación | Qué hacer | Mecanismo |
| --- | --- | --- |
| Paquete pendiente comprometido o innecesario | Revocar el enrolamiento | `POST /console/enrollment-tokens/{id}/revoke` |
| Paquete caducado, revocado o perdido | Generar uno nuevo | `.../reissue` (nunca reactiva el anterior) |
| Instalación fallida antes de enrolar | Reintentar con el mismo `.conf` si no caducó | El token no se consumió |
| Instalación fallida después de enrolar | Recuperación autorizada del activo | `POST /console/agents/{id}/recovery-tokens` (7D.1) |
| Reinstalación conservando el estado del agente | Recuperación autorizada | Un paquete nuevo responde `agent_recovery_required` |
| Reinstalación desde cero (estado borrado) | Paquete nuevo: crea una identidad NUEVA | El activo anterior queda como posible duplicado |
| Equipo perdido o robado | Revocar el **agente** | `POST /console/agents/{id}/revoke` (conserva historia) |
| Rotación de credenciales | Rotación del agente | `POST /console/agents/{id}/rotate-credential` (7D.1) |
| Desinstalación | `uninstall-sentra-agent.*` y revocar el agente | El historial, incidentes y linaje se conservan |

Revocar un enrolamiento pendiente y revocar un agente registrado son operaciones distintas.
Revocar un agente no borra evidencias, incidentes, auditoría ni linaje.

## 9. Auditoría

Todos los eventos usan `target_type = enrollment_token` y `target_id = <id público>`; nunca
contienen el token ni parte de él (la auditoría además descarta cualquier clave con «token»).

| Acción | Resultado | Detalles |
| --- | --- | --- |
| `enrollment_created` | success / failure | alcance, sitio, etiqueta, `reissued_from`, error si falla |
| `enrollment_package_delivered` | success | nombre, SHA-256 y tamaño del ZIP, instalador y su SHA-256 |
| `enrollment_rejected` | denied | `reason` normalizado: `expired`, `consumed`, `revoked`, `platform_mismatch`, `architecture_mismatch`, `hostname_mismatch`, `issuer_not_authorized`, `site_not_active`, `insecure_transport`, `agent_recovery_required`; lo que el host dijo de sí mismo; IP |
| `enrollment_consumed` | success | activo y `agent_id` creados |
| `enrollment_expired` | success | registrado una vez por el job `enrollment-expiry` |
| `enrollment_token_revoked` | success | `reason: reissued` si lo revocó una reemisión |
| `enrollment_reissued` | success | estado previo |
| `agent_enrolled` | success | ahora incluye `enrollment_id` y `enrollment_kind` |

Los tokens desconocidos o malformados solo se registran en el log (no identifican ningún
enrolamiento y auditarlos permitiría llenar la tabla); los frena el límite por IP. El correlation
ID de cada petición va en el log estructurado (`request_id`).

## 10. RBAC

`enrollment:manage` (hoy solo el rol `admin`) es el único permiso que crea, descarga, lista,
revoca o reemite enrolamientos y consulta sus eventos. Analistas y viewers reciben 403 en todas
las rutas aunque fuercen la petición; el panel además oculta la sección. Recuperación, rotación y
revocación de agentes siguen exigiendo `agents:manage`. SENTRA no tiene hoy ámbitos de site por
usuario: un administrador con el permiso gestiona todos los sites activos; el site se valida
(existente y activo) al emitir y al enrolar. El paquete queda ligado a su emisor: si se desactiva
o pierde el permiso antes de que el equipo enrole, el token deja de valer.

## 11. Limitaciones y requisitos pendientes

- Sin firma de SENTRA sobre el ZIP ni el manifiesto: los hashes son de integridad. Requiere una
  cadena de firma (Authenticode/Developer ID/firma de paquetes) que hoy no existe.
- macOS: sin firma Developer ID ni notarización (requiere cuenta de Apple Developer y
  credenciales que el proyecto no tiene).
- Windows: el instalador no está firmado con Authenticode de SENTRA (solo el runtime de la PSF).
- Linux arm64 solo tiene build: sin CI ni QA. Sin paquetes RPM ni Arch.
- CA privada: el paquete no incluye CA. Se debe instalar la CA en el almacén del sistema del
  equipo antes de instalar (mecanismo explícito y confiable); `ca_bundle` en `agent.toml` sigue
  disponible después. No se acepta ningún certificado inválido ni se degrada a HTTP.
- La caducidad local depende del reloj del equipo; manda la del servidor.
- El ZIP se genera en memoria: con `AGENT_ARTIFACTS_DIR` el tamaño de la respuesta es el del
  instalador (decenas de MiB por petición).
- `X-Sentra-Expires-At` no lo lee el panel; el contador del aviso usa la hora local más 15 min.

## 12. QA pendiente (no ejecutada)

Ver la lista completa en el `TEST_RESULTS.md` de la entrega. Resumen:

1. Windows 11 x64 real: instalación con paquete válido, de otro equipo, de otra arquitectura,
   caducado, revocado y consumido; ACL de `state\`; servicio que no arranca hasta enrolar;
   reinstalación con estado conservado (`agent_recovery_required`).
2. Debian/Ubuntu amd64 real (tar.gz y .deb) y una máquina arm64; Arch/CachyOS con tar.gz.
3. macOS Apple Silicon e Intel reales; Gatekeeper con el `.pkg` sin firmar; Rosetta 2.
4. Navegadores reales: descarga del ZIP, que no quede en caché ni en el historial de descargas
   compartido.

## 13. Procedimiento operativo seguro

1. Comprobar `AGENT_SERVER_URL=https://…` (obligatorio en producción) y, si se quiere el
   instalador dentro del ZIP, `AGENT_ARTIFACTS_DIR` con los artefactos del build y su `.sha256`.
2. Estar delante del equipo (o coordinado con quien lo esté) antes de generar: la vigencia
   empieza al generar.
3. Generar, copiar el ZIP por un canal privado, verificar `SHA256SUMS` e instalar.
4. Confirmar en el detalle que aparece `enrollment_consumed` y el enlace al activo.
5. Si algo falla: revisar el motivo normalizado en los eventos; revocar y generar otro.

## 14. Troubleshooting

| Síntoma | Causa probable |
| --- | --- |
| `this enrollment package is for host 'X', but this host is 'Y'` | Hostname distinto: generar otro con el nombre exacto de `hostname` |
| `is for x64, but this host is ARM64` | Arquitectura distinta |
| `expired at …` | Pasaron 15 minutos desde la generación: generar otro |
| `401 Invalid enrollment token` | Ver el motivo en los eventos del enrolamiento |
| `403 https_required` | El equipo llegó por HTTP fuera de loopback |
| `403 agent_recovery_required` | El equipo conserva un `agent_id`: autorizar una recuperación |
| `422 enrollment_server_url_not_allowed` | URL distinta de `AGENT_SERVER_URL`, o producción sin ella |
| El ZIP no trae `installer/` | `AGENT_ARTIFACTS_DIR` sin definir, sin el artefacto o con `.sha256` que no coincide (ver log) |
