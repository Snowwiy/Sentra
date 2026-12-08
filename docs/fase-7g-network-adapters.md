# Fase 7G.4: adaptadores perimetrales

Permiten que un control `perimeter_block_ip` aprobado añada UNA dirección a una tabla/alias
que un administrador preparó en el firewall perimetral de un site, y que la quite al
revertir o al caducar. Sentra nunca crea, modifica ni borra reglas ni alias.

> Estado: OPNsense **experimental**, probado solo con un servidor TLS local y un adaptador
> falso. Ningún firewall real ha recibido una petición de Sentra. pfSense y DNS:
> `unsupported` (sin contrato oficial verificado en 7G; solo plan manual).
>
> Decisión de Jesus (2026-12-03): OPNsense queda limitado a laboratorio. Con
> `ENVIRONMENT=production` el ejecutor no está disponible (`lab_only`), un adaptador no se
> puede habilitar y lo que estuviera en cola termina `failed` sin llegar al firewall. Se
> levanta solo tras completar las pruebas de seguridad, conectividad, aplicación,
> verificación y reversión (`PHYSICAL_QA_PASSED` en `app/netresponse/executors.py`).

## Interfaz cerrada

`app/netresponse/adapters/__init__.py`: un adaptador solo sabe `test()`, `add(address)`,
`remove(address)` y `contains(address)` (True, False o None = no se puede saber). No hay
métodos, rutas ni cuerpos HTTP elegidos por un usuario o un playbook.

| Tipo | Soporte | Lectura de vuelta |
|---|---|---|
| `opnsense` | experimental | no (formato de lista no confirmado) |
| `pfsense` | unsupported | |
| `dns` | unsupported | |

### OPNsense

- `POST /api/firewall/alias_util/add/{alias}` `{"address": ip}` → `{"status": "done" |
  "failed" | "not_an_address"}`. `done` = aceptado; `failed` y `not_an_address` = rechazado
  (el control pasa a `failed`); cualquier otra respuesta = `unknown`.
- `POST /api/firewall/alias_util/delete/{alias}` siempre responde `done`, exista o no la
  dirección: no prueba nada.
- La prueba de conexión hace `GET /api/firewall/alias_util/list/{alias}` y solo exige un 200
  con JSON (no interpreta el contenido).
- Autenticación Basic con clave y secreto de API de un usuario de OPNsense con permisos
  mínimos sobre alias.

Consecuencia honesta: sin lectura de vuelta, un bloqueo aplicado queda **`unknown`** con
`result.outcome = applied_unverified` ("el firewall lo aceptó, compruébalo"), nunca
`applied`. Al revertir queda `unknown` con `revert_unverified`, y una persona con
`network_controls:execute` lo cierra con `POST /controls/{id}/manual-report`
(`outcome = removed`, nota obligatoria) tras comprobarlo en el firewall.

## Seguridad del destino (anti-SSRF)

- Solo `https`, sin credenciales, query ni fragmento en la URL.
- `NETWORK_ADAPTER_ALLOWED_HOSTS` (vacío = ningún adaptador): nombres exactos o
  direcciones/redes. Se comprueba al guardar y en cada conexión.
- Nunca loopback, enlace local (incluye `169.254.169.254`), multicast ni no especificada,
  aunque una red de la allowlist las cubra. Un nombre se resuelve una vez, todas sus IPs se
  validan, se conecta a la IP validada y se comprueba la IP real del socket.
- TLS estricto siempre (TLS 1.2+, certificado y nombre). Con `ca_pem` se valida contra la CA
  propia del firewall. No existe ninguna opción para desactivar la verificación.
- Las redirecciones no se siguen (`redirect_refused`). Respuesta máxima 1 MB. Tiempo máximo
  `NETWORK_ADAPTER_TIMEOUT_SECONDS` (10). Sin proxy del entorno.
- Los errores llevan códigos estables (`tls_error`, `auth_failed`, `host_not_allowed`,
  `timeout`...) y nunca la URL completa, la credencial ni el cuerpo de la respuesta.

## Credenciales

- Cifradas en el acto con AES-256-GCM y la clave externa `NETWORK_ADAPTER_KEY_FILE` (formato
  y comprobaciones de permisos de `SNMP_CREDENTIAL_KEY_FILE`, fichero distinto). El AAD liga
  el blob a ese adaptador y ese site: copiarlo a otro no descifra.
- `python -m app.cli network-adapter-keygen [--file] [--kid] [--add]` y
  `python -m app.cli network-adapter-rekey` (rotación: añadir clave, re-cifrar, retirar la
  vieja solo cuando informe 0 ilegibles).
- La API devuelve `has_credential`, `credential_key_id` y `credential_set_at`; nunca el
  valor. La auditoría registra el hecho y si fue rotación, nunca el valor.
- Cambiar la credencial deja el adaptador `untested`: no se usa hasta otra prueba correcta.

## Ciclo de un adaptador (admin, `network_adapters:manage`)

1. `POST /network-response/adapters` (site, tipo, nombre, URL, alias, CA opcional): nace
   deshabilitado y `untested`.
2. `PUT /adapters/{id}/credential`.
3. `POST /adapters/{id}/test`: prueba real de solo lectura → `healthy` o `error` + código.
4. `POST /adapters/{id}/enable`: exige credencial, `healthy`, destino permitido y clave
   disponible. Un site tiene como mucho un adaptador habilitado.
5. `POST /adapters/{id}/disable` no toca el firewall: lo añadido sigue hasta revertirlo.

Cambiar URL, alias o CA con controles vivos que usan el adaptador → 409
`network_adapter_in_use`; sin controles vivos, el cambio lo deshabilita y lo deja sin probar.

## Ejecución

- El adaptador del site forma parte de la huella material: si cambia entre la aprobación y
  el despacho, el despacho responde 409 y hay que volver a aprobar.
- Despachar deja el control en `queued`. La llamada al firewall la hace el barrido
  `response-engine`, nunca la petición del usuario. `applying` se guarda antes de llamar.
- Recuperación: `applying` con más de 5 minutos (el servidor se detuvo durante la llamada) →
  `unknown` (`interrupted`).
- Caducidad: `applied` o `unknown` sin reversión pedida con `active_until` vencido →
  `reverting` (`expiring`) y se pide quitar la dirección.
- Errores: credencial rechazada, TLS, destino no permitido, redirección o 4xx → `failed`
  (no se aplicó nada). Tiempo agotado, conexión cortada o respuesta inesperada → `unknown`.
- `dry_run`: prueba conexión y credencial reales, nunca llama a `add` → `simulated`.
- Solo se quita la dirección exacta del control, de la tabla propia de Sentra.

## Limitaciones

- Sin lectura de vuelta en OPNsense: ningún control perimetral llega a `applied` por sí solo.
- Si alguien quita la dirección a mano en el firewall, Sentra no lo detecta.
- Un adaptador por site; no hay alta masiva de direcciones.
- Requiere probar en laboratorio antes de cualquier uso real (`fase-7g-linux-qa.md`).
