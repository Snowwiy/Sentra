# Fase 7G.3: contención de red en el equipo (helper sentra-netcontrol)

Bloquea una dirección IP concreta (opcionalmente protocolo y puerto, entrada o salida) en un
equipo con agente, siempre tras la aprobación de 7G.2 y con caducidad. No es el aislamiento
de 6E.7: el helper de aislamiento (`sentra-isolation`) no se ha tocado y sigue siendo el
único que puede aislar el equipo entero.

> Estado: implementado y probado con simulaciones (comandos de firewall capturados, helper
> en directorios temporales, agente y servidor de prueba). **No se ha aplicado ninguna regla
> en un Windows ni en un Linux reales.** La QA física está en `fase-7g-windows-qa.md` y
> `fase-7g-linux-qa.md`.

## Piezas

```
Servidor (control approved)
   |  POST /controls/{id}/dispatch  -> revalidación 7G.2
   v
EndpointAgentHandler (app/netresponse/endpoint.py)
   |  sobre firmado (HMAC-SHA256, clave derivada para ESE agente)
   v
Response Engine: acción netcontrol_apply / netcontrol_revert (cola de comandos 5D)
   |  heartbeat -> poll -> comando tipado {envelope, signature}
   v
Agente (sin privilegios): reenvía tal cual al directorio de intercambio
   v
Helper sentra-netcontrol (SYSTEM / root): verifica firma, caducidad, anti-replay,
protección y política local; aplica, LEE DE VUELTA y responde
```

- `netcontrol_apply` y `netcontrol_revert` están en el catálogo de Response con riesgo alto y
  permiso `network_controls:execute`, pero su comprobación previa (`check_netcontrol_origin`)
  exige que la ejecución venga de un control 7G del mismo activo. Ejecutarlas sueltas desde
  `POST /response/executions` se bloquea (`network_control_required`).
- El agente no interpreta nada: solo acepta exactamente `{envelope, signature}` y lo pasa al
  helper. Si el agente estuviera comprometido no podría fabricar órdenes, porque no tiene la
  clave del equipo.

## Firma y anti-replay

- Clave maestra en `NETWORK_RESPONSE_SIGNING_KEY_FILE` (fuera de la base de datos, mismo
  formato y mismas comprobaciones de permisos que el fichero de claves SNMP).
  `python -m app.cli netcontrol-keygen [--file ruta] [--kid id] [--add]`.
- Clave por equipo = HMAC-SHA256(maestra, `sentra-netcontrol-v1:` + agent_id). Se genera con
  `python -m app.cli netcontrol-agent-key --agent-id <uuid> --out <fichero>` (permisos
  privados, nunca se imprime) y se copia al equipo en la ruta `key_file` de
  `netcontrol.toml`, legible solo por SYSTEM/root. Una clave robada de un equipo no firma
  para otro. Tras una rotación (`--add`) hay que reemitir los ficheros de los equipos.
- El sobre lleva solo valores normalizados del catálogo: versión, operación (`block` o
  `unblock`), `rule_id` (= id del control), agente, activo, tipo, dirección, protocolo,
  puerto, sentido, caducidad del bloqueo, `issued_at`, `not_after`, `nonce` de 128 bits,
  `dry_run` y `kid`. Nunca texto libre, rutas, comandos ni nombres de regla.
- El helper rechaza: firma inválida, `kid` desconocido, otro `agent_id`, `issued_at` en el
  futuro (más de 5 min de desfase), `not_after` vencido, validez mayor de 2 h y `nonce` ya
  visto (los guarda en su estado hasta su `not_after`; una reentrega del mismo sobre recibe
  la misma respuesta, no se aplica dos veces).
- Sin clave usable en el servidor no se envía nada: el control pasa a `failed` con
  `signing_unavailable` (fallo cerrado).

## Política local del equipo

`netcontrol.toml` (Windows `%ProgramData%\Sentra\NetControl\netcontrol.toml`, Linux
`/etc/sentra-agent/netcontrol.toml`). Plantilla: `agent/packaging/linux/netcontrol.toml.example`.

| Clave | Por defecto | Uso |
|---|---|---|
| `enabled` | `false` | sin activarlo, el helper responde `helper_disabled` y no toca nada |
| `max_minutes` | 240 | duración máxima aceptada |
| `max_rules` | 32 | reglas propias vivas a la vez |
| `allow_inbound` | `true` | permite bloqueos de entrada |
| `protected` | `[]` | redes que nunca se bloquean, además de las calculadas |
| `agent_config`, `key_file`, `agent_id` | | servidor Sentra (protegido), claves del equipo, agente aceptado |

Direcciones protegidas siempre: loopback, enlace local, multicast, broadcast, no
especificadas, el servidor Sentra (de `api_url`), DNS, DHCP y la puerta de enlace del equipo.
El servidor ya las rechaza al pedir el control (7G.1); el helper repite la comprobación con lo
que ve en el propio equipo.

## Cómo se aplica

- **Windows**: reglas propias de Windows Defender Firewall `SentraNC-<rule_id>-out` / `-in`
  en el grupo `Sentra Network Control`, más una tarea programada de respaldo
  `\Sentra\SentraNC-<rule_id>` que borra la regla a su caducidad aunque el helper no esté
  activo. Se exige el firewall activo en los perfiles; nunca se modifican reglas ajenas ni
  los perfiles.
- **Linux**: tabla propia `inet sentra_netcontrol` (prioridad filter - 4) con conjuntos con
  `timeout` (`out4`, `out6`, `in4`, `in6` y sus variantes con protocolo y puerto). La propia
  nftables retira el elemento al caducar. Nunca se tocan otras tablas.
- **macOS**: no hay helper. Solo modo `manual` (plan y registro de quien lo aplica fuera).

Tras aplicar, el helper lee la regla de vuelta. Solo con lectura positiva responde
`applied` + `verified = true` y el servidor mueve el control a `applied`.

## Resultados y estados

| El equipo responde | Estado del control |
|---|---|
| `applied` y verificado, mismo `rule_id` y `nonce` | `applying -> verifying -> applied` |
| `simulated` a un dry_run | `simulated` |
| cualquier "aplicado" a un dry_run | `unknown` (`dry_run_mismatch`) y alerta |
| rechazo limpio (firma, caducidad, protegida, política, helper desactivado...) | `failed` |
| aplicado sin verificación, error a mitad, `helper_timeout`, datos de otra orden | `unknown` y alerta `network_control_state` |
| reversión `removed` / `absent` | `reverted` |
| reversión fallida | `revert_failed` y alerta |

Un resultado repetido o tardío no reabre un control terminado (queda en el historial).

## Conciliación y barrido

- Cada heartbeat del agente 0.8.0 incluye el estado del helper y sus reglas (`rule_id`,
  estado, verificada, caducidad), sin direcciones. El servidor:
  - `unknown` + regla activa verificada -> `applied` (conciliado);
  - `applied` sin la regla antes de caducar -> `unknown` y alerta;
  - regla ausente tras la caducidad -> `reverted` (`expired_on_device`);
  - reglas de Sentra sin control vivo -> alerta. **Nunca se borran desde el servidor**: el
    helper las retira a su caducidad o lo decide una persona.
  - Helper ausente o ilegible: no se mueve nada por suposición.
- El barrido `response-engine` cierra órdenes sin resultado: no entregada -> `failed` (o
  `revert_failed` en una reversión); entregada sin respuesta -> `unknown`.

## Instalación del helper (opcional, solo laboratorio)

Decisión de Jesus (2026-12-03): el helper es un componente opcional. Ningún instalador lo
instala ni lo activa con el agente; hace falta que un administrador lo elija expresamente.
Mientras no supere la QA física, el servidor en `ENVIRONMENT=production` no le envía órdenes
(`pending_physical_qa`): solo hay planes manuales.

Linux (paquete del agente 0.8.0; la unidad viene como plantilla y no está registrada):

```bash
sudo install -m 0600 netcontrol.keys /etc/sentra-agent/netcontrol.keys   # del servidor
sudo install -m 0644 /opt/sentra-agent/share/netcontrol.toml.example /etc/sentra-agent/netcontrol.toml
# editar enabled = true solo en un equipo de laboratorio autorizado
sudo install -m 0644 /opt/sentra-agent/share/sentra-netcontrol.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentra-netcontrol
```

Windows: el instalador no registra el servicio. Un administrador puede registrarlo a mano
como `SentraNetControl` (LocalSystem) con
`runtime\python.exe -I -m sentra_agent.netcontrol_helper run --service`, creando antes
`%ProgramData%\Sentra\NetControl\netcontrol.toml` y el fichero de claves con permisos solo
para SYSTEM y Administradores. El desinstalador ya retira sus reglas y el servicio.

Retirada de emergencia: `sentra-agent netcontrol-helper revert` (Linux) o
`python -I -m sentra_agent.netcontrol_helper revert` (Windows) retiran todas las reglas
registradas en su estado. Si el estado se perdiera: Linux `nft delete table inet
sentra_netcontrol`; Windows `Remove-NetFirewallRule -Group "Sentra Network Control"` y borrar
las tareas `\Sentra\SentraNC-*`.

## Limitaciones conocidas

- Ninguna prueba física: todo con dobles de prueba.
- nftables: si dos controles comparten el mismo elemento (misma dirección y sentido), al
  retirar uno se conserva el elemento, pero su `timeout` no se alarga con el segundo control.
- Un reinicio del equipo vacía la tabla nft: el heartbeat informa la regla como
  `removed_externally` y el control pasa a `unknown`. No se reaplica sola.
- Windows: si alguien borra la regla a mano, la conciliación la detecta en el siguiente
  heartbeat (`unknown`), no al instante.
