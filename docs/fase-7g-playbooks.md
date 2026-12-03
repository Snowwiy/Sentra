# Fase 7G.5: SOAR de contención de red (propuestas, borradores y playbooks)

El SOAR de Sentra propone y prepara; nunca decide ni aplica. Todo lo disruptivo pasa por
personas: quien envía el borrador, dos aprobadores distintos (riesgo alto o crítico) y quien
despacha, con la revalidación de 7G.2 justo antes de aplicar.

> Probado con evidencia insertada en casos de prueba. Ninguna regla se ha aplicado en una red
> real.

## Escenarios

Las propuestas salen solo de la evidencia ya enlazada al caso, con reglas fijas por
escenario (`app/netresponse/soar.py`). No hay variables, plantillas, expresiones ni IA.

| Escenario | Evidencia que usa | Propuesta |
|---|---|---|
| `ioc_ip` | TI con IP remota de conexión (maliciosa), NDR-TI-001 | bloqueo saliente en el equipo y en el perímetro |
| `persistent_comms` | NDR-BEH-003 (conexiones periódicas) | bloqueo saliente del destino (equipo y perímetro) |
| `endpoint_compromise` | equipos del caso, TI, NDR-BEH-003, SIEM high/critical | contención manual (aislamiento 6E o puerto) y bloqueo de las IPs externas del caso |
| `dns_anomaly` | NDR-DNS-002 (túnel), NDR-DNS-003 (resolvedor externo) | bloqueo DNS (solo plan manual) o del resolvedor en el equipo |
| `siem_high_priority` | eventos SIEM high/critical añadidos al caso | bloqueo del extremo externo |
| `ndr_correlated` | NDR-BEH-003, NDR-TI-001, NDR-DNS-002/003 confirmadas | bloqueo de las IPs remotas que identifican |
| `unauthorized_access` | TI con IP de origen de autenticación, eventos SIEM de autenticación | bloqueo entrante en el equipo |

Nunca se propone:

- una dirección interna, loopback, reservada o de enlace local (`is_external`);
- una anomalía NDR con veredicto `observed` (hecho sin juicio) ni una descartada;
- una coincidencia de TI no maliciosa o descartada como falso positivo;
- más de 20 propuestas por escenario.

Las direcciones protegidas se comprueban al crear el borrador: una propuesta protegida se
omite con `network_control_protected_address`; nunca se rebaja la política para que entre.

## API

- `GET /network-response/incidents/{id}/proposals?scenario=` (`network_controls:request`):
  propuestas con su motivo, su origen y lo que el control NO cubre. Sin efectos.
- `POST /network-response/incidents/{id}/drafts` (`network_controls:request`):
  `{scenario, execution_mode: manual|managed, duration_minutes, proposal_ids?}`. Crea
  BORRADORES (`state = draft`, sin enviar). Con `managed` y sin ejecutor disponible, el
  borrador queda como plan `manual`. Lo ya propuesto y vivo en el caso se omite
  (`already_proposed`).

## Playbooks `contain_*`

Siete playbooks integrados (uno por escenario) en el mismo motor de playbooks de 5D. Cada
uno reúne contexto de solo lectura y termina con la acción `prepare_network_containment`
(riesgo bajo, categoría `case`, permiso `network_controls:request`), que solo crea
borradores. Reglas que se mantienen:

- ningún paso de categoría `containment` o `forensic` puede estar en un playbook (5D);
- `prepare_network_containment` exige ejecutarse desde un caso (`incident_required`);
- el escenario es un valor fijo del paso; no hay parámetros que un evento pueda rellenar;
- un analista puede ejecutarlos: el resultado es trabajo para que otras personas decidan.

Detecciones, NDR, SIEM e IA pueden proponer; ninguna ruta del servidor permite a un proceso
automático enviar, aprobar o despachar un control.

## Reversión, caducidad, conciliación y recuperación

| Situación | Equipo (7G.3) | Perímetro (7G.4) |
|---|---|---|
| Caducidad (TTL) | el helper retira la regla (timeout nft / tarea programada); el heartbeat lo concilia | el barrido pide quitar la dirección |
| Caducado sin confirmación | 30 min después: `unknown` (`expiry_unconfirmed`) y alerta | `unknown` (sin lectura de vuelta) |
| Reinicio del servidor | las órdenes en vuelo se cierran en el barrido: no entregada `failed`, sin respuesta `unknown` | `applying` antiguo: `unknown` (`interrupted`) |
| Regla huérfana | alerta `network_control_state`; nunca se borra desde el servidor | no se detecta (sin lectura) |
| Reversión fallida | `revert_failed` y alerta | `revert_failed` |
| Duda | siempre `unknown`, nunca "aplicado" ni "retirado" por suposición | igual |

Sentra nunca borra una regla que no pueda probar que es suya: en el equipo, solo las de su
grupo/tabla propios y registradas en el estado del helper; en el perímetro, solo la
dirección exacta del control en la tabla propia de Sentra.
