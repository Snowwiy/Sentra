# Fase 7G: seguridad

La respuesta de red es la primera función de Sentra que puede cortar tráfico. El diseño
parte de que cualquier entrada (evento, detección, IA, usuario con poco rol, respuesta de un
firewall) puede ser hostil o estar equivocada.

## Amenazas y defensas

| Amenaza | Defensa | Prueba |
| --- | --- | --- |
| Inyección de comandos o reglas | Catálogo cerrado; objetivos con claves fijas y valores normalizados (una IP, tcp/udp, puerto, dominio estricto, VLAN); contratos con `extra="forbid"` | `test_targets_are_exact_and_narrow`, `test_request_schemas_are_closed` |
| Bloquear infraestructura crítica | Direcciones protegidas (servidor Sentra, gateway, DNS, DHCP, gestión, redes de la consola y del ajuste) comprobadas al pedir, aprobar, despachar y en el helper | `test_protected_addresses_are_refused` y tests del helper |
| Una sola persona decide | Aprobación por personas distintas del solicitante (2 en riesgo alto o crítico), ligada al hash material; autoaprobación imposible | 7G.2 |
| Aprobar una cosa y aplicar otra | Huella material (objetivo, sentido, modo, ejecutor, equipo, agente, adaptador, duración); cualquier cambio anula aprobaciones; revalidación al despachar | 7G.2 y 7G.4 |
| Automatismos que actúan solos | Ninguna ruta permite a un proceso automático enviar, aprobar o despachar; los playbooks solo crean borradores; la IA no importa la respuesta de red | `test_playbooks_never_contain_disruptive_steps`, `test_ai_layer_cannot_reach_network_response` |
| Orden falsificada o repetida al helper | HMAC por equipo derivado de una clave maestra externa; nonce, caducidad y anti-replay en el helper; fallo cerrado sin clave | 7G.3 (vector fijo compartido servidor/agente) |
| Helper que borra reglas ajenas | Solo reglas de su grupo/tabla y registradas en su estado | tests del agente |
| SSRF desde adaptadores | https, allowlist exacta, IPs prohibidas siempre (loopback, enlace local, metadatos), resolución única y comprobación del socket, sin redirecciones, 1 MB, timeout | 7G.4 |
| Robo de credenciales de firewall | AES-256-GCM con clave externa y AAD por adaptador y site; nunca en API, logs ni auditoría | `test_adapter_admin_flow_redacts_credentials` |
| Afirmar más de lo que se sabe | Sin lectura de vuelta o sin confirmación, `unknown`; la UI nunca dice "aplicado" sin verificación ni "amenaza neutralizada" | 7G.4, 7G.6 (`SoarPage.test.tsx`) |
| Escalada por rol | `request` no decide ni ejecuta; `approve`/`execute`/`adapters` solo admin | `test_rbac_keeps_decisions_and_execution_away_from_requesters` |
| Fuga por el stream | Canal `containment` con su permiso, sin `details`, objetivo completo ni justificación | `test_containment_channel_streams_state_changes_without_details` |

## Lo que Sentra nunca hace

- Ejecutar comandos, scripts o reglas escritos por un usuario, un evento o la IA.
- Crear, modificar o borrar reglas o alias de un firewall perimetral (solo añade y quita una
  dirección del alias que preparó un admin).
- Borrar una regla que no pueda probar que es suya.
- Desactivar un firewall.
- Aplicar algo sin aprobación y despacho de personas.

## Revisión pendiente de Jesus

- Valor por defecto de `NETWORK_RESPONSE_HIGH_RISK_APPROVALS` (2) en instalaciones con un
  solo administrador.
- Registro automático del servicio `SentraNetControl` en el instalador de Windows (hoy manual).
- Uso de OPNsense experimental fuera de laboratorio.
