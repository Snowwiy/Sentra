# Fase 7G: arquitectura de la respuesta de red controlada

Este documento describe cómo encaja la respuesta de red de 7G en Sentra. El objetivo es que
Sentra pueda proponer, aprobar, aplicar, verificar y revertir un número pequeño de controles
de red con evidencia completa, sin crear un segundo motor de respuesta y sin abrir ninguna
vía de ejecución arbitraria.

## Principios

1. **Catálogo cerrado.** Solo existen los controles de `app/netresponse/catalog.py`. No hay
   texto libre que acabe en un comando, una regla o una URL: cada objetivo tiene claves fijas
   y valores normalizados (una sola dirección IP, protocolo `tcp`/`udp`, puerto 1-65535,
   dominio con sintaxis estricta, VLAN 1-4094).
2. **Una sola ruta.** La respuesta de red reutiliza `network_control_requests` (7A.6), el
   Response Engine (cola de comandos del agente con TTL y lease) y el registro de actividad
   de incidentes. No hay un motor paralelo.
3. **Decisión humana separada del resultado técnico.** La máquina de estados
   (`app/netresponse/states.py`) distingue lo que decide una persona (aprobar, rechazar,
   cancelar) de lo que informa un ejecutor (aplicado, fallido, desconocido).
4. **En la duda, `unknown`.** Un resultado que no llega, un plazo vencido o un ejecutor que no
   confirma dejan el control en `unknown`, nunca en `applied` ni en `reverted`.
5. **Desactivado por defecto.** `NETWORK_RESPONSE_ENABLED=false`: sin ese ajuste solo existen
   los modos `manual` (registro y plan) y la vista previa. Los ejecutores tienen además su
   propia política local desactivada (ver `fase-7g-endpoint-controls.md`).
6. **Detecciones e IA solo proponen.** Un playbook, una detección o la IA pueden crear un
   borrador con su origen (`source_type`), pero nunca aprobar ni aplicar.

## Catálogo

| Control | Ejecutores | Modos | Riesgo | Notas |
|---|---|---|---|---|
| `endpoint_block_ip` | agente (helper `sentra-netcontrol`), manual | manual, dry_run, managed | alto | Una IP, entrada/salida/ambas, con caducidad |
| `endpoint_block_flow` | agente, manual | manual, dry_run, managed | alto | IP + protocolo + puerto |
| `perimeter_block_ip` | adaptador perimetral, manual | manual, dry_run, managed | crítico | Solo añade a una tabla/alias que preparó el admin |
| `dns_block_domain` | manual | manual | medio | Sin adaptador DNS verificado: `unsupported` |
| `vlan_quarantine` | manual | manual | crítico | Sentra no escribe en switches |
| `manual_containment` | manual | manual | medio | Solo registro de una medida externa |

Los tipos de 7A.6 (`firewall_block_ip`, `firewall_block_domain`, `vlan_quarantine`,
`switch_port_disable`) siguen funcionando igual en el contrato 1 (`contract_version=1`) y su
API no ve los controles del contrato 2. Así 7G no cambia el comportamiento de 7A.

Bloquear en el equipo, en el perímetro, en DNS o por VLAN **no es equivalente**: cada
capacidad publica su efecto y sus limitaciones en `GET /api/v1/network-response/catalog`, y la
consola los muestra antes de pedir la aprobación.

## Modos

- `manual`: Sentra registra el control y su plan; una persona lo aplica fuera de Sentra.
- `dry_run`: el ejecutor recibe el control firmado, valida todo (política local, protección,
  límites) y responde sin cambiar nada. El estado final es `simulated`.
- `managed`: el ejecutor aplica, verifica leyendo de vuelta y revierte al caducar.

## Direcciones protegidas

Antes de guardar, de aprobar y de despachar, el servidor evalúa el objetivo contra
(`app/netresponse/protection.py`):

- loopback, link-local, multicast, sin especificar y reservadas (rechazadas al normalizar);
- las direcciones del servidor Sentra (`NETWORK_RESPONSE_SERVER_ADDRESSES` y las resueltas
  del propio nombre de máquina);
- `NETWORK_RESPONSE_PROTECTED_CIDRS` (redes críticas fijadas por configuración);
- rangos que un administrador registra en `network_protected_ranges` (pasarela, DNS, DHCP,
  gestión, recuperación, servidor Sentra, enlace de agente, crítica), globales o por sitio;
- pasarelas conocidas por NDR y la IP principal del propio equipo (enlace del agente).

El ejecutor repite la comprobación con su propia lista local (loopback, servidor Sentra de su
configuración, DNS, DHCP y pasarela del equipo) aunque el servidor ya la hiciera: si el
servidor estuviera comprometido o mal configurado, el equipo no se aísla de su propia gestión.

## Evidencia

Cada control del contrato 2 guarda:

- `target_identity`: activo, sitio, agente e IP en el momento de pedirlo;
- `protection`: qué listas se comprobaron y el resultado;
- `material_hash`: SHA-256 del contenido material (tipo, objetivo, dirección, modo,
  ejecutor, duración, activo, sitio). Una aprobación queda ligada a ese hash: si cambia algo
  material, la aprobación anterior deja de valer (7G.2);
- `evidence_before`, `verification`, `result`: estado previo, lectura de vuelta y resultado
  normalizado del ejecutor (sin salidas crudas de comandos);
- `network_control_events`: historial append-only de cada transición con actor, motivo y
  ejecución asociada. También se registra en la actividad del incidente y en auditoría.

## Concurrencia e idempotencia

- `active_key` con índice único parcial: no puede haber dos controles activos iguales (mismo
  tipo, objetivo, dirección y activo o sitio).
- `idempotency_key` por usuario: repetir la misma petición devuelve el mismo control.
- `version` en el control: cada cambio de estado incrementa la versión; las actualizaciones
  y aprobaciones comprueban la versión que vio el usuario (409 si cambió).
- Bloqueo de filas en orden incidente → control, igual que 7A.

## API

`/api/v1/network-response/...`, descrita en `docs/api-reference.md#fase-7g`. Permisos:

| Permiso | Roles | Uso |
|---|---|---|
| `network_controls:read` | viewer, analyst, admin | catálogo, bandeja, historial |
| `network_controls:request` | analyst, admin | vista previa, borrador, envío, cancelar |
| `network_controls:approve` | admin | aprobar o rechazar (7A.6, reutilizado) |
| `network_controls:execute` | admin | despachar, revertir |
| `network_controls:policy` | admin | redes protegidas |
| `network_adapters:manage` | admin | adaptadores perimetrales y credenciales |
