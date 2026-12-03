# Fase 7G.6: consola SOAR

La consola muestra lo que el servidor sabe de cada control de red y nada más. No hay botón
que aplique algo sin pasar por aprobación y despacho, y ningún texto afirma que una amenaza
quedó neutralizada: un bloqueo limita un camino de red, no limpia un equipo.

> Probado con vitest (jsdom, Node 22 y 24) contra respuestas simuladas. No se ha comprobado
> en un navegador real.

## Dónde está

- **SOAR** (`/soar`, menú Seguridad, `network_controls:read`):
  - **Bandeja**: controles agrupados por lo que piden de una persona.
  - **Ejecutores** (solo `network_adapters:manage`): adaptadores perimetrales 7G.4.
- **Caso → Controles de red**: sección "Contención de red (SOAR)" con los controles 7G del caso
  y el botón **Preparar contención** (`network_controls:request`), encima de las solicitudes
  7A.6, que siguen igual.

## Bandeja

| Grupo | Estados |
|---|---|
| Requieren atención | `unknown`, `revert_failed`, `failed` |
| Pendientes de decisión | `pending_approval`, `approved` |
| En curso o vigentes | `queued`, `applying`, `verifying`, `applied`, `reverting` |
| Borradores | `draft` |
| Cerrados | `reverted`, `rejected`, `cancelled`, `expired`, `simulated` |

Textos de estado (`frontend/src/lib/networkResponse.ts`): `applied` es "Aplicado y
comprobado"; `unknown` es "Estado incierto: compruébalo", con el motivo cuando el servidor lo
da (`applied_unverified`, `revert_unverified`, `interrupted`, `expiry_unconfirmed`,
`applied_manually`...). Un test comprueba que ningún texto de estado dice "neutraliz" ni
"resuelt".

## Detalle de un control

Campos, decisiones (incluidas las anuladas por un cambio material), línea de tiempo y las
acciones que proceden para el estado y los permisos de quien mira:

| Acción | Estado | Permiso |
|---|---|---|
| Enviar a aprobación | `draft` (no simulación) | `network_controls:request` |
| Simular | `draft` en `dry_run` | `network_controls:execute` |
| Aprobar (envía la `material_hash` vista) / Rechazar (nota) | `pending_approval` | `network_controls:approve` |
| Despachar al ejecutor | `approved`, `managed` | `network_controls:execute` |
| Registrar aplicado a mano | `approved`, `manual` | `network_controls:execute` |
| Retirar (nota) | `applied`, `unknown`, `revert_failed` sin retirada pedida | `network_controls:execute` |
| Registrar retirado (nota) | `unknown` manual o con retirada pedida | `network_controls:execute` |
| Cancelar | `draft`, `pending_approval`, `approved` | `request` o `approve` |

Aprobar está deshabilitado para quien pidió el control; el servidor lo rechaza igualmente
(`self_approval`). Un 409 se muestra como "otra persona o el ejecutor cambió el control" y la
vista se recarga.

## Asistente de contención (12 pasos)

1. Escenario (o ninguno, para definirlo a mano).
2. Propuestas del servidor para ese escenario (reglas fijas de 7G.5 sobre la evidencia del
   caso), con lo que no cubren. Opción "Preparar borradores de todas" (plan manual, sin enviar).
3. Tipo de control del catálogo (los no soportados se muestran con su motivo).
4. Objetivo (dirección, flujo, dominio, VLAN o método manual).
5. Alcance: equipo del caso, site y sentido.
6. Disponibilidad de los ejecutores para ese alcance (catálogo del servidor).
7. Modo: manual, simulación o gestionado (gestionado solo con un ejecutor disponible).
8. Duración (5 minutos al máximo del servidor).
9. Justificación (mínimo 10 caracteres).
10. Vista previa del servidor: resumen, riesgo, aprobaciones necesarias, bloqueos, avisos y
    direcciones protegidas. Con bloqueos no se puede continuar.
11. Confirmación: efecto y limitaciones, más "un bloqueo de red limita un camino; no elimina un
    compromiso". Hay que marcar que se ha revisado.
12. Crear: guardar como borrador o enviar a aprobación. Nunca aplica.

Cambiar cualquier dato invalida la vista previa y la confirmación. Cada diálogo usa una
`idempotency_key` propia: repetir la creación devuelve la misma solicitud.

## IA

La consola no usa la IA. La IA de Sentra puede explicar un caso o proponer pasos (4J/7C),
pero no crea, aprueba ni despacha controles: ninguna ruta lo permite.

## Ejecutores

Alta de un adaptador OPNsense (nace deshabilitado y sin probar), credencial (se envía una vez,
nunca se muestra), prueba de solo lectura, habilitar (exige prueba correcta) y deshabilitar
(no toca el firewall). Se avisa de que OPNsense no tiene lectura de vuelta.
