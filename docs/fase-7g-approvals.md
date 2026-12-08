# Fase 7G.2: aprobaciones y políticas de los controles de red

## Máquina de estados

```
draft -> pending_approval -> approved -> queued -> applying -> verifying -> applied
                                                                 applied -> reverting -> reverted
draft (dry_run) -> queued -> applying/verifying -> simulated
```

| Grupo | Estados | Quién los produce |
|---|---|---|
| Decisión humana | `draft`, `pending_approval`, `approved`, `rejected`, `cancelled`, `expired` | personas y caducidad |
| Resultado técnico | `queued`, `applying`, `verifying`, `applied`, `failed`, `unknown`, `reverting`, `reverted`, `revert_failed`, `simulated` | ejecutor y conciliación |

Reglas (`app/netresponse/states.py`, comprobadas por tests):

- `approved` solo llega desde `pending_approval`; `queued` solo desde `approved` (gestionado)
  o desde `draft` en un dry_run. Ninguna transición salta la aprobación.
- `applied` solo llega desde `verifying` o desde `unknown` cuando la conciliación con el
  ejecutor confirma la regla leída de vuelta.
- En la duda, `unknown`. Los estados finales no se reabren: un resultado tardío no cambia un
  control terminado (queda en el historial).
- Cancelar solo es posible antes de despachar. Con el ejecutor trabajando o una regla
  aplicada, la salida es revertir.

## Quién aprueba

- Aprueba o rechaza quien tiene `network_controls:approve` (admin).
- **Nadie aprueba ni rechaza su propia solicitud**, en ningún modo. El solicitante cancela.
- Riesgo alto o crítico (bloqueos en equipo o perímetro, cuarentena de VLAN): hacen falta
  `NETWORK_RESPONSE_HIGH_RISK_APPROVALS` personas distintas (2 o 3; nunca menos de 2 por
  decisión de Jesus del 2026-12-03). Riesgo medio: 1. Un riesgo desconocido se trata como
  crítico.
- Sin las aprobaciones necesarias solo queda el procedimiento manual: el control nunca se
  omite. Una instalación con un solo administrador no puede aprobar riesgo alto o crítico.
- El número exigido se guarda en el control al pedirlo (`required_approvals`): cambiar el
  ajuste después no rebaja lo que se exigió a un control ya pedido.
- La misma persona no cuenta dos veces (índice único parcial en
  `network_control_approvals`).

## Aprobación ligada al contenido

Cada aprobación guarda el `material_hash` que vio el aprobador, que además lo envía en la
petición (`POST /controls/{id}/approve` con `version` y `material_hash`). Si el solicitante
cambia algo material (objetivo, dirección, duración, modo, ejecutor, activo, site), la huella
cambia y las aprobaciones anteriores se anulan (`void_reason = material_changed`). La
justificación no es material: editarla no anula nada.

## Revalidación antes de aplicar

`POST /controls/{id}/dispatch` (permiso `network_controls:execute`) vuelve a comprobar todo
con el estado actual, porque entre la aprobación y la ejecución pueden pasar minutos:

1. el plazo de despacho (`NETWORK_RESPONSE_APPROVAL_TTL_MINUTES`, 60 por defecto);
2. cada aprobación: cuenta activa, rol con `network_controls:approve`, huella actual. Si
   alguna dejó de valer, se anula, el control vuelve a `pending_approval` y la respuesta es
   `409 network_control_approvals_invalid` (fallo cerrado);
3. la huella material recalculada (si el activo cambió de agente o de site, lo aprobado ya
   no es lo que se aplicaría: `409 network_control_material_mismatch`);
4. direcciones protegidas con las listas actuales (`422 network_control_protected_address`);
5. `NETWORK_RESPONSE_ENABLED` y la disponibilidad real del ejecutor.

El ejecutor repite su propia validación local (firma, caducidad, anti-replay, protección y
política local): el servidor no es la única barrera (ver `fase-7g-endpoint-controls.md`).

## Caducidad

- `pending_approval` caduca a los `NETWORK_RESPONSE_REQUEST_TTL_MINUTES` (240) sin decisión.
- `approved` caduca a los `NETWORK_RESPONSE_APPROVAL_TTL_MINUTES` (60) sin despachar.
- El barrido `response-engine` (`expire_due`) los pasa a `expired` con `SKIP LOCKED`, y una
  decisión tardía sobre un control vencido lo caduca en el momento y responde 409.

## Modos

- `manual`: se aprueba igual. Después, quien aplica la medida fuera de Sentra lo informa con
  `POST /controls/{id}/manual-report` (`outcome = applied | removed`, nota obligatoria). Un
  control manual aplicado queda en `unknown` con `enforcement_status = applied_manually`:
  Sentra no puede verificar una medida que no aplicó y nunca lo muestra como aplicado.
- `dry_run`: no necesita aprobación porque no cambia nada; se queda en `draft` y se envía con
  `POST /controls/{id}/simulate`, que exige `network_controls:execute` porque la orden llega
  al helper privilegiado del equipo aunque no cambie nada. El ejecutor responde `simulated`. Un dry_run no puede
  convertirse en gestionado: para aplicar hay que pedir un control `managed` nuevo.
- `managed`: el único que aplica, siempre tras la aprobación y la revalidación.

## Detecciones, playbooks e IA

Solo crean borradores con su origen (`source_type`, `source_id`). Ninguna ruta del servidor
permite a un proceso automático aprobar o despachar: aprobar exige una sesión de usuario con
`network_controls:approve` distinta del solicitante, y despachar `network_controls:execute`.

## Idempotencia, repetición y concurrencia

- `idempotency_key` por usuario en la creación.
- `version` en toda mutación (409 `network_control_conflict` si otro la cambió).
- Bloqueo de filas incidente → control y `SKIP LOCKED` en los barridos.
- Los resultados del ejecutor se aceptan una sola vez y solo para el intento en curso
  (`fase-7g-endpoint-controls.md`).
