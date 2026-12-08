# Fase 7G: limitaciones conocidas

## General

- Nada se ha probado con equipos, firewalls ni navegadores reales: solo dobles de prueba.
- `NETWORK_RESPONSE_ENABLED=false` por defecto: sin él solo hay planes manuales.
- Riesgo alto o crítico exige dos administradores distintos del solicitante (no se puede bajar):
  con un solo administrador solo hay procedimiento manual.

## Equipo (helper `sentra-netcontrol`)

- Componente opcional (decisión de Jesus): ningún instalador lo registra ni lo activa; en
  Windows y Linux se registra a mano (fase-7g-endpoint-controls.md).
- En `ENVIRONMENT=production` no recibe órdenes (`pending_physical_qa`) hasta superar la QA
  física.
- macOS: solo plan manual.
- nftables: dos controles sobre el mismo elemento comparten `timeout`; retirar uno conserva el
  elemento pero no alarga su caducidad.
- Un reinicio del equipo vacía la tabla nft: el control pasa a `unknown` y no se reaplica.
- Una regla borrada a mano se detecta en el siguiente heartbeat, no al instante.

## Perímetro

- OPNsense sin lectura de vuelta: un bloqueo nunca llega a `applied` solo; queda `unknown`
  (`applied_unverified`) y una persona lo cierra tras comprobarlo.
- Si alguien quita la dirección a mano en el firewall, Sentra no lo detecta.
- pfSense y DNS: `unsupported` (solo plan manual).
- OPNsense solo de laboratorio: en `ENVIRONMENT=production` no se habilita ni se usa.
- Un adaptador habilitado por site.

## SOAR

- Las propuestas solo usan la evidencia ya enlazada al caso; no buscan evidencia nueva.
- Como mucho 20 propuestas por escenario.

## Consola

- Sin prueba en un navegador real; vitest con respuestas simuladas (Node 22 y 24).
- La bandeja muestra los 200 controles más recientes.

## Live SOC

- Una fila confirmada más de `LIVE_GAP_SECONDS` tarde, o durante una reconexión, puede no
  aparecer en el stream (sigue en las listas).
- Un salto de más de 2000 ids entre dos lecturas no se recorre para buscar huecos (habitual en
  el canal `siem` con mucho tráfico no alerta).
- Límites de streams por worker.
