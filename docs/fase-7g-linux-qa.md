# Fase 7G: QA en Linux (pendiente)

Solo en una máquina virtual de laboratorio con consola de recuperación (acceso fuera de banda):
una regla equivocada puede dejarla sin red. Nada de esto se ha ejecutado todavía. El servidor
de la prueba va con `ENVIRONMENT=development`: en producción el helper no recibe órdenes hasta
superar esta QA.

Antes de instalar nada, comprobar que el paquete no registra el helper:
`dpkg -c sentra-agent_0.8.0_amd64.deb | grep netcontrol.service` debe mostrar solo
`./opt/sentra-agent/share/sentra-netcontrol.service`.

## Preparación (Debian/Ubuntu con agente 0.8.0)

```bash
sudo dpkg -i sentra-agent_0.8.0_amd64.deb   # o arm64
sudo install -m 0600 netcontrol.keys /etc/sentra-agent/netcontrol.keys      # del servidor
sudo install -m 0644 /opt/sentra-agent/share/netcontrol.toml.example /etc/sentra-agent/netcontrol.toml
sudo sed -i 's/^enabled = false/enabled = true/' /etc/sentra-agent/netcontrol.toml
# El paquete no registra el helper (componente opcional): se copia la plantilla a mano.
sudo install -m 0644 /opt/sentra-agent/share/sentra-netcontrol.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentra-netcontrol
systemctl status sentra-netcontrol
```

En el servidor: `NETWORK_RESPONSE_ENABLED=true` y `NETWORK_RESPONSE_SIGNING_KEY_FILE`.

## Pasos

| Paso | Esperado |
| --- | --- |
| `systemd-analyze verify sentra-netcontrol.service` | Sin errores |
| Heartbeat | Helper `ready` en la ficha |
| `dry_run` contra 203.0.113.7 | `simulated`; `sudo nft list table inet sentra_netcontrol` sin elementos |
| `managed` saliente 15 min | Elemento en el conjunto de salida con `timeout`; `curl -m 5 https://203.0.113.7` falla; `applied` |
| `endpoint_block_flow` tcp/443 | Solo ese puerto bloqueado |
| Retirar | Elemento retirado; `reverted` |
| Control de 5 min | Caduca en nft y el heartbeat lo concilia: `reverted` |
| `sudo nft delete element ...` a mano | `unknown` y alerta |
| Reiniciar la VM con un control vivo | Tabla vacía tras el arranque; `unknown` (`removed_externally`); no se reaplica |
| Regla ajena en otra tabla nft | El helper no la toca |
| `sudo sentra-agent netcontrol-helper revert` | Retira todas sus reglas |
| `sudo apt purge sentra-agent` | Servicio parado, tabla retirada, `/var/lib/sentra-netcontrol` borrado |

## Resultado

Anotar distribución, versión de nftables y de Python, y cada paso como OK o fallo con su salida.
