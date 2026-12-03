# Fase 7G: migraciones

Cuatro migraciones nuevas sobre la cabeza 0059 (Fase 7F). Cabeza 0063, siguiente libre: 0064.

| Revisión | Fichero | Subfase | Cambios |
| --- | --- | --- | --- |
| 0060 | `20261130_0060_7g1_network_response.py` | 7G.1 | Extiende `network_control_requests` (contrato 2, modo, estado técnico, evidencia, origen); tablas `network_control_events` y `network_protected_ranges` |
| 0061 | `20261130_0061_7g2_network_approvals.py` | 7G.2 | Tabla `network_control_approvals` (decisión ligada al hash material); `required_approvals` |
| 0062 | `20261130_0062_7g3_endpoint_netcontrol.py` | 7G.3 | Valor `network_control_state` en `alert_rule`; `assets.netcontrol_status(_at)` |
| 0063 | `20261130_0063_7g4_network_adapters.py` | 7G.4 | Tabla `network_adapters` (credencial cifrada, uno habilitado por site); `network_control_requests.adapter_id` |

7G.5, 7G.6 y 7G.7 no tienen migración. Toda clave foránea nueva lleva índice (lo comprueba
`tests/test_migrations.py`). Las solicitudes 7A.6 existentes quedan con `contract_version=1`,
`execution_mode=manual` y `state = status`: su API y su comportamiento no cambian. Ninguna
migración aplica nada en un equipo ni en un firewall.

## Aplicar

Siempre primero en una base de pruebas propia, nunca en `sentra` ni en una base con datos que
deban conservarse:

```powershell
cd backend
.venv\Scripts\python.exe -m alembic upgrade head
.venv\Scripts\python.exe -m alembic current   # 0063 (head)
```

El paquete de entrega no ejecuta migraciones (INSTALL.ps1 solo comprueba y aplica parches).

## Volver atrás

```powershell
.venv\Scripts\python.exe -m alembic downgrade 0059
```

| Bajar | Se pierde |
| --- | --- |
| 0063 → 0062 | Adaptadores perimetrales y sus credenciales cifradas; los controles conservan su historial sin adaptador |
| 0062 → 0061 | Estado del helper por activo. El valor `network_control_state` del enum `alert_rule` se queda (PostgreSQL no quita valores; es inocuo) |
| 0061 → 0060 | Historial de aprobaciones 7G (los eventos del control conservan un resumen) |
| 0060 → 0059 | **Las solicitudes 7G (contract_version=2) se borran**, con sus eventos y las direcciones protegidas. Exportarlas antes si son evidencia. Las solicitudes 7A.6 se conservan |

Antes de bajar en una base con datos, hacer copia (docs/backup-restore.md). El código 0.10.0
necesita la cabeza 0063: bajar la base implica volver también al código 0.9.0.

Antes de bajar con controles vivos (`applied`, `unknown`, `revert_failed`), retirarlos desde la
consola o a mano: la migración no toca equipos ni firewalls, y una regla que siga en un equipo
dejaría de estar registrada en Sentra (el helper la retira igualmente al caducar).

## Comprobado en la nube

En PostgreSQL 16 (base desechable): `upgrade head`, `downgrade 0059` y de nuevo `upgrade head`,
más `tests/test_migrations.py`. No se ha probado en PostgreSQL 18 de Windows.
