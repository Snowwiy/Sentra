"""Adaptador OPNsense (Fase 7G.4, EXPERIMENTAL).

Contrato que se usa (API oficial de OPNsense, controlador `alias_util`):

- `POST /api/firewall/alias_util/add/{alias}` con `{"address": "<ip>"}` responde
  `{"status": "done" | "failed" | "not_an_address"}`.
- `POST /api/firewall/alias_util/delete/{alias}` con `{"address": "<ip>"}` responde siempre
  `{"status": "done"}`, exista o no la dirección: no prueba que se quitara nada.
- Autenticación HTTP Basic con la clave y el secreto de API de un usuario de OPNsense.

Lo que NO se da por sabido: el formato de `alias_util/list/{alias}` no está confirmado en la
documentación usada, así que `contains()` devuelve None y Sentra nunca marca un control
perimetral como aplicado ni como retirado por su cuenta (queda `unknown` hasta que una
persona lo comprueba). La prueba de conexión solo exige que esa lectura responda 200 con
JSON, sin interpretar su contenido.

El alias lo crea el administrador en OPNsense (tipo host/red, usado en SUS reglas). Sentra
nunca crea, modifica ni borra reglas ni alias: solo añade y quita direcciones de ese alias.
"""

from typing import Any

from app.netresponse.adapters import AdapterError, AdapterResult
from app.netresponse.adapters.http import HttpsJsonClient

_ADD = {"done": "added", "failed": "failed", "not_an_address": "rejected"}


class OpnsenseAdapter:
    kind = "opnsense"

    def __init__(self, client: HttpsJsonClient, alias: str) -> None:
        self._client = client
        self._alias = HttpsJsonClient.segment(alias)

    @staticmethod
    def _status(data: Any) -> str | None:
        if isinstance(data, dict) and isinstance(data.get("status"), str):
            return str(data["status"])[:32]
        return None

    def test(self) -> None:
        data = self._client.request("GET", f"/api/firewall/alias_util/list/{self._alias}")
        if not isinstance(data, dict):
            raise AdapterError("invalid_response", "Unexpected answer from OPNsense")

    def add(self, address: str) -> AdapterResult:
        data = self._client.request(
            "POST", f"/api/firewall/alias_util/add/{self._alias}", {"address": address}
        )
        status = self._status(data)
        outcome = _ADD.get(status or "")
        if outcome is None:
            # Respuesta fuera del contrato: no se sabe si la dirección entró.
            return AdapterResult("unknown", "unexpected_status")
        return AdapterResult(outcome, status or "")  # type: ignore[arg-type]

    def remove(self, address: str) -> AdapterResult:
        data = self._client.request(
            "POST", f"/api/firewall/alias_util/delete/{self._alias}", {"address": address}
        )
        status = self._status(data)
        if status != "done":
            return AdapterResult("unknown", "unexpected_status")
        # "done" no prueba nada: OPNsense lo responde también si la dirección no estaba.
        return AdapterResult("removed", "done")

    def contains(self, address: str) -> bool | None:
        del address
        return None
