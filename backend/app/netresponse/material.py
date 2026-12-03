"""Huella del alcance MATERIAL de un control (Fase 7G.1/7G.2).

Una aprobación autoriza exactamente un alcance: qué se bloquea, en qué sentido, dónde, con qué
ejecutor, sobre qué identidad de equipo, en qué modo y cuánto tiempo. Esta huella (SHA-256 de
un JSON canónico) se guarda con la solicitud y con cada aprobación; el ejecutor solo se usa si
las aprobaciones vigentes llevan la huella actual. Cambiar cualquiera de esos datos produce
otra huella y anula las aprobaciones anteriores.

La justificación NO forma parte: corregir una errata en el texto no cambia lo autorizado.
"""

import hashlib
import json
from typing import Any


def material(
    *,
    control_type: str,
    target: dict[str, Any],
    direction: str | None,
    execution_mode: str,
    executor_kind: str,
    asset_public_id: str | None,
    site_public_id: str | None,
    executor_agent_id: str | None,
    adapter_public_id: str | None,
    duration_minutes: int | None,
) -> dict[str, Any]:
    return {
        "contract": 2,
        "control_type": control_type,
        "target": target,
        "direction": direction,
        "execution_mode": execution_mode,
        "executor_kind": executor_kind,
        "asset": asset_public_id,
        "site": site_public_id,
        "agent": executor_agent_id,
        "adapter": adapter_public_id,
        "duration_minutes": duration_minutes,
    }


def material_hash(data: dict[str, Any]) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()
