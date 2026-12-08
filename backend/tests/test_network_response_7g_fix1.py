"""Fase 7G Fix1: decisiones de seguridad de Jesus (2026-12-03) como restricciones.

1. El helper sentra-netcontrol es opcional y de laboratorio: en producción el ejecutor
   `endpoint_agent` no está disponible hasta superar la QA física.
2. Los controles de riesgo alto o crítico exigen siempre dos administradores distintos del
   solicitante; el ajuste no permite bajarlo.
3. OPNsense es experimental y de laboratorio: en producción no se habilita ni se usa.

Sin red ni firewall reales: el adaptador es el falso de 7G.4.
"""

from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.network_response import NetworkAdapter
from app.netresponse import executors, perimeter
from app.netresponse.approvals import MIN_HIGH_RISK_APPROVALS, required_approvals
from tests.test_network_response_7g1 import NR, _ok, db
from tests.test_network_response_7g4 import (
    FakeAdapter,
    _default_site,
    _effective,
    _get,
    _perimeter_control,
    _ready_adapter,
    _settings_with,
    adapter_key,
    fake_adapter,
)

__all__ = ["adapter_key", "db", "fake_adapter"]


def _production(settings: Settings) -> Settings:
    # model_copy no valida: solo cambia el entorno para comprobar la puerta de laboratorio.
    return settings.model_copy(update={"environment": "production"})


def test_managed_executors_are_lab_only_in_production(client: TestClient, db: Session) -> None:
    enabled = _effective(client).model_copy(update={"network_response_enabled": True})
    prod = _production(enabled)
    now = datetime.now(UTC)
    endpoint = executors.availability(db, prod, "endpoint_agent", asset=None, site=None, now=now)
    assert not endpoint.available and endpoint.reason == "pending_physical_qa"
    edge = executors.availability(db, prod, "perimeter_adapter", asset=None, site=None, now=now)
    assert not edge.available and edge.reason == "lab_only"
    manual = executors.availability(db, prod, "manual", asset=None, site=None, now=now)
    assert manual.available
    # En desarrollo la puerta no actúa (el motivo pasa a ser el normal del ejecutor).
    dev = executors.availability(db, enabled, "endpoint_agent", asset=None, site=None, now=now)
    assert dev.reason != "pending_physical_qa"
    # Nada marca la QA física como superada.
    assert not any(executors.PHYSICAL_QA_PASSED.values())


def test_two_distinct_admins_is_a_floor() -> None:
    assert MIN_HIGH_RISK_APPROVALS == 2
    for risk in ("high", "critical", "unknown"):
        assert required_approvals(risk, 1) >= 2
        assert required_approvals(risk, 0) >= 2


def test_opnsense_is_never_used_in_production(
    client: TestClient,
    db: Session,
    engine: Engine,
    adapter_key: Path,
    fake_adapter: FakeAdapter,
) -> None:
    _settings_with(client, adapter_key)
    site_id = _default_site(client)
    adapter = _ready_adapter(client, site_id)
    dev = _effective(client)
    prod = _production(dev)
    row = db.query(NetworkAdapter).one()
    assert perimeter.usable(dev, row)[0] is True
    ok, reason, _ = perimeter.usable(prod, row)
    assert ok is False and reason == "lab_only"
    # Control aprobado y en cola en laboratorio; el servidor pasa a producción antes de
    # procesarlo: no llega al firewall y queda fallido, sin efecto.
    approved = _perimeter_control(client, db, engine, site_id, "7gf1a")
    assert approved["adapter_id"] == adapter["id"]
    _ok(
        client.post(
            f"{NR}/controls/{approved['id']}/dispatch", json={"version": approved["version"]}
        )
    )
    calls_before = len(fake_adapter.calls)
    perimeter.process(db, prod)
    failed = _get(client, approved)
    assert failed["state"] == "failed"
    assert failed["result"]["error_code"] == "lab_only" and failed["result"]["applied"] is False
    assert fake_adapter.calls[calls_before:] == []


def test_reverts_still_run_after_switching_to_production(
    client: TestClient,
    db: Session,
    engine: Engine,
    adapter_key: Path,
    fake_adapter: FakeAdapter,
) -> None:
    # Retirar un bloqueo reduce el riesgo: la puerta de laboratorio no impide revertir lo que
    # se aplicó en el laboratorio.
    _settings_with(client, adapter_key)
    site_id = _default_site(client)
    _ready_adapter(client, site_id)
    dev = _effective(client)
    control = _perimeter_control(client, db, engine, site_id, "7gf1b")
    _ok(
        client.post(f"{NR}/controls/{control['id']}/dispatch", json={"version": control["version"]})
    )
    perimeter.process(db, dev)
    applied = _get(client, control)
    reverting = _ok(
        client.post(
            f"{NR}/controls/{control['id']}/revert",
            json={"version": applied["version"], "note": "Fin de la prueba"},
        )
    )
    assert reverting["state"] == "reverting"
    perimeter.process(db, _production(dev))
    assert ("remove", "203.0.113.7") in fake_adapter.calls
