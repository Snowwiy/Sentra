"""Fase 7G.2: aprobaciones, políticas y revalidación antes de despachar.

Ningún ejecutor real interviene: el despacho se comprueba con un manejador falso registrado
en `app.netresponse.dispatch`, que solo anota lo que recibió.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.asset import Asset
from app.models.case_operations import NetworkControlRequest
from app.models.user import User
from app.netresponse import approvals, dispatch
from app.services.audit_service import Actor
from app.services.network_response_service import expire_due
from tests.test_network_response_7g1 import (
    NR,
    _agent_asset,
    _case_with,
    _enable,
    _error,
    _login,
    _ok,
    _spec,
    db,
)

__all__ = ["db"]


class FakeHandler:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []

    def send(
        self,
        session: Session,
        settings: Settings,
        control: NetworkControlRequest,
        actor: Actor,
        now: datetime,
    ) -> None:
        self.sent.append((str(control.public_id), control.state))

    def revert(
        self,
        session: Session,
        settings: Settings,
        control: NetworkControlRequest,
        actor: Actor,
        now: datetime,
    ) -> None:
        self.sent.append((str(control.public_id), "revert"))


@pytest.fixture
def handler(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeHandler]:
    # monkeypatch restaura el manejador real (7G.3) al terminar.
    fake = FakeHandler()
    monkeypatch.setitem(dispatch._HANDLERS, "endpoint_agent", fake)
    yield fake


def _managed_asset(client: TestClient, db: Session) -> Asset:
    asset = _agent_asset(client, db)
    db.execute(
        update(Asset).where(Asset.id == asset.id).values(agent_capabilities=["netcontrol_apply"])
    )
    db.commit()
    return asset


def _approve(who: TestClient, control: dict[str, Any], **extra: Any) -> Any:
    body = {"version": control["version"], "material_hash": control["material_hash"], **extra}
    return who.post(f"{NR}/controls/{control['id']}/approve", json=body)


def test_required_approvals_policy() -> None:
    assert approvals.required_approvals("critical", 2) == 2
    assert approvals.required_approvals("high", 2) == 2
    assert approvals.required_approvals("medium", 2) == 1
    assert approvals.required_approvals(None, 2) == 2  # desconocido = crítico
    # Decisión de Jesus (2026-12-03): nunca menos de dos para riesgo alto o crítico, aunque el
    # valor pedido sea menor.
    assert approvals.required_approvals("high", 1) == 2
    assert approvals.required_approvals("critical", 0) == 2
    assert approvals.required_approvals("high", 3) == 3


def test_settings_refuse_fewer_than_two_high_risk_approvals(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pydantic import ValidationError

    from app.core.config import Settings

    # Settings(_env_file=None): sin depender del .env real (DATABASE_URL se fija aquí).
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1:1/x")
    monkeypatch.setenv("NETWORK_RESPONSE_HIGH_RISK_APPROVALS", "1")
    with pytest.raises(ValidationError, match="network_response_high_risk_approvals"):
        Settings(_env_file=None)
    monkeypatch.setenv("NETWORK_RESPONSE_HIGH_RISK_APPROVALS", "2")
    assert Settings(_env_file=None).network_response_high_risk_approvals == 2


def test_dual_approval_by_distinct_people(client: TestClient, db: Session, engine: Engine) -> None:
    asset = _managed_asset(client, db)
    case = _case_with(client, asset)
    _enable(client)
    analyst = _login(client, engine, "analyst", "ana-7g2")
    admin1 = _login(client, engine, "admin", "adm1-7g2")
    admin2 = _login(client, engine, "admin", "adm2-7g2")
    created = _ok(
        analyst.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(asset, execution_mode="managed"),
        ),
        201,
    )
    assert created["required_approvals"] == 2 and created["approvals"] == 0
    assert created["expires_at"] is not None
    # El analista no tiene el permiso; un admin no aprueba su propia solicitud.
    _error(_approve(analyst, created), 403, "permission_denied")
    own = _ok(
        client.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(asset, execution_mode="managed", target={"address": "198.51.100.9"}),
        ),
        201,
    )
    _error(_approve(client, own), 403, "network_control_self_approval")
    # Huella material distinta de la actual: no se aprueba "otra cosa".
    _error(
        _approve(admin1, created | {"material_hash": "0" * 64}),
        409,
        "network_control_material_mismatch",
    )
    first = _ok(_approve(admin1, created))
    assert first["state"] == "pending_approval" and first["approvals"] == 1
    # La misma persona no cuenta dos veces.
    _error(_approve(admin1, first), 409, "network_control_conflict")
    second = _ok(_approve(admin2, first))
    assert second["state"] == "approved" and second["approvals"] == 2
    assert [d["approver"] for d in second["decisions"]] == ["adm1-7g2", "adm2-7g2"]
    kinds = [e["kind"] for e in second["events"]]
    assert kinds == ["requested", "approval_recorded", "approved"]
    # Aprobado: plazo de despacho de NETWORK_RESPONSE_APPROVAL_TTL_MINUTES.
    deadline = datetime.fromisoformat(second["expires_at"])
    assert timedelta(minutes=55) < deadline - datetime.now(UTC) <= timedelta(minutes=60)


def test_material_change_voids_previous_approvals(
    client: TestClient, db: Session, engine: Engine
) -> None:
    asset = _managed_asset(client, db)
    case = _case_with(client, asset)
    _enable(client)
    analyst = _login(client, engine, "analyst", "ana-7g2b")
    admin1 = _login(client, engine, "admin", "adm1-7g2b")
    created = _ok(
        analyst.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(asset, execution_mode="managed"),
        ),
        201,
    )
    approved_once = _ok(_approve(admin1, created))
    changed = _ok(
        analyst.patch(
            f"{NR}/controls/{created['id']}",
            json={"version": approved_once["version"], "target": {"address": "203.0.113.99"}},
        )
    )
    assert changed["approvals"] == 0 and changed["state"] == "pending_approval"
    assert changed["decisions"][0]["void_reason"] == "material_changed"
    # Puede volver a aprobar, ahora la huella nueva.
    again = _ok(_approve(admin1, changed))
    assert again["approvals"] == 1


def test_dispatch_revalidates_approvers_and_executor(
    client: TestClient, db: Session, engine: Engine, handler: FakeHandler
) -> None:
    asset = _managed_asset(client, db)
    case = _case_with(client, asset)
    _enable(client)
    analyst = _login(client, engine, "analyst", "ana-7g2c")
    admin1 = _login(client, engine, "admin", "adm1-7g2c")
    admin2 = _login(client, engine, "admin", "adm2-7g2c")
    created = _ok(
        analyst.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(asset, execution_mode="managed"),
        ),
        201,
    )
    approved = _ok(_approve(admin2, _ok(_approve(admin1, created))))
    assert approved["state"] == "approved"
    # El analista no despacha.
    _error(
        analyst.post(
            f"{NR}/controls/{created['id']}/dispatch", json={"version": approved["version"]}
        ),
        403,
        "permission_denied",
    )
    # Se desactiva la cuenta de un aprobador antes de aplicar: fallo cerrado.
    db.execute(update(User).where(User.username == "adm1-7g2c").values(is_active=False))
    db.commit()
    body = _error(
        client.post(
            f"{NR}/controls/{created['id']}/dispatch", json={"version": approved["version"]}
        ),
        409,
        "network_control_approvals_invalid",
    )
    assert body["details"][0]["reason"] == "approver_inactive"
    back = _ok(client.get(f"{NR}/controls/{created['id']}"))
    assert back["state"] == "pending_approval" and back["approvals"] == 1
    assert handler.sent == []
    # Otra persona completa la aprobación; ahora sí se despacha (con el ejecutor falso).
    admin3 = _login(client, engine, "admin", "adm3-7g2c")
    ready = _ok(_approve(admin3, back))
    assert ready["state"] == "approved"
    # Con el servidor apagado no se despacha, aunque esté aprobado.
    client.app.dependency_overrides.pop(get_settings, None)  # type: ignore[attr-defined]
    _error(
        client.post(f"{NR}/controls/{created['id']}/dispatch", json={"version": ready["version"]}),
        409,
        "network_response_disabled",
    )
    _enable(client)
    sent = _ok(
        client.post(f"{NR}/controls/{created['id']}/dispatch", json={"version": ready["version"]})
    )
    assert sent["state"] == "queued" and sent["attempts"] == 1 and sent["queued_at"]
    assert handler.sent == [(created["id"], "queued")]
    # Despachado: ya no se puede cancelar (se revierte).
    _error(
        client.post(f"{NR}/controls/{created['id']}/cancel", json={"version": sent["version"]}),
        409,
        "network_control_invalid_state",
    )


def test_dispatch_without_executor_implementation_fails_closed(
    client: TestClient, db: Session, engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    asset = _managed_asset(client, db)
    case = _case_with(client, asset)
    _enable(client)
    analyst = _login(client, engine, "analyst", "ana-7g2d")
    created = _ok(
        analyst.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(asset, execution_mode="managed"),
        ),
        201,
    )
    assert created["required_approvals"] == 2
    first = _ok(_approve(client, created))
    second_admin = _login(client, engine, "admin", "adm-7g2d")
    approved = _ok(_approve(second_admin, first))
    assert approved["state"] == "approved"
    monkeypatch.delitem(dispatch._HANDLERS, "endpoint_agent", raising=False)
    _error(
        client.post(
            f"{NR}/controls/{created['id']}/dispatch", json={"version": approved["version"]}
        ),
        409,
        "network_control_executor_unavailable",
    )
    assert _ok(client.get(f"{NR}/controls/{created['id']}"))["state"] == "approved"


def test_reject_and_expiry(client: TestClient, db: Session, engine: Engine) -> None:
    asset = _agent_asset(client, db)
    case = _case_with(client, asset)
    analyst = _login(client, engine, "analyst", "ana-7g2e")
    url = f"{NR}/incidents/{case['incident_id']}/controls"
    first = _ok(analyst.post(url, json=_spec(asset)), 201)
    assert (
        client.post(
            f"{NR}/controls/{first['id']}/reject", json={"version": first["version"]}
        ).status_code
        == 422
    )
    rejected = _ok(
        client.post(
            f"{NR}/controls/{first['id']}/reject",
            json={"version": first["version"], "note": "La IP es de un proveedor legítimo"},
        )
    )
    assert rejected["state"] == "rejected" and rejected["status"] == "rejected"
    assert rejected["decisions"][0]["decision"] == "reject"
    # Caducidad: el barrido y la decisión tardía.
    second = _ok(analyst.post(url, json=_spec(asset, target={"address": "198.51.100.20"})), 201)
    third = _ok(analyst.post(url, json=_spec(asset, target={"address": "198.51.100.21"})), 201)
    past = datetime.now(UTC) - timedelta(minutes=1)
    db.execute(
        update(NetworkControlRequest)
        .where(NetworkControlRequest.public_id.in_([second["id"], third["id"]]))
        .values(expires_at=past)
    )
    db.commit()
    _error(_approve(client, second), 409, "network_control_invalid_state")
    assert _ok(client.get(f"{NR}/controls/{second['id']}"))["state"] == "expired"
    assert expire_due(db) == 1
    expired = _ok(client.get(f"{NR}/controls/{third['id']}"))
    assert expired["state"] == "expired" and expired["events"][-1]["actor"] == "system"
    assert expire_due(db) == 0


def test_manual_control_report_is_never_verified(
    client: TestClient, db: Session, engine: Engine
) -> None:
    asset = _agent_asset(client, db)
    case = _case_with(client, asset)
    analyst = _login(client, engine, "analyst", "ana-7g2f")
    created = _ok(
        analyst.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(
                asset,
                control_type="manual_containment",
                target={"method": "switch_port_disabled"},
                direction=None,
            ),
        ),
        201,
    )
    assert created["required_approvals"] == 1
    approved = _ok(_approve(client, created))
    _error(
        client.post(
            f"{NR}/controls/{created['id']}/dispatch", json={"version": approved["version"]}
        ),
        409,
        "network_control_invalid_state",
    )
    report = {"version": approved["version"], "outcome": "applied", "note": "Puerto 12 apagado"}
    _error(
        analyst.post(f"{NR}/controls/{created['id']}/manual-report", json=report),
        403,
        "permission_denied",
    )
    applied = _ok(client.post(f"{NR}/controls/{created['id']}/manual-report", json=report))
    assert applied["state"] == "unknown"
    assert applied["enforcement_status"] == "applied_manually"
    assert applied["result"] == {"outcome": "applied_manually", "verified_by_sentra": False}
    assert applied["active_until"] is not None
    removed = _ok(
        client.post(
            f"{NR}/controls/{created['id']}/manual-report",
            json={"version": applied["version"], "outcome": "removed", "note": "Puerto 12 activo"},
        )
    )
    assert removed["state"] == "reverted" and removed["reverted_by"]


def test_dry_run_needs_no_approval_but_never_bypasses_it(
    client: TestClient, db: Session, engine: Engine, handler: FakeHandler
) -> None:
    asset = _managed_asset(client, db)
    case = _case_with(client, asset)
    _enable(client)
    analyst = _login(client, engine, "analyst", "ana-7g2g")
    created = _ok(
        analyst.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(asset, execution_mode="dry_run"),
        ),
        201,
    )
    assert created["state"] == "draft"
    _error(
        analyst.post(f"{NR}/controls/{created['id']}/submit", json={"version": 1}),
        409,
        "network_control_invalid_state",
    )
    # Un dry_run no se "despacha" como gestionado: solo se simula.
    _error(
        client.post(f"{NR}/controls/{created['id']}/dispatch", json={"version": 1}),
        409,
        "network_control_invalid_state",
    )
    # Simular envía la orden al ejecutor: exige network_controls:execute.
    _error(
        analyst.post(f"{NR}/controls/{created['id']}/simulate", json={"version": 1}),
        403,
        "permission_denied",
    )
    simulated = _ok(client.post(f"{NR}/controls/{created['id']}/simulate", json={"version": 1}))
    assert simulated["state"] == "queued"
    assert handler.sent == [(created["id"], "queued")]
    row = db.scalars(
        select(NetworkControlRequest).where(NetworkControlRequest.public_id == created["id"])
    ).one()
    assert row.execution_mode == "dry_run"
