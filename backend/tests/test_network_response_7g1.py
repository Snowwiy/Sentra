"""Fase 7G.1: catálogo cerrado de controles, contrato v2, protección y evidencia.

Todo contra PostgreSQL (sentra_test) y la API real. Nada se aplica en ninguna red: en 7G.1 no
existe ejecutor gestionado, y lo que se comprueba es que el servidor lo dice con honestidad.
"""

from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.incidents.network_controls import ControlTargetError
from app.models.asset import Asset
from app.models.audit import AuditEvent
from app.models.case_operations import NetworkControlRequest
from app.models.incident import IncidentActivity
from app.models.network_response import NetworkControlEvent
from app.netresponse import catalog, protection, states
from app.netresponse.material import material, material_hash
from tests.conftest import agent_payload, authenticate

API = "/api/v1"
NR = f"{API}/network-response"


@pytest.fixture
def db(engine: Engine, client: TestClient) -> Iterator[Session]:
    with sessionmaker(bind=engine, expire_on_commit=False)() as session:
        yield session


def _ok(response: Any, status: int = 200) -> dict[str, Any]:
    assert response.status_code == status, response.text
    body: dict[str, Any] = response.json()
    return body


def _error(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    body: dict[str, Any] = response.json()["error"]
    assert body["code"] == code, body
    return body


def _login(client: TestClient, engine: Engine, role: str, name: str) -> TestClient:
    other = TestClient(client.app)
    authenticate(other, engine, role, name)
    return other


def _enable(client: TestClient, **overrides: Any) -> None:
    client.app.dependency_overrides[get_settings] = lambda: get_settings().model_copy(  # type: ignore[attr-defined]
        update={"network_response_enabled": True, **overrides}
    )


def _agent_asset(client: TestClient, db: Session, ip: str = "192.168.50.10") -> Asset:
    payload = agent_payload(primary_ip=ip, hostname=f"PC-{uuid4().hex[:6]}")
    _ok(client.post(f"{API}/agents/register", json=payload), 201)
    asset = db.scalars(select(Asset).where(Asset.agent_id == payload["agent_id"])).one()
    return asset


def _case_with(client: TestClient, asset: Asset) -> dict[str, Any]:
    body = {
        "title": "Comunicación con C2",
        "severity": "high",
        "priority": "high",
        "asset_ids": [str(asset.public_id)],
    }
    return _ok(client.post(f"{API}/incidents", json=body), 201)


def _spec(asset: Asset, **overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "control_type": "endpoint_block_ip",
        "execution_mode": "manual",
        "target": {"address": "203.0.113.7"},
        "direction": "outbound",
        "asset_id": str(asset.public_id),
        "duration_minutes": 60,
        "justification": "IP de mando y control confirmada por TI.",
    }
    body.update(overrides)
    return body


# --- Piezas puras --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("control_type", "target"),
    [
        ("endpoint_block_ip", {"address": "203.0.113.0/24"}),
        ("endpoint_block_ip", {"address": "127.0.0.1"}),
        ("endpoint_block_ip", {"address": "169.254.1.1"}),
        ("endpoint_block_ip", {"address": "224.0.0.1"}),
        ("endpoint_block_ip", {"address": "0.0.0.0"}),  # noqa: S104
        ("endpoint_block_ip", {"address": "255.255.255.255"}),
        ("endpoint_block_ip", {"address": "ff02::1"}),
        ("endpoint_block_ip", {"address": "203.0.113.7", "port": 443}),
        ("endpoint_block_ip", {"address": "203.0.113.7; rm -rf /"}),
        ("endpoint_block_flow", {"address": "203.0.113.7", "protocol": "icmp", "port": 1}),
        ("endpoint_block_flow", {"address": "203.0.113.7", "protocol": "tcp", "port": 0}),
        ("endpoint_block_flow", {"address": "203.0.113.7", "protocol": "tcp"}),
        ("perimeter_block_ip", {"cidr": "203.0.113.7"}),
        ("dns_block_domain", {"domain": "*.example.com"}),
        ("dns_block_domain", {"domain": "com"}),
        ("manual_containment", {"method": "format_c"}),
        ("vlan_quarantine", {"quarantine_vlan": 5000}),
    ],
)
def test_targets_are_exact_and_narrow(control_type: str, target: dict[str, Any]) -> None:
    with pytest.raises(ControlTargetError):
        catalog.normalize_target(control_type, target)


def test_targets_are_normalized() -> None:
    assert catalog.normalize_target("endpoint_block_ip", {"address": " 203.0.113.7/32 "}) == {
        "address": "203.0.113.7"
    }
    # IPv4 mapeada en IPv6: misma dirección, una sola forma (no se duplica un control).
    assert catalog.normalize_target("perimeter_block_ip", {"address": "::ffff:198.51.100.4"}) == {
        "address": "198.51.100.4"
    }
    assert catalog.normalize_target(
        "endpoint_block_flow", {"address": "2001:DB8::1", "protocol": "tcp", "port": 443}
    ) == {"address": "2001:db8::1", "protocol": "tcp", "port": 443}
    assert catalog.normalize_target("vlan_quarantine", {}) == {"quarantine_vlan": None}


def test_catalog_is_closed_and_honest() -> None:
    assert set(catalog.CAPABILITIES) == {
        "endpoint_block_ip",
        "endpoint_block_flow",
        "perimeter_block_ip",
        "dns_block_domain",
        "vlan_quarantine",
        "manual_containment",
    }
    for capability in catalog.CAPABILITIES.values():
        # Cada capacidad dice qué no garantiza; manual siempre está entre sus ejecutores.
        assert capability.limitations
        assert "manual" in capability.executors
        assert "manual" in capability.modes
    # Sin adaptador verificable: solo plan manual, con el motivo documentado.
    for manual_only in ("dns_block_domain", "vlan_quarantine"):
        cap = catalog.CAPABILITIES[manual_only]
        assert cap.modes == ("manual",) and cap.unsupported_reason
    # El modo manual nunca se registra como gestionado.
    assert catalog.executor_for("endpoint_block_ip", "manual") == "manual"
    assert catalog.executor_for("endpoint_block_ip", "managed") == "endpoint_agent"
    with pytest.raises(ControlTargetError):
        catalog.check_mode("dns_block_domain", "managed")


def test_protection_and_material_hash() -> None:
    entries = [
        e
        for e in (
            protection.entry("10.0.0.1", "gateway", "gw", "admin"),
            protection.entry("10.10.0.0/16", "management", "gestión", "admin"),
            protection.entry("not-an-ip", "dns", "x", "admin"),
        )
        if e is not None
    ]
    assert len(entries) == 2
    assert protection.evaluate("10.10.4.4", entries)["blocked"] is True
    assert protection.evaluate("10.0.0.1", entries)["matches"][0]["kind"] == "gateway"
    assert protection.evaluate("203.0.113.7", entries)["blocked"] is False
    base = dict(
        control_type="endpoint_block_ip",
        target={"address": "203.0.113.7"},
        direction="outbound",
        execution_mode="managed",
        executor_kind="endpoint_agent",
        asset_public_id="a",
        site_public_id="s",
        executor_agent_id="g",
        adapter_public_id=None,
        duration_minutes=60,
    )
    first = material_hash(material(**base))  # type: ignore[arg-type]
    assert first == material_hash(material(**base))  # type: ignore[arg-type]
    for change in (
        {"direction": "both"},
        {"duration_minutes": 61},
        {"executor_agent_id": "otro"},
        {"target": {"address": "203.0.113.8"}},
    ):
        assert material_hash(material(**{**base, **change})) != first  # type: ignore[arg-type]


def test_state_machine_never_skips_approval_or_verification() -> None:
    assert not states.can_transition("pending_approval", "queued")
    assert not states.can_transition("draft", "approved")
    assert not states.can_transition("queued", "applied")
    assert not states.can_transition("applying", "applied")
    assert states.can_transition("verifying", "applied")
    assert states.can_transition("unknown", "applied")
    for terminal in states.TERMINAL_STATES:
        assert not states.TRANSITIONS[terminal]
    assert states.legacy_status("applied") == "approved"
    assert states.legacy_status("reverted") == "closed"
    with pytest.raises(states.InvalidTransitionError):
        states.check_transition("reverted", "applied")


# --- API -----------------------------------------------------------------------------------


def test_catalog_reports_real_availability(client: TestClient, db: Session, engine: Engine) -> None:
    asset = _agent_asset(client, db)
    viewer = _login(client, engine, "viewer", "vic-7g1")
    body = _ok(viewer.get(f"{NR}/catalog", params={"asset_id": str(asset.public_id)}))
    assert body["enabled"] is False and body["contract_version"] == 2
    by_id = {c["id"]: c for c in body["capabilities"]}
    endpoint = {a["executor"]: a for a in by_id["endpoint_block_ip"]["availability"]}
    assert endpoint["manual"]["available"] is True
    assert endpoint["endpoint_agent"] == {
        "executor": "endpoint_agent",
        "available": False,
        "reason": "network_response_disabled",
        "detail": endpoint["endpoint_agent"]["detail"],
    }
    # Encendido, el agente sigue sin anunciar el ejecutor: se dice por qué.
    _enable(client)
    body = _ok(client.get(f"{NR}/catalog", params={"asset_id": str(asset.public_id)}))
    by_id = {c["id"]: c for c in body["capabilities"]}
    endpoint = {a["executor"]: a for a in by_id["endpoint_block_flow"]["availability"]}
    assert endpoint["endpoint_agent"]["reason"] == "capability_missing"
    perimeter = {a["executor"]: a for a in by_id["perimeter_block_ip"]["availability"]}
    assert perimeter["perimeter_adapter"]["reason"] == "no_adapter"


def test_manual_control_lifecycle_and_evidence(
    client: TestClient, db: Session, engine: Engine
) -> None:
    asset = _agent_asset(client, db)
    case = _case_with(client, asset)
    analyst = _login(client, engine, "analyst", "ana-7g1")
    created = _ok(
        analyst.post(f"{NR}/incidents/{case['incident_id']}/controls", json=_spec(asset)), 201
    )
    assert created["contract_version"] == 2
    assert created["execution_mode"] == "manual" and created["executor_kind"] == "manual"
    assert created["state"] == "pending_approval" and created["status"] == "pending_approval"
    assert created["risk_level"] == "high"
    assert created["protection"]["checked"] is True and created["protection"]["blocked"] is False
    assert created["target_identity"]["asset_id"] == str(asset.public_id)
    assert created["evidence_before"]["asset"]["primary_ip"] == "192.168.50.10"
    assert len(created["material_hash"]) == 64
    assert [e["kind"] for e in created["events"]] == ["requested"]
    # Timeline del caso y auditoría en la misma transacción.
    db.expire_all()
    activity = db.scalars(
        select(IncidentActivity).where(IncidentActivity.entity_type == "network_control")
    ).all()
    assert [a.action for a in activity] == ["netcontrol_requested"]
    audit = db.scalars(
        select(AuditEvent).where(AuditEvent.action == "network_control_requested")
    ).all()
    assert audit and audit[-1].result == "success"
    # La API 7A.6 no ve ni toca controles v2.
    legacy = _ok(client.get(f"{API}/network-controls"))
    assert legacy["total"] == 0
    _error(
        client.post(f"{API}/network-controls/{created['id']}/approve", json={"version": 1}),
        409,
        "network_control_invalid_state",
    )
    # Cambio material: nueva huella y versión de material.
    changed = _ok(
        analyst.patch(
            f"{NR}/controls/{created['id']}",
            json={"version": created["version"], "target": {"address": "203.0.113.8"}},
        )
    )
    assert changed["material_version"] == 2
    assert changed["material_hash"] != created["material_hash"]
    assert changed["target"] == {"address": "203.0.113.8"}
    # Un viewer lee pero no propone ni cancela.
    viewer = _login(client, engine, "viewer", "vic-7g1b")
    assert viewer.get(f"{NR}/controls/{created['id']}").status_code == 200
    assert (
        viewer.post(f"{NR}/incidents/{case['incident_id']}/controls", json=_spec(asset))
    ).status_code == 403
    _error(
        viewer.post(f"{NR}/controls/{created['id']}/cancel", json={"version": changed["version"]}),
        403,
        "permission_denied",
    )
    cancelled = _ok(
        analyst.post(f"{NR}/controls/{created['id']}/cancel", json={"version": changed["version"]})
    )
    assert cancelled["state"] == "cancelled"
    assert [e["kind"] for e in cancelled["events"]] == [
        "requested",
        "material_changed",
        "cancelled",
    ]
    # Terminado: no se puede volver a cancelar ni cambiar.
    _error(
        analyst.post(
            f"{NR}/controls/{created['id']}/cancel", json={"version": cancelled["version"]}
        ),
        409,
        "network_control_invalid_state",
    )


def test_protected_addresses_are_refused(client: TestClient, db: Session, engine: Engine) -> None:
    asset = _agent_asset(client, db, ip="192.168.60.10")
    case = _case_with(client, asset)
    url = f"{NR}/incidents/{case['incident_id']}/controls"
    # El propio activo.
    _error(
        client.post(url, json=_spec(asset, target={"address": "192.168.60.10"})),
        422,
        "network_control_protected_address",
    )
    # Una red declarada por un admin (solo admin la declara).
    analyst = _login(client, engine, "analyst", "ana-7g1p")
    rng = {"cidr": "192.168.60.1", "kind": "gateway", "label": "Router de la planta"}
    _error(analyst.post(f"{NR}/protected-ranges", json=rng), 403, "permission_denied")
    created = _ok(client.post(f"{NR}/protected-ranges", json=rng), 201)
    assert created["cidr"] == "192.168.60.1/32"
    body = _error(
        client.post(url, json=_spec(asset, target={"address": "192.168.60.1"})),
        422,
        "network_control_protected_address",
    )
    assert body["details"]
    # Ajuste del servidor.
    _enable(
        client, network_response_enabled=False, network_response_protected_cidrs="198.51.100.0/24"
    )
    preview = _ok(
        client.post(
            f"{NR}/incidents/{case['incident_id']}/preview",
            json={
                k: v
                for k, v in _spec(asset, target={"address": "198.51.100.9"}).items()
                if k != "justification"
            },
        )
    )
    assert preview["allowed"] is False
    assert preview["protection"]["matches"][0]["source"] == "settings"
    assert {b["code"] for b in preview["blockers"]} == {"protected_address"}
    # Retirar la red protegida la deja disponible otra vez.
    assert client.delete(f"{NR}/protected-ranges/{created['id']}").status_code == 204
    assert _ok(client.post(url, json=_spec(asset, target={"address": "192.168.60.1"})), 201)
    assert db.scalar(select(func.count()).select_from(NetworkControlRequest)) == 1


def test_managed_needs_enabled_server_and_an_executor(
    client: TestClient, db: Session, engine: Engine
) -> None:
    asset = _agent_asset(client, db)
    case = _case_with(client, asset)
    url = f"{NR}/incidents/{case['incident_id']}/controls"
    _error(
        client.post(url, json=_spec(asset, execution_mode="managed")),
        409,
        "network_response_disabled",
    )
    _enable(client)
    body = _error(
        client.post(url, json=_spec(asset, execution_mode="managed")),
        409,
        "network_control_executor_unavailable",
    )
    assert body["details"][0]["code"] == "capability_missing"
    # DNS y VLAN nunca se aceptan como gestionados (solo manual).
    assert (
        client.post(
            url,
            json=_spec(
                asset,
                control_type="dns_block_domain",
                execution_mode="managed",
                target={"domain": "malo.example.com"},
                direction=None,
            ),
        ).status_code
        == 422
    )
    # Un activo que no es del caso no se puede usar.
    other = _agent_asset(client, db, ip="192.168.50.99")
    _error(client.post(url, json=_spec(other)), 422, "incident_invalid_reference")


def test_duplicates_idempotency_and_drafts(client: TestClient, db: Session, engine: Engine) -> None:
    asset = _agent_asset(client, db)
    case = _case_with(client, asset)
    url = f"{NR}/incidents/{case['incident_id']}/controls"
    key = "dialog-0001"
    first = _ok(client.post(url, json=_spec(asset, idempotency_key=key, submit=False)), 201)
    again = _ok(client.post(url, json=_spec(asset, idempotency_key=key, submit=False)), 201)
    assert again["id"] == first["id"] and first["state"] == "draft"
    assert db.scalar(select(func.count()).select_from(NetworkControlEvent)) == 1
    submitted = _ok(
        client.post(f"{NR}/controls/{first['id']}/submit", json={"version": first["version"]})
    )
    assert submitted["state"] == "pending_approval"
    listed = _ok(client.get(f"{NR}/controls", params={"state": ["pending_approval"]}))
    assert listed["total"] == 1 and listed["items"][0]["id"] == first["id"]
    # Concurrencia optimista.
    _error(
        client.post(f"{NR}/controls/{first['id']}/cancel", json={"version": first["version"]}),
        409,
        "network_control_conflict",
    )


def test_managed_duplicate_is_refused(client: TestClient, db: Session, engine: Engine) -> None:
    asset = _agent_asset(client, db)
    case = _case_with(client, asset)
    _enable(client)
    db.execute(
        update(Asset).where(Asset.id == asset.id).values(agent_capabilities=["netcontrol_apply"])
    )
    db.commit()
    url = f"{NR}/incidents/{case['incident_id']}/controls"
    first = _ok(client.post(url, json=_spec(asset, execution_mode="managed")), 201)
    assert first["executor_kind"] == "endpoint_agent"
    assert first["target_identity"]["agent_id"] == str(asset.agent_id)
    body = _error(
        client.post(url, json=_spec(asset, execution_mode="managed")),
        409,
        "network_control_duplicate",
    )
    assert body["details"][0]["control_id"] == first["id"]
