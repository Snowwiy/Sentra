"""Fase 7G.5: SOAR de contención (propuestas por escenario, borradores y playbooks).

La evidencia se inserta directamente en el caso (copias de TI, anomalías NDR y eventos SIEM
añadidos) para probar las reglas fijas por escenario sin sensores ni fuentes reales. Ninguna
prueba aplica nada: se comprueba precisamente que todo queda en borrador.
"""

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.case_operations import NetworkControlRequest
from app.models.incident import Incident, IncidentThreatMatch
from app.models.ndr import NdrAnomaly
from app.models.response import AgentCommand
from app.models.siem import IncidentSiemEvent
from app.netresponse import endpoint, soar
from app.netresponse.states import legacy_status
from app.response.playbooks import BUILTIN_PLAYBOOKS, validate_steps
from tests.test_network_response_7g1 import NR, _agent_asset, _case_with, _error, _login, _ok, db
from tests.test_response import R

__all__ = ["db"]

C2 = "203.0.113.66"
BRUTE = "198.51.100.77"
BEACON = "203.0.113.88"
SIEM_SRC = "198.51.100.99"


def _incident(db: Session, case: dict[str, Any]) -> Incident:
    return db.scalars(select(Incident).where(Incident.public_id == UUID(case["incident_id"]))).one()


def _evidence(db: Session, incident: Incident, asset: Asset) -> None:
    now = datetime.now(UTC)
    for observation, value, classification in (
        ("connection_remote_ip", C2, "malicious"),
        ("auth_source_ip", BRUTE, "malicious"),
        # Interna o no maliciosa: nunca se propone.
        ("connection_remote_ip", "10.20.0.9", "malicious"),
        ("connection_remote_ip", "203.0.113.200", "suspicious"),
    ):
        db.add(
            IncidentThreatMatch(
                incident_id=incident.id,
                match_id=None,
                match_public_id=uuid4(),
                indicator_type="ipv4",
                indicator_value=value,
                classification=classification,
                confidence="high",
                source_name="local",
                source_trust="trusted",
                observation_type=observation,
                observed_value=value,
                asset_name=asset.display_name,
                source="manual",
                attached_at=now,
            )
        )
    for rule, verdict, evidence in (
        ("NDR-BEH-003", "suspicious", {"dst_ip": BEACON}),
        ("NDR-DNS-002", "suspicious", {"parent": "t.bad.example"}),
        # Un hecho "observed" no justifica un bloqueo.
        ("NDR-BEH-003", "observed", {"dst_ip": "203.0.113.250"}),
    ):
        db.add(
            NdrAnomaly(
                site_id=asset.site_id,
                rule_id=rule,
                category="behavior",
                verdict=verdict,
                severity="high",
                dedup_key=f"{rule}:{uuid4().hex}",
                subject_ip=asset.primary_ip,
                asset_id=asset.id,
                title=rule,
                summary=rule,
                evidence=evidence,
                first_seen=now,
                last_seen=now,
            )
        )
    for severity, category, src in (
        ("high", "authentication", SIEM_SRC),
        ("low", "network", "203.0.113.240"),
    ):
        snapshot = {
            "severity": severity,
            "category": category,
            "src_ip": src,
            "dst_ip": asset.primary_ip,
        }
        db.add(
            IncidentSiemEvent(
                incident_id=incident.id,
                event_id=None,
                event_public_id=uuid4(),
                source_name="fw",
                source_type="syslog",
                event_type="auth_failure",
                observed_at=now,
                evidence_hash="0" * 64,
                snapshot=snapshot,
                snapshot_sha256=hashlib.sha256(repr(snapshot).encode()).hexdigest(),
                attached_at=now,
                attached_by="test",
            )
        )
    db.commit()


def _setup(client: TestClient, db: Session) -> tuple[Asset, dict[str, Any], Incident]:
    asset = _agent_asset(client, db, ip="192.168.70.10")
    case = _case_with(client, asset)
    incident = _incident(db, case)
    _evidence(db, incident, asset)
    return asset, case, incident


def _targets(items: list[dict[str, Any]]) -> set[tuple[str, str, str | None]]:
    return {
        (i["control_type"], str(next(iter(i["target"].values()))), i["direction"]) for i in items
    }


def test_each_scenario_uses_only_its_fixed_evidence(client: TestClient, db: Session) -> None:
    _, case, _ = _setup(client, db)

    def proposals(scenario: str) -> list[dict[str, Any]]:
        body = _ok(
            client.get(
                f"{NR}/incidents/{case['incident_id']}/proposals", params={"scenario": scenario}
            )
        )
        assert body["scenario"] == scenario and body["scenario_name"]
        items: list[dict[str, Any]] = body["items"]
        return items

    assert _targets(proposals("ioc_ip")) == {
        ("endpoint_block_ip", C2, "outbound"),
        ("perimeter_block_ip", C2, None),
    }
    assert _targets(proposals("unauthorized_access")) == {
        ("endpoint_block_ip", BRUTE, "inbound"),
        ("endpoint_block_ip", SIEM_SRC, "inbound"),
    }
    assert _targets(proposals("persistent_comms")) == {
        ("endpoint_block_ip", BEACON, "outbound"),
        ("perimeter_block_ip", BEACON, None),
    }
    assert _targets(proposals("dns_anomaly")) == {("dns_block_domain", "t.bad.example", None)}
    assert _targets(proposals("siem_high_priority")) == {
        ("endpoint_block_ip", SIEM_SRC, "inbound"),
    }
    compromise = _targets(proposals("endpoint_compromise"))
    assert ("manual_containment", "switch_port_disabled", None) in compromise
    assert ("endpoint_block_ip", C2, "outbound") in compromise
    # Nunca direcciones internas, ni "observed", ni no maliciosas.
    every = set().union(*(_targets(proposals(s)) for s in soar.SCENARIOS))
    for never in ("10.20.0.9", "203.0.113.200", "203.0.113.250", "203.0.113.240"):
        assert all(never != t[1] for t in every)
    assert (
        client.get(
            f"{NR}/incidents/{case['incident_id']}/proposals", params={"scenario": "nuke"}
        ).status_code
        == 422
    )


def test_drafts_never_submit_or_apply_and_fall_back_to_manual(
    client: TestClient, db: Session, engine: Engine
) -> None:
    _, case, incident = _setup(client, db)
    analyst = _login(client, engine, "analyst", "ana-7g5a")
    viewer = _login(client, engine, "viewer", "viewer-7g5a")
    url = f"{NR}/incidents/{case['incident_id']}/drafts"
    _error(viewer.post(url, json={"scenario": "ioc_ip"}), 403, "permission_denied")
    # Respuesta de red apagada: lo gestionado no está disponible y queda como plan manual.
    result = _ok(analyst.post(url, json={"scenario": "ioc_ip", "execution_mode": "managed"}), 201)
    assert result["created"] == 2
    assert {i["execution_mode"] for i in result["items"]} == {"manual"}
    db.expire_all()
    rows = db.scalars(
        select(NetworkControlRequest).where(NetworkControlRequest.incident_id == incident.id)
    ).all()
    assert {r.state for r in rows} == {"draft"}
    assert all(r.justification.startswith("Propuesta SOAR") for r in rows)
    assert db.scalar(select(func.count(AgentCommand.id))) == 0
    # Repetirlo no duplica controles vivos.
    again = _ok(analyst.post(url, json={"scenario": "ioc_ip"}), 201)
    assert again["created"] == 0
    assert {i["skipped"] for i in again["items"]} == {"already_proposed"}
    # Solo las propuestas elegidas.
    picked = _ok(
        analyst.post(
            url,
            json={
                "scenario": "persistent_comms",
                "proposal_ids": [
                    p
                    for p in (
                        i["proposal_id"]
                        for i in _ok(
                            analyst.get(
                                f"{NR}/incidents/{case['incident_id']}/proposals",
                                params={"scenario": "persistent_comms"},
                            )
                        )["items"]
                    )
                    if p.startswith("endpoint:")
                ],
            },
        ),
        201,
    )
    assert picked["created"] == 1


def test_protected_addresses_are_skipped_not_forced(
    client: TestClient, db: Session, engine: Engine
) -> None:
    _, case, _ = _setup(client, db)
    _ok(
        client.post(
            f"{NR}/protected-ranges",
            json={"cidr": f"{C2}/32", "kind": "critical", "label": "Proveedor crítico"},
        ),
        201,
    )
    result = _ok(
        client.post(f"{NR}/incidents/{case['incident_id']}/drafts", json={"scenario": "ioc_ip"}),
        201,
    )
    assert result["created"] == 0
    assert {i["skipped"] for i in result["items"]} == {"network_control_protected_address"}


def test_contain_playbooks_only_prepare_drafts(
    client: TestClient, db: Session, engine: Engine
) -> None:
    keys = {p.key for p in BUILTIN_PLAYBOOKS if p.key.startswith("contain_")}
    assert keys == {f"contain_{s}" for s in soar.SCENARIOS}
    for playbook in BUILTIN_PLAYBOOKS:
        if playbook.key.startswith("contain_"):
            validated = validate_steps(list(playbook.steps))
            # Todo de riesgo bajo: el playbook no puede aplicar nada.
            assert validated.risk_level == "low"
            assert validated.steps[-1]["action_id"] == "prepare_network_containment"
    asset, case, incident = _setup(client, db)
    analyst = _login(client, engine, "analyst", "ana-7g5b")
    items = _ok(analyst.get(f"{R}/playbooks"))["items"]
    playbook = next(p for p in items if p["key"] == "contain_persistent_comms")
    run = _ok(
        analyst.post(
            f"{R}/playbooks/{playbook['playbook_id']}/execute",
            json={"target_id": str(asset.public_id), "incident_id": case["incident_id"]},
        )
    )
    final = _ok(analyst.get(f"{R}/runs/{run['run_id']}"))
    assert final["status"] == "succeeded", final
    db.expire_all()
    rows = db.scalars(
        select(NetworkControlRequest).where(NetworkControlRequest.incident_id == incident.id)
    ).all()
    assert rows and {r.state for r in rows} == {"draft"}
    # Fuera de un caso, la acción se bloquea antes de hacer nada.
    blocked = analyst.post(
        f"{R}/executions",
        json={
            "action_id": "prepare_network_containment",
            "target_id": str(asset.public_id),
            "parameters": {"scenario": "ioc_ip"},
        },
    )
    assert blocked.status_code == 409, blocked.text
    assert "incident_required" in blocked.text


def test_expired_endpoint_control_without_confirmation_becomes_unknown(
    client: TestClient, db: Session
) -> None:
    asset = _agent_asset(client, db, ip="192.168.70.20")
    case = _case_with(client, asset)
    incident = _incident(db, case)
    now = datetime.now(UTC)
    control = NetworkControlRequest(
        incident_id=incident.id,
        control_type="endpoint_block_ip",
        target={"address": C2},
        direction="outbound",
        asset_id=asset.id,
        scope_label=asset.display_name,
        justification="Prueba de caducidad sin confirmación",
        status=legacy_status("applied"),
        requested_by="test",
        created_at=now,
        updated_at=now,
        contract_version=2,
        execution_mode="managed",
        state="applied",
        executor_kind="endpoint_agent",
        duration_minutes=60,
        active_until=now - timedelta(hours=2),
        attempts=1,
    )
    db.add(control)
    db.commit()
    counts = endpoint.sweep(db)
    assert counts["unknown"] == 1
    db.expire_all()
    row = db.get(NetworkControlRequest, control.id)
    assert row is not None and row.state == "unknown"
    assert (row.result or {}).get("error_code") == "expiry_unconfirmed"


@pytest.mark.parametrize("scenario", ["ioc_ip", "dns_anomaly"])
def test_proposals_have_no_side_effects(client: TestClient, db: Session, scenario: str) -> None:
    _, case, incident = _setup(client, db)
    before = db.scalar(select(func.count(NetworkControlRequest.id)))
    _ok(
        client.get(f"{NR}/incidents/{case['incident_id']}/proposals", params={"scenario": scenario})
    )
    db.expire_all()
    assert db.scalar(select(func.count(NetworkControlRequest.id))) == before
    del incident


def test_unknown_scenario_is_rejected_by_the_engine(db: Session) -> None:
    with pytest.raises(ValueError):
        soar.propose(db, Incident(), "run_shell")
