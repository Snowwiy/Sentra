"""Fase 7G.7: resiliencia del Live SOC (huecos de commit, canal containment) y pruebas de
seguridad transversales de la respuesta de red.

Datos SINTÉTICOS en la base de pruebas. Ninguna prueba toca una red real.
"""

import ast
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.core.permissions import Permission, Role, permissions_for
from app.live.stream import (
    GAP_MAX_PENDING,
    GAP_SCAN_MAX,
    Cursor,
    GapTracker,
    LiveReader,
    allowed_channels,
)
from app.models.detection import (
    Detection,
    DetectionConfidence,
    DetectionSeverity,
    DetectionStatus,
)
from app.models.network_response import NetworkControlEvent
from app.response import playbooks as playbook_module
from tests.test_live_7f7 import _fast, read
from tests.test_network_response_7g1 import (
    NR,
    _agent_asset,
    _case_with,
    _error,
    _login,
    _ok,
    _spec,
    db,
)

__all__ = ["db"]

APP = Path(__file__).resolve().parents[1] / "app"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# --- GapTracker y cursor (piezas puras) -------------------------------------------------------


def test_gap_tracker_recovers_expires_and_is_bounded() -> None:
    clock = Clock()
    gaps = GapTracker(30, clock)
    gaps.add("detection", [5, 6])
    assert gaps.due("detection") == [5, 6]
    gaps.found("detection", [5])
    assert gaps.recovered == 1 and gaps.due("detection") == [6]
    clock.now += 31
    # Pasado el plazo se da por anulado (rollback): no se busca para siempre.
    assert gaps.due("detection") == [] and gaps.expired == 1
    gaps.add("alert", list(range(GAP_MAX_PENDING + 50)))
    assert gaps.size("alert") == GAP_MAX_PENDING
    disabled = GapTracker(0, clock)
    disabled.add("alert", [1])
    assert disabled.size() == 0


def test_cursor_keeps_7f_compatibility() -> None:
    legacy = Cursor.decode("d1-a2-i3-s4")
    assert legacy is not None and legacy.containment == -1
    current = Cursor(1, 2, 3, 4, 5)
    assert current.encode() == "d1-a2-i3-s4-c5"
    assert Cursor.decode(current.encode()) == current
    for bad in ("d1-a2-i3-s4-c", "d1-a2-i3-s4-c5-x", "d1-a2-i3-s4-c-1"):
        assert Cursor.decode(bad) is None


def test_containment_channel_needs_its_permission() -> None:
    without = permissions_for(Role.VIEWER) - {Permission.NETWORK_CONTROLS_READ}
    assert "containment" not in allowed_channels(frozenset(without))
    assert "containment" in allowed_channels(permissions_for(Role.VIEWER))


# --- Huecos de commit con transacciones reales -----------------------------------------------


def _detection(asset_id: int) -> Detection:
    now = datetime.now(UTC)
    return Detection(
        asset_id=asset_id,
        rule_id="AUTH-001",
        rule_version=1,
        rule_category="authentication",
        kind="threshold",
        dedup_key=uuid.uuid4().hex,
        severity=DetectionSeverity.HIGH,
        confidence=DetectionConfidence.MEDIUM,
        status=DetectionStatus.OPEN,
        title="Sintética 7G.7",
        summary="Sintética",
        details={},
        first_seen_at=now - timedelta(minutes=1),
        last_seen_at=now,
        created_at=now,
        updated_at=now,
    )


def test_late_commit_below_the_cursor_is_delivered(
    client: TestClient, db: Session, engine: Engine
) -> None:
    asset = _agent_asset(client, db)
    reader = LiveReader(engine, None)
    cursor = reader.heads()
    gaps = GapTracker(60)
    with Session(bind=engine) as slow, Session(bind=engine) as fast:
        late = _detection(asset.id)
        slow.add(late)
        slow.flush()  # id asignado, sin confirmar
        late_id = late.id
        early = _detection(asset.id)
        fast.add(early)
        fast.flush()
        early_id = early.id
        fast.commit()
        assert late_id < early_id
        first = reader.poll(cursor, ("detection",), gaps)
        assert [i.id for i in first.items] == [early_id]
        cursor.detection = early_id
        assert late_id in gaps.due("detection")
        slow.commit()
    second = reader.poll(cursor, ("detection",), gaps)
    # La fila confirmada tarde llega aunque su id sea menor que el cursor.
    assert [i.id for i in second.items] == [late_id]
    assert gaps.recovered == 1 and gaps.size("detection") == 0
    # Sin seguimiento (7F) se habría perdido.
    assert reader.poll(Cursor(early_id, 0, 0, 0, 0), ("detection",)).items == []


def test_rolled_back_ids_expire_and_wide_ranges_are_not_scanned(
    client: TestClient, db: Session, engine: Engine
) -> None:
    asset = _agent_asset(client, db)
    reader = LiveReader(engine, None)
    cursor = reader.heads()
    clock = Clock()
    gaps = GapTracker(5, clock)
    with Session(bind=engine) as aborted:
        lost = _detection(asset.id)
        aborted.add(lost)
        aborted.flush()
        aborted.rollback()
    db.add(_detection(asset.id))
    db.commit()
    result = reader.poll(cursor, ("detection",), gaps)
    cursor.detection = result.items[-1].id
    assert gaps.size("detection") == 1
    clock.now += 6
    assert reader.poll(cursor, ("detection",), gaps).items == []
    assert gaps.size("detection") == 0 and gaps.expired == 1
    # Un salto de más de GAP_SCAN_MAX ids entre lecturas no se recorre id a id.
    with Session(bind=engine) as s:
        reader._record_gaps(s, "detection", 0, GAP_SCAN_MAX + 5, gaps)
    assert gaps.scan_skipped == 1 and gaps.size("detection") == 0


# --- Canal containment ------------------------------------------------------------------------


def test_containment_channel_streams_state_changes_without_details(
    client: TestClient, db: Session, engine: Engine
) -> None:
    asset = _agent_asset(client, db)
    case = _case_with(client, asset)
    reader = LiveReader(engine, None)
    cursor = reader.heads()
    analyst = _login(client, engine, "analyst", "ana-7g7")
    created = _ok(
        analyst.post(f"{NR}/incidents/{case['incident_id']}/controls", json=_spec(asset)), 201
    )
    result = reader.poll(cursor, ("containment",), GapTracker(60))
    [item] = [i for i in result.items if i.payload["id"] == created["id"]]
    assert item.payload["to_state"] == "pending_approval"
    assert item.payload["incident_number"] == case["number"]
    # Ni detalles, ni objetivo completo, ni justificación: lo que la bandeja ya enseña.
    assert set(item.payload) == {
        "id",
        "incident_id",
        "incident_number",
        "control_type",
        "kind",
        "from_state",
        "to_state",
        "state",
        "summary",
        "actor",
        "at",
    }
    # Filtro de site: otro site no ve el control.
    other_site = (asset.site_id or 0) + 10_000
    assert LiveReader(engine, other_site).poll(cursor, ("containment",)).items == []
    assert LiveReader(engine, asset.site_id).poll(cursor, ("containment",)).items


def test_stream_resumes_a_7f_cursor_and_sends_containment(
    client: TestClient, db: Session, engine: Engine
) -> None:
    _fast(client, live_max_stream_seconds=2)
    asset = _agent_asset(client, db)
    case = _case_with(client, asset)
    head = int(
        db.scalar(select(NetworkControlEvent.id).order_by(NetworkControlEvent.id.desc()).limit(1))
        or 0
    )
    _ok(client.post(f"{NR}/incidents/{case['incident_id']}/controls", json=_spec(asset)), 201)
    # Un cursor de 7F (sin -c) no reenvía el historial de controles ni degrada el stream.
    legacy = read(client, headers={"Last-Event-ID": "d0-a0-i0-s0"})
    assert legacy[0]["data"]["state"] in ("catching_up", "degraded")
    assert "containment" in legacy[0]["data"]["channels"]
    assert not [m for m in legacy if m["event"] == "containment"]
    # Con el cursor nuevo llega el cambio de estado.
    messages = read(client, headers={"Last-Event-ID": f"d0-a0-i0-s0-c{head}"})
    [event] = [m for m in messages if m["event"] == "containment"]
    assert event["data"]["to_state"] == "pending_approval"
    assert Cursor.decode(event["id"]) is not None
    assert int(event["id"].rsplit("-c", 1)[1]) > head


# --- Seguridad transversal -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("role", "method", "path", "body"),
    [
        ("viewer", "post", "/incidents/{case}/controls", "spec"),
        ("viewer", "post", "/incidents/{case}/drafts", "drafts"),
        ("analyst", "post", "/controls/{control}/approve", "approve"),
        ("analyst", "post", "/controls/{control}/dispatch", "version"),
        ("analyst", "post", "/controls/{control}/simulate", "version"),
        ("analyst", "post", "/controls/{control}/revert", "note"),
        ("analyst", "post", "/controls/{control}/manual-report", "report"),
        ("analyst", "post", "/protected-ranges", "range"),
        ("analyst", "get", "/adapters", None),
        ("analyst", "post", "/adapters", "adapter"),
    ],
)
def test_rbac_keeps_decisions_and_execution_away_from_requesters(
    client: TestClient,
    db: Session,
    engine: Engine,
    role: str,
    method: str,
    path: str,
    body: str | None,
) -> None:
    asset = _agent_asset(client, db)
    case = _case_with(client, asset)
    control = _ok(
        client.post(f"{NR}/incidents/{case['incident_id']}/controls", json=_spec(asset)), 201
    )
    bodies: dict[str, Any] = {
        "spec": _spec(asset),
        "drafts": {"scenario": "ioc_ip", "execution_mode": "manual", "duration_minutes": 60},
        "approve": {"version": control["version"], "material_hash": control["material_hash"]},
        "version": {"version": control["version"]},
        "note": {"version": control["version"], "note": "prueba de permisos"},
        "report": {"version": control["version"], "outcome": "applied", "note": "prueba"},
        "range": {"cidr": "10.0.0.0/8", "kind": "critical", "label": "Prueba"},
        "adapter": {
            "site_id": str(uuid.uuid4()),
            "kind": "opnsense",
            "name": "x",
            "base_url": "https://fw.lab.example",
            "table_name": "sentra_block",
        },
    }
    user = _login(client, engine, role, f"{role}-{uuid.uuid4().hex[:6]}")
    url = NR + path.format(case=case["incident_id"], control=control["id"])
    kwargs = {"json": bodies[body]} if body else {}
    response = getattr(user, method)(url, **kwargs)
    assert response.status_code == 403, response.text


def test_anonymous_requests_are_refused(client: TestClient) -> None:
    anonymous = TestClient(client.app)
    _error(anonymous.get(f"{NR}/controls"), 401, "not_authenticated")


FORBIDDEN_FIELDS = {
    "command",
    "script",
    "shell",
    "args",
    "exec",
    "path",
    "method",
    "headers",
    "body",
}


def test_request_schemas_are_closed(client: TestClient) -> None:
    """Ningún contrato 7G acepta comandos, rutas HTTP ni campos libres de un usuario o IA."""
    schemas = client.app.openapi()["components"]["schemas"]  # type: ignore[attr-defined]
    names = [
        "ControlCreate",
        "ControlUpdate",
        "ControlPreviewIn",
        "AdapterCreate",
        "AdapterUpdate",
        "DraftsRequest",
        "ManualReport",
    ]
    for name in names:
        schema = schemas[name]
        props = set(schema.get("properties", {}))
        assert not props & FORBIDDEN_FIELDS, (name, props & FORBIDDEN_FIELDS)
        assert schema.get("additionalProperties") is False, name


def test_playbooks_never_contain_disruptive_steps() -> None:
    from app.response import catalog as action_catalog

    for playbook in playbook_module.BUILTIN_PLAYBOOKS:
        for step in playbook.steps:
            action = action_catalog.get_action(step["action_id"])
            assert action is not None
            assert action.category not in ("containment", "forensic"), (playbook.key, step)
        if playbook.key.startswith("contain_"):
            last = playbook.steps[-1]
            assert last["action_id"] == "prepare_network_containment"
            # El escenario es fijo; ningún evento puede rellenar parámetros.
            assert set(last.get("params", last.get("parameters", {}))) == {"scenario"}


def test_ai_layer_cannot_reach_network_response() -> None:
    """La IA explica y propone; ningún módulo de IA importa la respuesta de red."""
    roots = [APP / "ai", *sorted(APP.glob("services/ai*"))]
    for root in roots:
        files = [root] if root.is_file() else sorted(root.rglob("*.py"))
        for file in files:
            tree = ast.parse(file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    assert "netresponse" not in node.module, file
                    assert "network_response" not in node.module, file
