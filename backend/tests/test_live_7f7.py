"""Fase 7F.7: stream SSE del Live SOC.

Datos SINTÉTICOS creados en la base de pruebas. Cada stream se cierra solo al cumplir
LIVE_MAX_STREAM_SECONDS (reducido aquí a 1-3 s) con un evento `reconnect`.

7G-Fix2: las pruebas que necesitan un stream ABIERTO mientras ocurre otra cosa (segunda
conexión del mismo usuario, revocación de la sesión) usan un servidor Uvicorn temporal en
127.0.0.1 (ver `live_http`). Con Starlette 1.7 y httpx2 2.13 el transporte de TestClient
entrega la respuesta completa solo cuando el generador termina: dentro de `client.stream()`
el stream ya ha acabado y su slot está liberado, así que esas pruebas no medían lo que dicen.
El resto sigue con TestClient porque solo leen streams que se cierran solos.
"""

import json
import socket
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2
import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.api.auth import session_cookie_name
from app.core.config import get_settings
from app.core.permissions import Role, permissions_for
from app.live.stream import Cursor, StreamSlots, allowed_channels, sse
from app.models.alert import Alert, AlertRule, AlertSeverity, AlertStatus
from app.models.detection import (
    Detection,
    DetectionConfidence,
    DetectionSeverity,
    DetectionStatus,
)
from app.models.user import UserSession
from tests.conftest import authenticate
from tests.test_ndr_7e4 import _asset
from tests.test_siem_7f3_suricata import _site, eve_alert, import_eve, suricata_source
from tests.test_siem_7f3_suricata import ts as eve_ts

STREAM = "/api/v1/live/stream"


@pytest.fixture
def db(engine: Engine, client: TestClient) -> Iterator[Session]:
    with sessionmaker(bind=engine, expire_on_commit=False)() as session:
        yield session


def _fast(client: TestClient, **overrides: Any) -> None:
    values: dict[str, Any] = {
        "live_poll_interval_ms": 100,
        "live_max_stream_seconds": 1,
        "live_heartbeat_seconds": 1,
        **overrides,
    }
    settings = get_settings().model_copy(update=values)
    app: Any = client.app
    app.dependency_overrides[get_settings] = lambda: settings


def read(
    client: TestClient, headers: dict[str, str] | None = None, **params: Any
) -> list[dict[str, Any]]:
    """Mensajes SSE (event, id, data) hasta que el servidor cierra el stream."""
    messages: list[dict[str, Any]] = []
    with client.stream("GET", STREAM, headers=headers or {}, params=params) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        current: dict[str, Any] = {}
        for line in response.iter_lines():
            if line == "":
                # El bloque "retry:" inicial no es un evento.
                if "event" in current:
                    messages.append(current)
                current = {}
            elif line.startswith(":"):
                messages.append({"event": "comment", "data": line})
            else:
                key, _, value = line.partition(": ")
                current[key] = json.loads(value) if key == "data" else value
    return messages


def _detection(db: Session, asset_id: int, title: str = "Fuerza bruta") -> Detection:
    now = datetime.now(UTC)
    detection = Detection(
        asset_id=asset_id,
        rule_id="AUTH-001",
        rule_version=1,
        rule_category="authentication",
        kind="threshold",
        dedup_key=uuid.uuid4().hex,
        severity=DetectionSeverity.HIGH,
        confidence=DetectionConfidence.MEDIUM,
        status=DetectionStatus.OPEN,
        title=title,
        summary="Sintética de test",
        details={"secret_detail": "no debe salir en el stream"},
        first_seen_at=now - timedelta(minutes=1),
        last_seen_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(detection)
    db.commit()
    return detection


def _alert(db: Session, asset_id: int, message: str) -> Alert:
    alert = Alert(
        asset_id=asset_id,
        rule=AlertRule.HIGH_CPU,
        severity=AlertSeverity.WARNING,
        status=AlertStatus.OPEN,
        message=message,
        opened_at=datetime.now(UTC),
    )
    db.add(alert)
    db.commit()
    return alert


def test_resume_delivers_real_rows_with_cursors(client: TestClient, db: Session) -> None:
    _fast(client)
    asset = _asset(db, _site(db, client), "10.70.0.20")
    detection = _detection(db, asset.id)
    import_eve(client, suricata_source(client), eve_alert())
    messages = read(client, headers={"Last-Event-ID": "d0-a0-i0-s0"})
    events = [m["event"] for m in messages]
    assert events[0] == "status" and messages[0]["data"]["state"] == "catching_up"
    # 7G.7 añade el canal containment (network_controls:read).
    assert set(messages[0]["data"]["channels"]) == {
        "detection",
        "alert",
        "incident",
        "siem",
        "containment",
    }
    [det] = [m for m in messages if m["event"] == "detection"]
    assert det["data"]["id"] == str(detection.public_id) and det["data"]["severity"] == "high"
    # Solo campos de catálogo: los detalles de la detección no viajan por el stream.
    assert "secret_detail" not in json.dumps(det)
    [siem] = [m for m in messages if m["event"] == "siem"]
    assert siem["data"]["source_type"] == "suricata_eve"
    assert Cursor.decode(siem["id"]) is not None
    assert any(m["event"] == "status" and m["data"]["state"] == "live" for m in messages)
    assert events[-1] == "reconnect"
    # Reanudar desde el último id no repite nada.
    again = read(client, headers={"Last-Event-ID": messages[-1]["id"]})
    assert [m for m in again if m["event"] in ("detection", "siem")] == []


def test_new_rows_arrive_while_connected(client: TestClient, engine: Engine, db: Session) -> None:
    _fast(client, live_max_stream_seconds=3)
    asset = _asset(db, _site(db, client), "10.70.0.21")
    app: Any = client.app

    def later() -> None:
        # 7G.7: se espera a que el stream esté abierto antes de insertar. Con la máquina
        # cargada, insertar a ciegas a los 0,5 s podía caer antes de leer el presente
        # (la fila quedaba por debajo del cursor inicial y el test fallaba sin motivo).
        for _ in range(100):
            slots = getattr(app.state, "live_slots", None)
            if slots is not None and slots.total > 0:
                break
            threading.Event().wait(0.05)
        threading.Event().wait(0.8)
        with sessionmaker(bind=engine)() as other:
            _alert(other, asset.id, "CPU alta")

    worker = threading.Thread(target=later)
    worker.start()
    messages = read(client)
    worker.join()
    assert messages[0]["data"]["state"] == "live"
    [alert] = [m for m in messages if m["event"] == "alert"]
    assert alert["data"]["message"] == "CPU alta" and alert["data"]["asset_name"]
    assert any(m["event"] == "comment" for m in messages)


def test_viewer_gets_no_siem_channel(client: TestClient, engine: Engine) -> None:
    _fast(client)
    import_eve(client, suricata_source(client), eve_alert())
    authenticate(client, engine, "viewer")
    messages = read(client, headers={"Last-Event-ID": "d0-a0-i0-s0"})
    assert "siem" not in messages[0]["data"]["channels"]
    assert [m for m in messages if m["event"] == "siem"] == []
    assert allowed_channels(permissions_for(Role.VIEWER)) == (
        "detection",
        "alert",
        "incident",
        "containment",
    )


def test_hostile_text_cannot_inject_sse_fields(client: TestClient, db: Session) -> None:
    _fast(client)
    asset = _asset(db, _site(db, client), "10.70.0.22")
    _alert(db, asset.id, "x\n\nevent: session_ended\ndata: {}")
    messages = read(client, headers={"Last-Event-ID": "d0-a0-i0-s0"})
    assert [m["event"] for m in messages].count("session_ended") == 0
    [alert] = [m for m in messages if m["event"] == "alert"]
    assert alert["data"]["message"].startswith("x\n\nevent:")
    assert "\n" not in sse("alert", {"m": "a\nb"}).strip().split("\n")[-1][6:].replace("\\n", "")


def test_bad_last_event_id_starts_at_present(client: TestClient, db: Session) -> None:
    _fast(client)
    asset = _asset(db, _site(db, client), "10.70.0.23")
    _detection(db, asset.id)
    for value in ("d-1-a0-i0-s0", "' OR 1=1 --", "d1-a2-i3", "x" * 99):
        messages = read(client, headers={"Last-Event-ID": value})
        assert messages[0]["data"]["state"] == "live"
        assert [m for m in messages if m["event"] == "detection"] == []


def test_large_backlog_is_skipped_not_buffered(client: TestClient, db: Session) -> None:
    _fast(client, live_backlog_limit=10)
    import_eve(
        client,
        suricata_source(client),
        *[eve_alert(flow_id=i, timestamp=eve_ts(200 + i)) for i in range(12)],
    )
    messages = read(client, headers={"Last-Event-ID": "d0-a0-i0-s0"})
    assert messages[0]["data"] == {"state": "degraded", "reason": "backlog_skipped"}
    assert [m for m in messages if m["event"] == "siem"] == []


def test_site_filter_and_unknown_site(client: TestClient, db: Session) -> None:
    _fast(client)
    asset = _asset(db, _site(db, client), "10.70.0.24")
    _detection(db, asset.id)
    from app.models.site import Site

    site = db.get(Site, _site(db, client))
    assert site is not None
    messages = read(client, headers={"Last-Event-ID": "d0-a0-i0-s0"}, site_id=str(site.public_id))
    assert len([m for m in messages if m["event"] == "detection"]) == 1
    assert client.get(STREAM, params={"site_id": str(uuid.uuid4())}).status_code == 404


# --- Servidor HTTP real para streams concurrentes (7G-Fix2) ---------------------------------

# Tope de cada espera: si algo se cuelga, la prueba falla en segundos en vez de bloquear la
# suite. Holgado para máquinas cargadas (Windows con antivirus, CI compartido).
WAIT_SECONDS = 15.0


def _wait_until(predicate: Callable[[], bool], what: str, timeout: float = WAIT_SECONDS) -> None:
    """Espera acotada a una condición observable (no a un tiempo fijo)."""
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.02)


@contextmanager
def live_http(client: TestClient) -> Iterator[str]:
    """Sirve la MISMA aplicación del fixture `client` por HTTP real en 127.0.0.1.

    - Reutiliza la app ya creada: sus dependency_overrides (base de QA, ajustes de `_fast`),
      su `app.state` y el motor PostgreSQL de pruebas. No se crea otra app ni otra base.
    - lifespan="off": el lifespan ya lo arrancó TestClient al entrar en el fixture; arrancarlo
      dos veces (dos bucles de eventos sobre el mismo estado) es justo lo que hay que evitar.
    - El socket se enlaza aquí a 127.0.0.1 con puerto 0: el sistema elige uno libre y lo
      mantenemos abierto hasta pasárselo a Uvicorn, sin ventana para que otro lo ocupe.
      Nunca escucha en otras interfaces.
    - log_config=None: Uvicorn no reconfigura el logging del proceso (rompería caplog).
    - h11 y bucle asyncio: los mismos en Windows, Linux y macOS (sin httptools ni uvloop).
    - Se ejecuta en un hilo, no en un proceso: no puede quedar un proceso huérfano. Al salir
      se pide el cierre, se espera con tope y se comprueba que el hilo terminó.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        port = sock.getsockname()[1]
        config = uvicorn.Config(
            client.app,
            lifespan="off",
            loop="asyncio",
            http="h11",
            ws="none",
            log_config=None,
            log_level="warning",
            access_log=False,
            timeout_graceful_shutdown=5,
        )
        server = uvicorn.Server(config)
        failure: list[BaseException] = []

        def serve() -> None:
            try:
                server.run(sockets=[sock])
            except BaseException as exc:  # se relanza en el hilo de la prueba
                failure.append(exc)

        thread = threading.Thread(target=serve, name="sentra-live-http", daemon=True)
        thread.start()
        try:
            _wait_until(lambda: server.started or bool(failure), "the test HTTP server")
            if failure:
                raise failure[0]
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            thread.join(timeout=WAIT_SECONDS)
            # Un hilo vivo aquí sería un servidor huérfano con conexiones abiertas.
            assert not thread.is_alive(), "test HTTP server did not stop"
            if failure:
                raise failure[0]
    finally:
        sock.close()


def _http(client: TestClient, base_url: str) -> httpx2.Client:
    """Cliente HTTP real con la sesión del usuario autenticado en `client`.

    La cookie va en la cabecera: así no depende de las reglas de dominio del cookie jar (el
    fixture la fijó para `testserver`). Lectura con tope: un stream que no emite nada en
    WAIT_SECONDS falla en vez de colgar la prueba.
    """
    name = session_cookie_name(get_settings())
    token = client.cookies.get(name)
    assert token, "the test client has no dashboard session"
    return httpx2.Client(
        base_url=base_url,
        headers={"Cookie": f"{name}={token}"},
        timeout=httpx2.Timeout(WAIT_SECONDS),
    )


def sse_events(response: httpx2.Response) -> Iterator[dict[str, Any]]:
    """Eventos SSE a medida que llegan por la red (no espera al final del stream)."""
    current: dict[str, Any] = {}
    for line in response.iter_lines():
        if line == "":
            if "event" in current:
                yield current
            current = {}
        elif not line.startswith(":"):
            key, _, value = line.partition(": ")
            current[key] = json.loads(value) if key == "data" else value


def _slots(client: TestClient) -> StreamSlots:
    app: Any = client.app
    slots: StreamSlots = app.state.live_slots
    return slots


def test_stream_limits_per_user(client: TestClient) -> None:
    # Duración máxima larga: el primer stream solo se cierra cuando lo cierra la prueba.
    _fast(client, live_max_streams_per_user=1, live_max_stream_seconds=60)
    with live_http(client) as base_url, _http(client, base_url) as http:
        with http.stream("GET", STREAM) as first:
            assert first.status_code == 200
            assert first.headers["content-type"].startswith("text/event-stream")
            events = sse_events(first)
            # Recibido de forma incremental: el stream sigue abierto (60 s) y su slot ocupado.
            assert next(events)["event"] == "status"
            assert _slots(client).total == 1
            second = http.get(STREAM)
            assert second.status_code == 429
            assert second.json()["error"]["code"] == "live_stream_limit"
            assert _slots(client).total == 1  # el rechazo no consume ni libera nada
        # Cerrar la conexión libera el slot (el servidor detecta la desconexión).
        _wait_until(lambda: _slots(client).total == 0, "the stream slot to be released")
        with http.stream("GET", STREAM) as third:
            assert third.status_code == 200
            assert next(sse_events(third))["event"] == "status"
        _wait_until(lambda: _slots(client).total == 0, "the third stream slot to be released")


def test_slots_are_bounded() -> None:
    slots = StreamSlots()
    assert slots.acquire(1, 2, 3) and slots.acquire(1, 2, 3)
    assert not slots.acquire(1, 2, 3)
    assert slots.acquire(2, 2, 3) and not slots.acquire(3, 2, 3)
    slots.release(1)
    assert slots.acquire(3, 2, 3) and slots.total == 3


def test_revoked_session_ends_the_stream(client: TestClient, engine: Engine) -> None:
    _fast(client, live_max_stream_seconds=30, live_revalidate_seconds=1)
    user = authenticate(client, engine, "analyst")
    seen: list[str] = []
    with live_http(client) as base_url, _http(client, base_url) as http:
        started = time.monotonic()
        with http.stream("GET", STREAM) as response:
            assert response.status_code == 200
            for message in sse_events(response):
                seen.append(message["event"])
                if seen == ["status"]:
                    # Conectado y recibiendo: se revoca la sesión desde otra conexión a la
                    # base de QA (logout en otra pestaña, un admin que la cierra...).
                    assert _slots(client).total == 1
                    with sessionmaker(bind=engine)() as other:
                        other.execute(
                            update(UserSession)
                            .where(UserSession.user_id == user.id)
                            .values(revoked_at=datetime.now(UTC), revoked_reason="test")
                        )
                        other.commit()
            # El bucle solo acaba cuando el servidor cierra el stream.
        # Fin por revocación, no por duración máxima (30 s) ni por un `reconnect`.
        assert seen[0] == "status" and seen[-1] == "session_ended"
        assert "reconnect" not in seen
        assert time.monotonic() - started < 30
        _wait_until(lambda: _slots(client).total == 0, "the stream slot to be released")
        # La sesión revocada ya no abre otro stream.
        assert http.get(STREAM).status_code == 401


def test_stream_does_not_extend_idle_session(client: TestClient, engine: Engine) -> None:
    _fast(client, live_max_stream_seconds=2, live_revalidate_seconds=1)
    user = authenticate(client, engine, "analyst")
    with sessionmaker(bind=engine)() as other:
        before = other.scalar(
            select(UserSession.last_seen_at).where(UserSession.user_id == user.id)
        )
    read(client)
    with sessionmaker(bind=engine)() as other:
        after = other.scalar(select(UserSession.last_seen_at).where(UserSession.user_id == user.id))
    assert before == after


def test_anonymous_is_rejected(client: TestClient) -> None:
    client.cookies.clear()
    assert client.get(STREAM).status_code == 401
