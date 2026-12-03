"""Fase 7G.4: adaptadores perimetrales (OPNsense experimental) y su ejecutor.

Ningún firewall real: el cliente HTTPS se prueba contra un servidor TLS local con un
certificado generado en el test, y el ejecutor con un adaptador falso. La allowlist y las
comprobaciones anti-SSRF se prueban sin red.
"""

import datetime as dt
import ipaddress
import json
import ssl
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar
from uuid import UUID

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.audit import AuditEvent
from app.models.case_operations import NetworkControlRequest
from app.models.network_response import NetworkAdapter
from app.netresponse import adapters, perimeter
from app.netresponse.adapters import AdapterError, AdapterResult
from app.netresponse.adapters import http as adapter_http
from app.netresponse.adapters.http import Allowlist, HttpsJsonClient, check_base_url
from app.netresponse.adapters.opnsense import OpnsenseAdapter
from tests.test_network_response_7g1 import (
    API,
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
from tests.test_network_response_7g2 import _approve

__all__ = ["db"]

ALLOW = "fw.lab.example, 192.0.2.0/24"


# --- Allowlist y URL (anti-SSRF, sin red) ----------------------------------------------------


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("http://fw.lab.example", "https_required"),
        ("ftp://fw.lab.example", "https_required"),
        ("https://user:pw@fw.lab.example", "invalid_url"),
        ("https://fw.lab.example/?x=1", "invalid_url"),
        ("https://fw.lab.example/#a", "invalid_url"),
        ("https://other.example", "host_not_allowed"),
        ("https://fw.lab.example.evil.test", "host_not_allowed"),
        ("https://198.51.100.1", "host_not_allowed"),
        ("https://127.0.0.1", "host_not_allowed"),
        ("https://169.254.169.254", "host_not_allowed"),
        ("https://[::1]", "host_not_allowed"),
        ("https://fw.lab.example:99999", "invalid_url"),
        ("https://fw.lab.example/a b", "invalid_url"),
    ],
)
def test_adapter_urls_are_https_and_allowlisted(url: str, code: str) -> None:
    with pytest.raises(AdapterError) as err:
        check_base_url(url, Allowlist.parse(ALLOW))
    assert err.value.code == code


def test_allowlist_accepts_exact_names_and_networks_only() -> None:
    allow = Allowlist.parse(ALLOW)
    assert check_base_url("https://fw.lab.example:8443/", allow).port == 8443
    assert check_base_url("https://192.0.2.10", allow).host == "192.0.2.10"
    with pytest.raises(AdapterError) as err:
        check_base_url("https://fw.lab.example", Allowlist.parse(""))
    assert err.value.code == "host_not_allowed"
    with pytest.raises(ValueError):
        Allowlist.parse("fw lab")
    # Aunque una red de la allowlist cubra loopback o metadatos, nunca se permiten.
    with pytest.raises(AdapterError):
        check_base_url("https://127.0.0.1", Allowlist.parse("127.0.0.0/8"))


def test_names_resolving_to_forbidden_addresses_are_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allow = Allowlist.parse(ALLOW)
    endpoint = check_base_url("https://fw.lab.example", allow)

    def fake(host: str, port: int, **_: Any) -> list[Any]:
        return [(None, None, None, "", ("169.254.169.254", port))]

    monkeypatch.setattr("socket.getaddrinfo", fake)
    with pytest.raises(AdapterError) as err:
        adapter_http.resolve(endpoint, allow)
    assert err.value.code == "host_not_allowed"


# --- Cliente HTTPS contra un servidor TLS local ----------------------------------------------


def _cert(tmp_path: Path) -> tuple[Path, Path, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sentra-test-fw")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    cert_file, key_file = tmp_path / "fw.crt", tmp_path / "fw.key"
    cert_file.write_text(pem)
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_file, key_file, pem


class _Handler(BaseHTTPRequestHandler):
    seen: ClassVar[list[dict[str, Any]]] = []

    def log_message(self, *args: Any) -> None:  # silencio en los tests
        pass

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        _Handler.seen.append(
            {
                "method": self.command,
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "body": body,
            }
        )
        if self.path.endswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "https://169.254.169.254/")
            self.end_headers()
            return
        if self.path.endswith("/denied"):
            self.send_response(401)
            self.end_headers()
            return
        if self.path.endswith("/big"):
            payload = b'"' + b"x" * (adapter_http.MAX_RESPONSE_BYTES + 10) + b'"'
        else:
            payload = json.dumps({"status": "done"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        self._answer()

    def do_POST(self) -> None:
        self._answer()


@pytest.fixture
def tls_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[int, str]]:
    # Solo en este test se permite loopback (el servidor falso escucha en 127.0.0.1).
    monkeypatch.setattr(adapter_http, "forbidden", lambda address: None)
    cert_file, key_file, pem = _cert(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _Handler.seen = []
    try:
        yield server.server_address[1], pem
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def _client(port: int, ca_pem: str | None) -> HttpsJsonClient:
    return HttpsJsonClient(
        f"https://127.0.0.1:{port}",
        Allowlist.parse("127.0.0.1/32"),
        username="api-key-123",
        password="api-secret-456",
        ca_pem=ca_pem,
        timeout=5,
    )


def test_https_client_is_strict_and_never_follows_redirects(
    tls_server: tuple[int, str],
) -> None:
    port, pem = tls_server
    # Sin la CA del firewall: el certificado no se acepta (nunca se desactiva TLS).
    with pytest.raises(AdapterError) as err:
        _client(port, None).request("GET", "/api/x")
    assert err.value.code == "tls_error"
    client = _client(port, pem)
    assert client.request("POST", "/api/x", {"address": "203.0.113.7"}) == {"status": "done"}
    request = _Handler.seen[-1]
    assert request["auth"].startswith("Basic ")
    assert json.loads(request["body"]) == {"address": "203.0.113.7"}
    for path, code in (
        ("/redirect", "redirect_refused"),
        ("/denied", "auth_failed"),
        ("/big", "response_too_large"),
    ):
        with pytest.raises(AdapterError) as err:
            client.request("GET", path)
        assert err.value.code == code
        # Ningún mensaje de error lleva la credencial.
        assert "api-secret-456" not in str(err.value)
    with pytest.raises(AdapterError):
        client.request("DELETE", "/api/x")


# --- Adaptador OPNsense con un cliente falso -------------------------------------------------


class FakeClient:
    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.calls: list[tuple[str, str, Any]] = []

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        self.calls.append((method, path, body))
        answer = self.answers.get(path.rsplit("/", 2)[-2])
        if isinstance(answer, Exception):
            raise answer
        return answer


def test_opnsense_maps_only_the_documented_answers() -> None:
    fake = FakeClient({"add": {"status": "done"}, "delete": {"status": "done"}, "list": {}})
    adapter = OpnsenseAdapter(fake, "Sentra_Block")  # type: ignore[arg-type]
    assert adapter.add("203.0.113.7") == AdapterResult("added", "done")
    assert fake.calls[-1] == (
        "POST",
        "/api/firewall/alias_util/add/Sentra_Block",
        {"address": "203.0.113.7"},
    )
    assert adapter.remove("203.0.113.7") == AdapterResult("removed", "done")
    # El formato de la lista no está confirmado: nunca se afirma nada.
    assert adapter.contains("203.0.113.7") is None
    adapter.test()
    for status, outcome in (
        ("failed", "failed"),
        ("not_an_address", "rejected"),
        ("weird", "unknown"),
    ):
        fake.answers["add"] = {"status": status}
        assert adapter.add("203.0.113.7").outcome == outcome
    fake.answers["add"] = ["no", "dict"]
    assert adapter.add("203.0.113.7").outcome == "unknown"
    # El alias nunca puede salir de su segmento de ruta.
    evil = OpnsenseAdapter(fake, "../../core")  # type: ignore[arg-type]
    evil.add("203.0.113.7")
    last_path: str = fake.calls[-1][1]
    assert last_path == "/api/firewall/alias_util/add/..%2F..%2Fcore"


def test_unsupported_kinds_are_declared_with_a_reason() -> None:
    by_kind = {k.kind: k for k in adapters.KINDS}
    assert by_kind["opnsense"].support == "experimental"
    assert by_kind["opnsense"].can_verify is False
    assert by_kind["pfsense"].support == "unsupported"
    assert by_kind["dns"].support == "unsupported"
    assert frozenset({"opnsense"}) == adapters.IMPLEMENTED


# --- API y ejecutor ----------------------------------------------------------------------


@pytest.fixture
def adapter_key(tmp_path: Path) -> Path:
    from app import cli

    path = tmp_path / "keys" / "adapters.keys"
    path.parent.mkdir(mode=0o700)
    assert cli._adapter_keygen(str(path), "a1", add=False) == 0
    return path


class FakeAdapter:
    kind = "opnsense"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.add_result: AdapterResult | AdapterError = AdapterResult("added", "done")
        self.remove_result: AdapterResult | AdapterError = AdapterResult("removed", "done")
        self.contains_result: bool | None = None

    def test(self) -> None:
        self.calls.append(("test", ""))

    def add(self, address: str) -> AdapterResult:
        self.calls.append(("add", address))
        if isinstance(self.add_result, AdapterError):
            raise self.add_result
        return self.add_result

    def remove(self, address: str) -> AdapterResult:
        self.calls.append(("remove", address))
        if isinstance(self.remove_result, AdapterError):
            raise self.remove_result
        return self.remove_result

    def contains(self, address: str) -> bool | None:
        return self.contains_result


@pytest.fixture
def fake_adapter(monkeypatch: pytest.MonkeyPatch) -> FakeAdapter:
    fake = FakeAdapter()

    def build(session: Session, settings: Settings, adapter: NetworkAdapter) -> FakeAdapter:
        # Se comprueba igualmente que la credencial descifra con la clave y el AAD correctos.
        perimeter.adapter_box(settings)
        return fake

    monkeypatch.setattr(perimeter, "build_adapter", build)
    return fake


def _settings_with(client: TestClient, key: Path) -> None:
    _enable(
        client,
        network_adapter_key_file=str(key),
        network_adapter_allowed_hosts=ALLOW,
    )


def _ready_adapter(client: TestClient, site_id: str, name: str = "OPNsense lab") -> dict[str, Any]:
    created = _ok(
        client.post(
            f"{NR}/adapters",
            json={
                "site_id": site_id,
                "kind": "opnsense",
                "name": name,
                "base_url": "https://fw.lab.example/",
                "table_name": "Sentra_Block",
            },
        ),
        201,
    )
    assert created["enabled"] is False and created["health"] == "untested"
    cred = _ok(
        client.put(
            f"{NR}/adapters/{created['id']}/credential",
            json={"version": created["version"], "key": "key-ABCDEFGH", "secret": "sec-ZYXWVUTS"},
        )
    )
    tested = _ok(
        client.post(f"{NR}/adapters/{created['id']}/test", json={"version": cred["version"]})
    )
    assert tested["health"] == "healthy"
    return _ok(
        client.post(f"{NR}/adapters/{created['id']}/enable", json={"version": tested["version"]})
    )


def _default_site(client: TestClient) -> str:
    sites = _ok(client.get(f"{API}/sites"))
    items = sites["items"] if isinstance(sites, dict) else sites
    return str(next(s["site_id"] for s in items if s.get("is_default")))


def test_adapter_admin_flow_redacts_credentials(
    client: TestClient, db: Session, engine: Engine, adapter_key: Path, fake_adapter: FakeAdapter
) -> None:
    _settings_with(client, adapter_key)
    site_id = _default_site(client)
    analyst = _login(client, engine, "analyst", "ana-7g4a")
    _error(analyst.get(f"{NR}/adapters"), 403, "permission_denied")
    # Destino fuera de la allowlist o sin https: 422 al guardar.
    for url in ("http://fw.lab.example", "https://evil.example", "https://169.254.169.254"):
        body = {
            "site_id": site_id,
            "kind": "opnsense",
            "name": "x",
            "base_url": url,
            "table_name": "Sentra_Block",
        }
        _error(client.post(f"{NR}/adapters", json=body), 422, "network_adapter_invalid")
    bad_alias = {
        "site_id": site_id,
        "kind": "opnsense",
        "name": "x",
        "base_url": "https://fw.lab.example",
        "table_name": "../x",
    }
    assert client.post(f"{NR}/adapters", json=bad_alias).status_code == 422
    adapter = _ready_adapter(client, site_id)
    assert adapter["enabled"] is True and adapter["has_credential"] is True
    assert adapter["credential_key_id"] == "a1"
    raw = json.dumps(_ok(client.get(f"{NR}/adapters")))
    assert "key-ABCDEFGH" not in raw and "sec-ZYXWVUTS" not in raw
    row = db.scalars(
        select(NetworkAdapter).where(NetworkAdapter.public_id == UUID(adapter["id"]))
    ).one()
    assert row.secret_blob and "sec-ZYXWVUTS" not in row.secret_blob
    audits = db.scalars(select(AuditEvent).where(AuditEvent.action.like("network_adapter_%"))).all()
    assert {a.action for a in audits} >= {
        "network_adapter_created",
        "network_adapter_credential_set",
        "network_adapter_tested",
        "network_adapter_enabled",
    }
    assert "sec-ZYXWVUTS" not in json.dumps([a.details for a in audits], default=str)
    # Un segundo adaptador habilitado en el mismo site: conflicto.
    other = _ok(
        client.post(
            f"{NR}/adapters",
            json={
                "site_id": site_id,
                "kind": "opnsense",
                "name": "Otro",
                "base_url": "https://192.0.2.5",
                "table_name": "Sentra_Block",
            },
        ),
        201,
    )
    cred = _ok(
        client.put(
            f"{NR}/adapters/{other['id']}/credential",
            json={"version": 1, "key": "key-11111111", "secret": "sec-22222222"},
        )
    )
    tested = _ok(
        client.post(f"{NR}/adapters/{other['id']}/test", json={"version": cred["version"]})
    )
    _error(
        client.post(f"{NR}/adapters/{other['id']}/enable", json={"version": tested["version"]}),
        409,
        "network_adapter_conflict",
    )
    # Rotar la credencial deja el adaptador sin probar (no utilizable hasta otra prueba).
    rotated = _ok(
        client.put(
            f"{NR}/adapters/{adapter['id']}/credential",
            json={"version": adapter["version"], "key": "key-33333333", "secret": "sec-44444444"},
        )
    )
    assert rotated["health"] == "untested"


def test_adapter_test_failure_marks_it_unhealthy(
    client: TestClient, adapter_key: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _settings_with(client, adapter_key)
    site_id = _default_site(client)
    created = _ok(
        client.post(
            f"{NR}/adapters",
            json={
                "site_id": site_id,
                "kind": "opnsense",
                "name": "x",
                "base_url": "https://fw.lab.example",
                "table_name": "Sentra_Block",
            },
        ),
        201,
    )
    # Sin credencial: la prueba falla limpia y no se puede habilitar.
    tested = _ok(client.post(f"{NR}/adapters/{created['id']}/test", json={"version": 1}))
    assert tested["health"] == "error" and tested["health_code"] == "credential_missing"
    _error(
        client.post(f"{NR}/adapters/{created['id']}/enable", json={"version": tested["version"]}),
        409,
        "network_adapter_not_ready",
    )


def _perimeter_control(
    client: TestClient,
    db: Session,
    engine: Engine,
    site_id: str,
    tag: str,
    **spec: Any,
) -> dict[str, Any]:
    asset = _agent_asset(client, db, ip=f"192.168.60.{len(tag) + 10}")
    case = _case_with(client, asset)
    analyst = _login(client, engine, "analyst", f"ana-{tag}")
    spec.setdefault("execution_mode", "managed")
    body = _spec(asset, control_type="perimeter_block_ip", **spec)
    body.pop("asset_id")
    body.pop("direction")
    body["site_id"] = site_id
    created = _ok(analyst.post(f"{NR}/incidents/{case['incident_id']}/controls", json=body), 201)
    if body["execution_mode"] == "dry_run":
        return created
    first = _ok(_approve(_login(client, engine, "admin", f"a1-{tag}"), created))
    return _ok(_approve(_login(client, engine, "admin", f"a2-{tag}"), first))


def _get(client: TestClient, control: dict[str, Any]) -> dict[str, Any]:
    return _ok(client.get(f"{NR}/controls/{control['id']}"))


def test_perimeter_block_is_never_shown_applied_without_verification(
    client: TestClient,
    db: Session,
    engine: Engine,
    adapter_key: Path,
    fake_adapter: FakeAdapter,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _settings_with(client, adapter_key)
    site_id = _default_site(client)
    adapter = _ready_adapter(client, site_id)
    approved = _perimeter_control(client, db, engine, site_id, "7g4b")
    assert approved["adapter_id"] == adapter["id"]
    # El destino no se cambia con controles vivos.
    _error(
        client.patch(
            f"{NR}/adapters/{adapter['id']}",
            json={"version": adapter["version"], "table_name": "Otra"},
        ),
        409,
        "network_adapter_in_use",
    )
    queued = _ok(
        client.post(
            f"{NR}/controls/{approved['id']}/dispatch", json={"version": approved["version"]}
        )
    )
    assert queued["state"] == "queued" and fake_adapter.calls == [("test", "")] * 1
    counts = perimeter.process(db, _effective(client))
    assert counts["applied"] == 1
    assert ("add", "203.0.113.7") in fake_adapter.calls
    doubtful = _get(client, approved)
    assert doubtful["state"] == "unknown"
    assert doubtful["result"]["outcome"] == "applied_unverified"
    assert doubtful["active_until"] is not None
    # Revertir: se pide quitar la dirección; sin lectura de la tabla sigue en duda.
    reverting = _ok(
        client.post(
            f"{NR}/controls/{approved['id']}/revert",
            json={"version": doubtful["version"], "note": "Falso positivo"},
        )
    )
    assert reverting["state"] == "reverting"
    perimeter.process(db, _effective(client))
    assert ("remove", "203.0.113.7") in fake_adapter.calls
    after = _get(client, approved)
    assert after["state"] == "unknown" and after["result"]["outcome"] == "revert_unverified"
    # Una persona lo comprueba en el firewall y lo cierra.
    closed = _ok(
        client.post(
            f"{NR}/controls/{approved['id']}/manual-report",
            json={
                "version": after["version"],
                "outcome": "removed",
                "note": "Comprobado en OPNsense: el alias ya no tiene la IP",
            },
        )
    )
    assert closed["state"] == "reverted"


def _effective(client: TestClient) -> Settings:
    from app.core.config import get_settings

    override = client.app.dependency_overrides.get(get_settings)  # type: ignore[attr-defined]
    return override() if override else get_settings()


def test_perimeter_verified_apply_ttl_and_errors(
    client: TestClient,
    db: Session,
    engine: Engine,
    adapter_key: Path,
    fake_adapter: FakeAdapter,
) -> None:
    _settings_with(client, adapter_key)
    site_id = _default_site(client)
    _ready_adapter(client, site_id)
    settings = _effective(client)
    # Un adaptador que SÍ pudiera leer la tabla: aplicado y, al caducar, retirado y comprobado.
    fake_adapter.contains_result = True
    first = _perimeter_control(client, db, engine, site_id, "7g4c")
    _ok(client.post(f"{NR}/controls/{first['id']}/dispatch", json={"version": first["version"]}))
    perimeter.process(db, settings)
    assert _get(client, first)["state"] == "applied"
    db.execute(
        update(NetworkControlRequest)
        .where(NetworkControlRequest.public_id == UUID(first["id"]))
        .values(active_until=datetime.now(UTC) - timedelta(minutes=1))
    )
    db.commit()
    fake_adapter.contains_result = False
    counts = perimeter.process(db, settings)
    assert counts["expired"] == 1 and counts["reverted"] == 1
    final = _get(client, first)
    assert final["state"] == "reverted" and final["revert_reason"] == "expired"
    # Credencial rechazada: nada se aplicó (failed). Sin respuesta: unknown.
    fake_adapter.add_result = AdapterError("auth_failed", "refused")
    second = _perimeter_control(
        client, db, engine, site_id, "7g4c2", target={"address": "198.51.100.40"}
    )
    _ok(client.post(f"{NR}/controls/{second['id']}/dispatch", json={"version": second["version"]}))
    perimeter.process(db, settings)
    assert _get(client, second)["state"] == "failed"
    fake_adapter.add_result = AdapterError("timeout", "slow")
    third = _perimeter_control(
        client, db, engine, site_id, "7g4c3", target={"address": "198.51.100.41"}
    )
    _ok(client.post(f"{NR}/controls/{third['id']}/dispatch", json={"version": third["version"]}))
    perimeter.process(db, settings)
    assert _get(client, third)["state"] == "unknown"


def test_perimeter_recovers_interrupted_calls_and_simulates_without_writing(
    client: TestClient,
    db: Session,
    engine: Engine,
    adapter_key: Path,
    fake_adapter: FakeAdapter,
) -> None:
    _settings_with(client, adapter_key)
    site_id = _default_site(client)
    _ready_adapter(client, site_id)
    settings = _effective(client)
    control = _perimeter_control(client, db, engine, site_id, "7g4d")
    db.execute(
        update(NetworkControlRequest)
        .where(NetworkControlRequest.public_id == UUID(control["id"]))
        .values(state="applying", updated_at=datetime.now(UTC) - timedelta(minutes=10))
    )
    db.commit()
    counts = perimeter.process(db, settings)
    assert counts["recovered"] == 1
    recovered = _get(client, control)
    assert recovered["state"] == "unknown"
    assert recovered["events"][-1]["kind"] == "interrupted"
    # dry_run: prueba la conexión y la credencial, nunca llama a add.
    draft = _perimeter_control(
        client, db, engine, site_id, "7g4d2", execution_mode="dry_run",
        target={"address": "198.51.100.50"},
    )  # fmt: skip
    _ok(client.post(f"{NR}/controls/{draft['id']}/simulate", json={"version": 1}))
    calls_before = list(fake_adapter.calls)
    perimeter.process(db, settings)
    assert _get(client, draft)["state"] == "simulated"
    assert [c for c in fake_adapter.calls[len(calls_before) :] if c[0] == "add"] == []


def test_perimeter_unavailable_without_enabled_adapter(
    client: TestClient, db: Session, engine: Engine, adapter_key: Path
) -> None:
    _settings_with(client, adapter_key)
    site_id = _default_site(client)
    body = _ok(client.get(f"{NR}/catalog", params={"site_id": site_id}))
    by_id = {c["id"]: c for c in body["capabilities"]}
    perimeter_av = {a["executor"]: a for a in by_id["perimeter_block_ip"]["availability"]}
    assert perimeter_av["perimeter_adapter"]["reason"] == "no_adapter"


def test_cli_adapter_keygen_and_rekey(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from app import cli

    path = tmp_path / "keys" / "adapters.keys"
    path.parent.mkdir(mode=0o700)
    assert cli._adapter_keygen(str(path), "a1", add=False) == 0
    assert cli._adapter_keygen(str(path), "a1", add=False) == 1
    assert cli._adapter_keygen(str(path), "a2", add=True) == 0
    out = capsys.readouterr().out
    assert "network-adapter-rekey" in out
    for line in path.read_text().splitlines():
        if line and not line.startswith("#"):
            assert line.split(":", 1)[1] not in out
