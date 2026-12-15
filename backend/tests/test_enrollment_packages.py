"""Enrolamiento individualizado por equipo: emisión, alcance, ZIP, auditoría y ciclo de vida.

El paquete reutiliza el token de enrolamiento de un solo uso (Fase 4A). Estos tests fijan lo
que añade: plataforma, arquitectura, hostname y nombre obligatorios, vigencia fija de 15
minutos, uso único, ligado al administrador que lo emitió, entregado una sola vez dentro de
un ZIP que el servidor no guarda, HTTPS al enrolar y auditoría sin secretos.
"""

import hashlib
import io
import json
import logging
import sys
import threading
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.api.v1.routes.console import _authorized_server_url
from app.core.agent_platforms import TARGETS, architecture_family
from app.core.config import Settings, get_settings
from app.core.exceptions import EnrollmentServerUrlError
from app.core.security import hash_token
from app.models.audit import AuditEvent
from app.models.enrollment import AgentEnrollmentToken
from app.models.user import User
from app.services.enrollment_package_service import (
    package_basename,
    safe_host_component,
)
from app.services.enrollment_token_service import (
    PACKAGE_FORMAT,
    EnrollmentTokenService,
    render_package,
)
from tests.conftest import HTTPS_API, TEST_ADMIN_KEY, agent_payload, authenticate

API = "/api/v1"
PACKAGES = f"{API}/console/enrollment-packages"
PLATFORMS = f"{API}/console/enrollment-platforms"
TOKENS = f"{API}/console/enrollment-tokens"
REGISTER = f"{HTTPS_API}/agents/register"
SERVER = "https://sentra.example.local"


@pytest.fixture
def db(engine: Engine, client: TestClient) -> Iterator[Session]:
    with sessionmaker(bind=engine, expire_on_commit=False)() as session:
        yield session


class Package:
    """ZIP entregado y sus partes (solo para los tests: el servidor no lo conserva)."""

    def __init__(self, response: Any) -> None:
        self.response = response
        self.raw: bytes = response.content
        self.archive = zipfile.ZipFile(io.BytesIO(self.raw))
        self.names = self.archive.namelist()
        self.enrollment_id: str = response.headers["X-Sentra-Enrollment-Id"]
        conf_name = next(n for n in self.names if n.endswith(".conf"))
        self.conf_name = conf_name
        self.conf = self.archive.read(conf_name).decode("ascii")
        self.fields = _fields(self.conf)
        self.token = self.fields["token"]
        self.manifest = json.loads(self.archive.read(self._one("manifest.json")))

    def _one(self, suffix: str) -> str:
        return next(n for n in self.names if n.endswith("/" + suffix))

    def read(self, suffix: str) -> bytes:
        return self.archive.read(self._one(suffix))


def _body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "display_name": "Portátil de Ana",
        "platform": "windows",
        "architecture": "x64",
        "hostname": "PC-ANA",
        "server_url": SERVER,
    }
    body.update(overrides)
    return {k: v for k, v in body.items() if v is not None}


def _package(client: TestClient, **overrides: Any) -> Package:
    response = client.post(PACKAGES, json=_body(**overrides))
    assert response.status_code == 201, response.text
    return Package(response)


def _fields(content: str) -> dict[str, str]:
    pairs = (line.split("=", 1) for line in content.splitlines() if line and line[0] != "#")
    return dict(pairs)


def _host(platform: str = "windows", **host: Any) -> dict[str, Any]:
    defaults = {
        "windows": {"os_name": "Windows", "architecture": "AMD64"},
        "linux": {"os_name": "Linux", "architecture": "x86_64"},
        "macos": {"os_name": "macOS", "architecture": "arm64"},
    }[platform]
    return {"hostname": "PC-ANA", **defaults, **host}


def _enroll(client: TestClient, token: str, url: str = REGISTER, **host: Any) -> Any:
    return client.post(url, json=agent_payload(**host), headers={"X-Enrollment-Token": token})


def _detail(client: TestClient, enrollment_id: str) -> dict[str, Any]:
    response = client.get(f"{PACKAGES}/{enrollment_id}")
    assert response.status_code == 200, response.text
    detail: dict[str, Any] = response.json()
    return detail


def _actions(client: TestClient, enrollment_id: str) -> list[str]:
    return [e["action"] for e in _detail(client, enrollment_id)["events"]]


@pytest.fixture
def settings_override(client: TestClient) -> Iterator[dict[str, Any]]:
    """Ajustes por test (AGENT_SERVER_URL, AGENT_ARTIFACTS_DIR, ENVIRONMENT)."""
    values: dict[str, Any] = {}
    base = get_settings()

    def build() -> Settings:
        return base.model_copy(update=values)

    client.app.dependency_overrides[get_settings] = build  # type: ignore[attr-defined]
    yield values
    client.app.dependency_overrides.pop(get_settings, None)  # type: ignore[attr-defined]


# --- Emisión y contenido ------------------------------------------------------------------


def test_package_is_a_zip_for_one_host_platform_and_architecture(client: TestClient) -> None:
    package = _package(client)
    response = package.response
    assert response.headers["content-type"] == "application/zip"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert (
        'filename="SENTRA-Agent-Windows-PC-ANA-x64.zip"' in response.headers["content-disposition"]
    )
    assert response.headers["x-sentra-sha256"] == hashlib.sha256(package.raw).hexdigest()
    root = "SENTRA-Agent-Windows-PC-ANA-x64/"
    assert sorted(package.names) == sorted(
        root + n
        for n in ("LEEME.txt", "manifest.json", "SHA256SUMS", "sentra-enrollment-PC-ANA.conf")
    )
    fields = package.fields
    assert fields["format"] == PACKAGE_FORMAT and fields["version"] == "1"
    assert fields["platform"] == "windows" and fields["architecture"] == "x64"
    assert fields["hostname"] == "PC-ANA" and fields["server_url"] == SERVER
    assert fields["token_id"] == package.enrollment_id
    assert package.token.startswith("sentra_et_") and package.conf.isascii()
    # La configuración con el token se extrae con permisos 0600 en Linux y macOS.
    conf_info = package.archive.getinfo(package.conf_name)
    assert (conf_info.external_attr >> 16) & 0o777 == 0o600

    expires = datetime.fromisoformat(response.headers["x-sentra-expires-at"])
    assert timedelta(minutes=14) < expires - datetime.now(UTC) <= timedelta(minutes=15)


def test_manifest_and_sums_cover_every_file_but_never_the_token(client: TestClient) -> None:
    package = _package(client, label="finanzas", note="Planta 2")
    manifest = package.manifest
    assert manifest["enrollment_id"] == package.enrollment_id
    assert manifest["single_use"] is True and manifest["installer"] is None
    assert manifest["display_name"] == "Portátil de Ana" and manifest["label"] == "finanzas"
    assert "unsigned" in manifest["integrity"]
    assert package.token not in json.dumps(manifest)
    assert package.token not in package.read("LEEME.txt").decode()
    sums: dict[str, str] = {}
    for line in package.read("SHA256SUMS").decode().splitlines():
        digest, name = line.split("  ", 1)
        sums[name] = digest
    for name, digest in sums.items():
        assert hashlib.sha256(package.read(name)).hexdigest() == digest, name
    assert set(sums) == {"LEEME.txt", "manifest.json", "sentra-enrollment-PC-ANA.conf"}


def test_package_enrolls_once_with_its_own_identity(client: TestClient) -> None:
    package = _package(client)
    first = _enroll(client, package.token, **_host(hostname="pc-ana"))
    assert first.status_code == 201, first.text
    body = first.json()
    # Identidad propia del agente, distinta del token temporal.
    assert body["agent_token"] != package.token and not body["agent_token"].startswith("sentra_et_")
    detail = _detail(client, package.enrollment_id)
    assert detail["state"] == "consumed" and detail["use_count"] == 1
    assert detail["last_asset_id"] == body["asset_id"] and detail["asset_hostname"] == "pc-ana"
    # Replay: el mismo token no sirve una segunda vez, ni con otro agent_id.
    assert _enroll(client, package.token, **_host()).status_code == 401
    actions = _actions(client, package.enrollment_id)
    assert actions[:2] == ["enrollment_created", "enrollment_package_delivered"]
    assert "enrollment_consumed" in actions and actions[-1] == "enrollment_rejected"
    # El token de enrolamiento no autentica las llamadas posteriores del agente.
    heartbeat = client.post(
        f"{API}/agents/heartbeat",
        json={"agent_id": body["agent_id"]},
        headers={"Authorization": f"Bearer {package.token}"},
    )
    assert heartbeat.status_code == 401


@pytest.mark.parametrize(
    ("host", "reason"),
    [
        ({"hostname": "PC-LUIS"}, "hostname_mismatch"),
        ({"os_name": "Linux"}, "platform_mismatch"),
        ({"architecture": "ARM64"}, "architecture_mismatch"),
        ({"architecture": "sparc"}, "architecture_mismatch"),
    ],
)
def test_wrong_host_is_rejected_without_spending_the_token(
    client: TestClient, host: dict[str, Any], reason: str
) -> None:
    package = _package(client)
    response = _enroll(client, package.token, **_host(**host))
    # Misma respuesta 401 para cualquier motivo: quien prueba no aprende nada.
    assert response.status_code == 401
    assert response.json()["error"]["message"] == "Invalid enrollment token"
    detail = _detail(client, package.enrollment_id)
    assert detail["use_count"] == 0 and detail["state"] == "active"
    rejected = [e for e in detail["events"] if e["action"] == "enrollment_rejected"]
    assert [e["reason"] for e in rejected] == [reason] and rejected[0]["result"] == "denied"
    # Y el equipo correcto sigue pudiendo enrolar.
    assert _enroll(client, package.token, **_host()).status_code == 201


@pytest.mark.parametrize("target", [t for t in TARGETS if t.supported], ids=str)
def test_every_supported_target_enrolls_with_its_native_architecture(
    client: TestClient, target: Any
) -> None:
    native = {"x64": "AMD64", "amd64": "x86_64", "arm64": "aarch64", "x86_64": "x86_64"}
    host = f"h-{target.platform}-{target.architecture}"
    package = _package(
        client, platform=target.platform, architecture=target.architecture, hostname=host
    )
    machine = native[target.architecture]
    if target.platform == "macos" and target.architecture == "arm64":
        machine = "arm64"
    os_name = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}[target.platform]
    response = _enroll(client, package.token, hostname=host, os_name=os_name, architecture=machine)
    assert response.status_code == 201, response.text


def test_unsupported_target_is_refused_without_issuing(client: TestClient, db: Session) -> None:
    response = client.post(PACKAGES, json=_body(platform="windows", architecture="arm64"))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "enrollment_target_unsupported"
    assert db.scalar(select(AgentEnrollmentToken)) is None
    # Combinaciones que no existen para esa plataforma: tampoco.
    assert (
        client.post(PACKAGES, json=_body(platform="macos", architecture="x64")).status_code == 422
    )


def test_platform_matrix_reflects_real_support(client: TestClient) -> None:
    body = client.get(PLATFORMS).json()
    assert body["ttl_minutes"] == 15 and body["server_url_locked"] is False
    matrix = {(t["platform"], t["architecture"]): t for t in body["targets"]}
    assert matrix[("windows", "x64")]["supported"] is True
    assert matrix[("windows", "arm64")]["supported"] is False
    assert matrix[("linux", "arm64")]["verified"] is False
    assert matrix[("macos", "arm64")]["supported"] and matrix[("macos", "x86_64")]["supported"]
    assert all(t["installer_available"] is False for t in body["targets"])


@pytest.mark.parametrize(
    "overrides",
    [
        {"hostname": None},
        {"platform": None},
        {"architecture": None},
        {"display_name": None},
        {"display_name": ""},
        {"display_name": "Ana\nmalo"},
        {"platform": "solaris"},
        {"architecture": "mips"},
        {"hostname": "pc ana"},
        {"hostname": "pc-ana\ntoken=x"},
        {"hostname": "-pc"},
        {"hostname": 'pc"$(id)'},
        {"hostname": "../../etc"},
        {"label": "a/b"},
        {"label": "x" * 65},
        {"note": "x" * 201},
        {"server_url": "http://sentra.example.local"},
        {"server_url": "https://127.0.0.1:8443"},
        {"server_url": "https://localhost"},
        {"server_url": "https://[::1]"},
        {"server_url": "https://u:p@sentra.local"},
        {"server_url": "https://sentra.local/?a=b"},
        {"server_url": 'https://sentra.local/"x'},
        {"server_url": "https://sentra.local:99999"},
        {"server_url": "file:///etc/passwd"},
        {"max_uses": 5},
        {"ttl_minutes": 60},
        {"site_id": "no-es-un-uuid"},
    ],
)
def test_package_input_is_validated(client: TestClient, overrides: dict[str, Any]) -> None:
    body = _body(**{k: v for k, v in overrides.items() if v is not None})
    for key, value in overrides.items():
        if value is None:
            body.pop(key, None)
    assert client.post(PACKAGES, json=body).status_code == 422, overrides


def test_server_url_is_normalised(client: TestClient) -> None:
    package = _package(client, server_url="https://10.0.0.5:8443/")
    assert package.fields["server_url"] == "https://10.0.0.5:8443"


def test_configured_server_url_is_the_only_authorized_connection(
    client: TestClient, settings_override: dict[str, Any]
) -> None:
    settings_override["agent_server_url"] = "https://sentra.corp.example"
    package = _package(client, server_url=None)
    assert package.fields["server_url"] == "https://sentra.corp.example"
    other = client.post(PACKAGES, json=_body(server_url="https://evil.example"))
    assert other.status_code == 422
    assert other.json()["error"]["code"] == "enrollment_server_url_not_allowed"
    assert client.get(PLATFORMS).json()["server_url_locked"] is True


def test_production_requires_a_configured_server_url() -> None:
    # En producción no se admite una URL tecleada en el panel: solo AGENT_SERVER_URL.
    production = get_settings().model_copy(update={"environment": "production"})
    with pytest.raises(EnrollmentServerUrlError):
        _authorized_server_url(SERVER, production)
    configured = production.model_copy(update={"agent_server_url": "https://sentra.corp"})
    assert _authorized_server_url(None, configured) == "https://sentra.corp"
    assert _authorized_server_url("https://sentra.corp", configured) == "https://sentra.corp"
    with pytest.raises(EnrollmentServerUrlError):
        _authorized_server_url("https://otro.corp", configured)
    # Un AGENT_SERVER_URL http:// no sirve para paquetes (el equipo lo usaría en claro).
    insecure = production.model_copy(update={"agent_server_url": "http://sentra.corp"})
    with pytest.raises(EnrollmentServerUrlError):
        _authorized_server_url(None, insecure)


def test_failed_issue_is_audited_without_issuing(client: TestClient, db: Session) -> None:
    response = client.post(PACKAGES, json=_body(site_id=str(uuid4())))
    assert response.status_code == 404
    assert db.scalar(select(AgentEnrollmentToken)) is None
    failure = db.scalars(select(AuditEvent).where(AuditEvent.action == "enrollment_created")).one()
    assert failure.result == "failure" and failure.details is not None
    assert failure.details["hostname"] == "PC-ANA"


def test_filenames_are_normalised() -> None:
    assert safe_host_component("srv_01.corp.local") == "srv-01-corp-local"
    assert safe_host_component("...") == "HOST"
    assert package_basename("linux", "SERVER01", "amd64") == "SENTRA-Agent-Linux-SERVER01-amd64"
    assert package_basename("macos", "MAC01", "arm64") == "SENTRA-Agent-macOS-MAC01-arm64"


# --- Secreto: sin copia en el servidor, sin endpoints de recuperación ----------------------


def test_token_cannot_be_recovered_from_the_server(client: TestClient, db: Session) -> None:
    package = _package(client)
    row = db.scalar(select(AgentEnrollmentToken))
    assert row is not None and row.token_hash == hash_token(package.token)
    # Solo el hash: ninguna columna, listado, detalle ni auditoría contiene el token.
    dump = " ".join(str(v) for v in db.execute(text("SELECT * FROM agent_enrollment_tokens")).one())
    assert package.token not in dump and package.token[10:] not in dump
    for url in (TOKENS, PACKAGES, f"{PACKAGES}/{package.enrollment_id}"):
        body = client.get(url).text
        assert package.token not in body and package.token[10:30] not in body
    audit = " ".join(str(e.details) for e in db.scalars(select(AuditEvent)).all())
    assert package.token not in audit and package.token[10:30] not in audit
    # No existe ninguna ruta de descarga posterior.
    for path in ("download", "package", "token", "content"):
        assert client.get(f"{PACKAGES}/{package.enrollment_id}/{path}").status_code in (404, 405)


def test_unknown_enrollment_ids_are_not_found(client: TestClient) -> None:
    assert client.get(f"{PACKAGES}/{uuid4()}").status_code == 404
    assert client.post(f"{PACKAGES}/{uuid4()}/reissue", json={}).status_code == 404
    # Un token ordinario no es un paquete: su detalle no se sirve por esta ruta (IDOR).
    ordinary = client.post(TOKENS, json={}).json()
    assert client.get(f"{PACKAGES}/{ordinary['token_id']}").status_code == 404


# --- RBAC ---------------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_only_enrollment_admins_can_manage_packages(
    client: TestClient, engine: Engine, role: str
) -> None:
    package = _package(client)
    with TestClient(client.app) as other:
        authenticate(other, engine, role)
        assert other.post(PACKAGES, json=_body(hostname="pc")).status_code == 403
        assert other.get(PACKAGES).status_code == 403
        assert other.get(PLATFORMS).status_code == 403
        assert other.get(f"{PACKAGES}/{package.enrollment_id}").status_code == 403
        assert other.post(f"{PACKAGES}/{package.enrollment_id}/reissue", json={}).status_code == 403
        assert other.post(f"{TOKENS}/{package.enrollment_id}/revoke").status_code == 403
    assert _detail(client, package.enrollment_id)["state"] == "active"


def test_anonymous_and_admin_key_cannot_issue_packages(client: TestClient) -> None:
    with TestClient(client.app) as anonymous:
        assert anonymous.post(PACKAGES, json=_body()).status_code == 401
        assert anonymous.get(PACKAGES).status_code == 401
        # La clave X-Admin-Key no identifica a una persona: no puede emitir paquetes.
        response = anonymous.post(PACKAGES, json=_body(), headers={"X-Admin-Key": TEST_ADMIN_KEY})
        assert response.status_code == 401


def test_csrf_is_required_to_issue_packages(client: TestClient) -> None:
    with TestClient(client.app) as browser:
        browser.cookies.update(client.cookies)
        # Misma sesión, sin la cabecera CSRF: rechazado antes de emitir nada.
        response = browser.post(PACKAGES, json=_body())
        assert response.status_code == 403


def test_package_dies_when_its_issuer_is_no_longer_authorized(
    client: TestClient, engine: Engine, db: Session
) -> None:
    # Desactivado, degradado a analista o borrado: sus paquetes pendientes ya no enrolan.
    for change in ("disable", "demote", "delete"):
        with TestClient(client.app) as other:
            issuer = authenticate(other, engine, "admin", f"emisor-{change}")
            package = _package(other, hostname=f"pc-{change}")
        if change == "disable":
            db.execute(update(User).where(User.id == issuer.id).values(is_active=False))
        elif change == "demote":
            db.execute(update(User).where(User.id == issuer.id).values(role="analyst"))
        else:
            db.execute(text("DELETE FROM user_sessions WHERE user_id = :id"), {"id": issuer.id})
            db.execute(text("DELETE FROM users WHERE id = :id"), {"id": issuer.id})
        db.commit()
        response = _enroll(client, package.token, **_host(hostname=f"pc-{change}"))
        assert response.status_code == 401, change
        detail = _detail(client, package.enrollment_id)
        assert detail["use_count"] == 0
        assert detail["events"][-1]["reason"] == "issuer_not_authorized"


# --- Revocación, caducidad, reemisión -----------------------------------------------------


def test_another_admin_can_revoke_but_not_see_the_token(client: TestClient, engine: Engine) -> None:
    package = _package(client)
    with TestClient(client.app) as other:
        authenticate(other, engine, "admin", "otra-admin")
        assert package.token not in other.get(PACKAGES).text
        revoked = other.post(f"{TOKENS}/{package.enrollment_id}/revoke")
        assert revoked.status_code == 200 and revoked.json()["state"] == "revoked"
    response = _enroll(client, package.token, **_host())
    assert response.status_code == 401
    assert _detail(client, package.enrollment_id)["events"][-1]["reason"] == "revoked"


def test_expired_package_is_rejected_and_recorded_once(client: TestClient, db: Session) -> None:
    package = _package(client)
    # Caducidad exacta: un segundo antes vale, en el instante de caducar ya no.
    past = datetime.now(UTC) - timedelta(seconds=1)
    db.execute(
        update(AgentEnrollmentToken).values(
            created_at=past - timedelta(minutes=15), expires_at=past
        )
    )
    db.commit()
    assert _enroll(client, package.token, **_host()).status_code == 401
    listing = client.get(PACKAGES).json()["items"]
    assert listing[0]["state"] == "expired"
    client.get(PACKAGES)  # el registro de caducidad no se duplica
    actions = _actions(client, package.enrollment_id)
    assert actions.count("enrollment_expired") == 1
    # No se reactiva ni se prorroga: hay que generar otro.
    assert client.post(f"{TOKENS}/{package.enrollment_id}/revoke").json()["state"] == "revoked"


def test_expiry_sweep_skips_used_and_revoked_packages(client: TestClient, engine: Engine) -> None:
    used = _package(client, hostname="pc-used")
    assert _enroll(client, used.token, **_host(hostname="pc-used")).status_code == 201
    revoked = _package(client, hostname="pc-rev")
    client.post(f"{TOKENS}/{revoked.enrollment_id}/revoke")
    pending = _package(client, hostname="pc-pend")
    with sessionmaker(bind=engine)() as session:
        past = datetime.now(UTC) - timedelta(minutes=1)
        session.execute(
            update(AgentEnrollmentToken).values(
                created_at=past - timedelta(minutes=15), expires_at=past
            )
        )
        session.commit()
        assert EnrollmentTokenService(session).record_expired() == 1
        assert EnrollmentTokenService(session).record_expired() == 0
    assert "enrollment_expired" in _actions(client, pending.enrollment_id)


def test_reissue_revokes_the_pending_one_and_keeps_the_scope(client: TestClient) -> None:
    site = client.post(f"{API}/sites", json={"name": "Sede Norte"}).json()["site_id"]
    first = _package(
        client, platform="linux", architecture="amd64", hostname="srv-01", site_id=site
    )
    response = client.post(f"{PACKAGES}/{first.enrollment_id}/reissue", json={})
    assert response.status_code == 201, response.text
    second = Package(response)
    assert second.token != first.token and second.enrollment_id != first.enrollment_id
    assert second.fields["hostname"] == "srv-01" and second.fields["site_id"] == site
    assert second.fields["architecture"] == "amd64"
    old = _detail(client, first.enrollment_id)
    assert old["state"] == "revoked"
    assert "enrollment_reissued" in [e["action"] for e in old["events"]]
    new = _detail(client, second.enrollment_id)
    assert new["reissued_from"] == first.enrollment_id and new["state"] == "active"
    host = _host("linux", hostname="srv-01")
    assert _enroll(client, first.token, **host).status_code == 401
    enrolled = _enroll(client, second.token, **host)
    assert enrolled.status_code == 201
    # Ya consumido: otro paquete no recupera esa identidad (eso es una recuperación).
    again = client.post(f"{PACKAGES}/{second.enrollment_id}/reissue", json={})
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "enrollment_already_consumed"


def test_revoking_a_consumed_package_points_to_the_agent(client: TestClient) -> None:
    package = _package(client)
    assert _enroll(client, package.token, **_host()).status_code == 201
    response = client.post(f"{TOKENS}/{package.enrollment_id}/revoke")
    assert response.status_code == 409


# --- Concurrencia, transporte, sitio, identidad -------------------------------------------


def test_concurrent_consumption_registers_a_single_agent(client: TestClient) -> None:
    package = _package(client)
    results: list[int] = []
    barrier = threading.Barrier(6)

    def attempt() -> None:
        with TestClient(client.app) as agent:
            barrier.wait()
            results.append(_enroll(agent, package.token, **_host()).status_code)

    threads = [threading.Thread(target=attempt) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results).count(201) == 1, results
    assert all(code in (201, 401) for code in results), results
    detail = _detail(client, package.enrollment_id)
    assert detail["use_count"] == 1
    assert [e["action"] for e in detail["events"]].count("enrollment_consumed") == 1


def test_package_requires_https_or_loopback(client: TestClient) -> None:
    package = _package(client)
    # El TestClient llega como "testclient" por http://: transporte http_remote.
    response = _enroll(client, package.token, url=f"{API}/agents/register", **_host())
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "https_required"
    detail = _detail(client, package.enrollment_id)
    assert detail["use_count"] == 0 and detail["events"][-1]["reason"] == "insecure_transport"


def test_package_with_site_enrolls_into_that_site(client: TestClient) -> None:
    site = client.post(f"{API}/sites", json={"name": "Sede Norte"})
    assert site.status_code == 201, site.text
    site_id = site.json()["site_id"]
    package = _package(
        client, platform="linux", architecture="amd64", hostname="srv-01", site_id=site_id
    )
    assert package.fields["site_id"] == site_id and package.manifest["site"]["id"] == site_id
    response = _enroll(client, package.token, **_host("linux", hostname="srv-01"))
    assert response.status_code == 201
    asset = client.get(f"{API}/assets/{response.json()['asset_id']}").json()
    assert asset["site_id"] == site_id


def test_package_for_a_disabled_site_is_rejected(client: TestClient) -> None:
    site = client.post(f"{API}/sites", json={"name": "Sede Sur"}).json()
    site_id = site["site_id"]
    package = _package(client, site_id=site_id)
    disabled = client.patch(
        f"{API}/sites/{site_id}", json={"version": site["version"], "status": "disabled"}
    )
    assert disabled.status_code == 200, disabled.text
    assert _enroll(client, package.token, **_host()).status_code == 401
    assert _detail(client, package.enrollment_id)["events"][-1]["reason"] == "site_not_active"
    # Y con el site deshabilitado no se emiten paquetes nuevos para él.
    assert client.post(PACKAGES, json=_body(site_id=site_id)).status_code == 409


def test_existing_agent_id_needs_a_recovery_not_a_package(client: TestClient) -> None:
    first = _package(client)
    payload = agent_payload(**_host())
    enrolled = client.post(REGISTER, json=payload, headers={"X-Enrollment-Token": first.token})
    assert enrolled.status_code == 201
    # Reinstalación que conservó el agent_id con un paquete nuevo: no toma la identidad y
    # el paquete nuevo NO se consume.
    second = _package(client)
    response = client.post(REGISTER, json=payload, headers={"X-Enrollment-Token": second.token})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "agent_recovery_required"
    detail = _detail(client, second.enrollment_id)
    assert detail["use_count"] == 0 and detail["state"] == "active"
    assert detail["events"][-1]["reason"] == "agent_recovery_required"


def test_enrollment_grants_no_active_response_capability(client: TestClient) -> None:
    package = _package(client)
    response = _enroll(client, package.token, **_host())
    asset_id = response.json()["asset_id"]
    agent = client.get(f"{API}/assets/{asset_id}").json()
    # Sin capacidades declaradas por el agente, el alta no concede ninguna (ni de red).
    assert not agent.get("agent_capabilities")


# --- Base de datos ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"max_uses": 3},
        {"expected_architecture": None},
        {"display_name": None},
        {"created_by": None},
        {"expires_in": timedelta(minutes=16)},
        {"use_count": 2},
    ],
)
def test_package_scope_is_enforced_by_the_database(db: Session, overrides: dict[str, Any]) -> None:
    now = datetime.now(UTC)
    expires_in = overrides.pop("expires_in", timedelta(minutes=5))
    values: dict[str, Any] = {
        "token_hash": "0" * 64,
        "kind": "package",
        "created_at": now,
        "expires_at": now + expires_in,
        "max_uses": 1,
        "use_count": 0,
        "expected_platform": "linux",
        "expected_architecture": "amd64",
        "expected_hostname": "pc",
        "display_name": "pc",
        "created_by": "admin",
    }
    values.update(overrides)
    db.add(AgentEnrollmentToken(**values))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


# --- Logs y auditoría sin secretos --------------------------------------------------------


def test_package_token_never_reaches_logs_or_audit(
    client: TestClient, db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    package = _package(client, platform="macos", architecture="arm64", hostname="mac-ana")
    _enroll(client, package.token, **_host("macos", hostname="otro"))  # rechazado
    _enroll(client, package.token, **_host("macos", hostname="mac-ana"))

    records = " ".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    assert "enrollment package created" in records
    assert package.token not in records and package.token[10:30] not in records
    events = db.scalars(select(AuditEvent)).all()
    assert {e.action for e in events} >= {
        "enrollment_created",
        "enrollment_package_delivered",
        "enrollment_rejected",
        "enrollment_consumed",
        "agent_enrolled",
    }
    for event in events:
        assert package.token not in str(event.details) and "content" not in str(event.details)
    delivered = next(e for e in events if e.action == "enrollment_package_delivered")
    assert delivered.details is not None
    assert delivered.details["archive_sha256"] == hashlib.sha256(package.raw).hexdigest()
    assert delivered.details["hostname"] == "mac-ana"
    assert delivered.details["enrollment_id"] == package.enrollment_id
    enrolled = next(e for e in events if e.action == "agent_enrolled")
    assert enrolled.details is not None
    assert enrolled.details["enrollment_id"] == package.enrollment_id


def test_render_package_is_plain_key_value() -> None:
    content = render_package(
        token="sentra_et_abc",
        token_id=uuid4(),
        platform="linux",
        architecture="amd64",
        hostname="srv-01",
        server_url=SERVER,
        site_id=None,
        expires_at=datetime(2026, 12, 3, 18, 15, tzinfo=UTC),
    )
    fields = _fields(content)
    assert fields["expires_at"] == "2026-12-03T18:15:00Z" and fields["architecture"] == "amd64"
    assert list(fields)[-1] == "token" and content.endswith("\n") and "\r" not in content


def test_architecture_families() -> None:
    assert architecture_family("AMD64") == architecture_family("x86_64") == "x86_64"
    assert architecture_family("aarch64") == architecture_family("ARM64") == "arm64"
    assert architecture_family("sparc") is None and architecture_family("") is None


# --- Instalador oficial desde AGENT_ARTIFACTS_DIR -----------------------------------------


def _artifact(directory: Path, name: str, data: bytes, digest: str | None = None) -> Path:
    path = directory / name
    path.write_bytes(data)
    (directory / f"{name}.sha256").write_text(
        f"{digest or hashlib.sha256(data).hexdigest()}  {name}\n", encoding="ascii"
    )
    return path


def test_official_installer_is_included_when_verified(
    client: TestClient, settings_override: dict[str, Any], tmp_path: Path
) -> None:
    _artifact(tmp_path, "sentra-agent-0.8.0-windows-x86_64.zip", b"old")
    _artifact(tmp_path, "sentra-agent-0.10.0-windows-x86_64.zip", b"new-installer")
    _artifact(tmp_path, "sentra-agent-0.9.0-linux-x86_64.tar.gz", b"x", digest="0" * 64)
    settings_override["agent_artifacts_dir"] = str(tmp_path)
    matrix = {
        (t["platform"], t["architecture"]): t for t in client.get(PLATFORMS).json()["targets"]
    }
    assert matrix[("windows", "x64")]["installer_version"] == "0.10.0"
    # Hash que no coincide: el artefacto no se ofrece ni se entrega.
    assert matrix[("linux", "amd64")]["installer_available"] is False

    package = _package(client)
    name = "installer/sentra-agent-0.10.0-windows-x86_64.zip"
    assert package.read(name) == b"new-installer"
    installer = package.manifest["installer"]
    assert installer["file"] == name and installer["version"] == "0.10.0"
    assert installer["sha256"] == hashlib.sha256(b"new-installer").hexdigest()
    sums = package.read("SHA256SUMS").decode()
    assert f"{installer['sha256']}  {name}" in sums

    linux = _package(client, platform="linux", architecture="amd64", hostname="srv")
    assert linux.manifest["installer"] is None


def test_artifacts_dir_ignores_links_and_lookalike_names(
    client: TestClient, settings_override: dict[str, Any], tmp_path: Path
) -> None:
    """Solo archivos regulares con el nombre exacto del build, directamente en la carpeta.

    La parte de enlaces simbólicos solo se ejecuta donde crearlos no exige privilegios (en
    Windows falla con WinError 1314); el resto de la prueba corre en todas las plataformas.
    """
    outside = tmp_path / "outside"
    outside.mkdir()
    real = _artifact(outside, "sentra-agent-1.0.0-windows-x86_64.zip", b"payload")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    if sys.platform != "win32":
        (artifacts / real.name).symlink_to(real)
        (artifacts / f"{real.name}.sha256").symlink_to(outside / f"{real.name}.sha256")
    _artifact(artifacts, "sentra-agent-1.0.0-windows-x86_64.zip.bak", b"x")
    _artifact(artifacts, "evil-sentra-agent-1.0.0-windows-x86_64.zip", b"x")
    nested = artifacts / "sub"
    nested.mkdir()
    _artifact(nested, "sentra-agent-2.0.0-windows-x86_64.zip", b"x")
    settings_override["agent_artifacts_dir"] = str(artifacts)
    package = _package(client)
    assert package.manifest["installer"] is None
    assert not any("installer/" in n for n in package.names)


def test_artifacts_dir_must_be_absolute() -> None:
    with pytest.raises(ValueError, match="AGENT_ARTIFACTS_DIR"):
        Settings(database_url="postgresql://x", agent_artifacts_dir="relativo/dist")
    assert (
        Settings(database_url="postgresql://x", agent_artifacts_dir=" ").agent_artifacts_dir is None
    )
