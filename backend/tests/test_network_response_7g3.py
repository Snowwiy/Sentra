"""Fase 7G.3: ejecutor de controles de red en el equipo (helper sentra-netcontrol).

Todo es simulado: el "agente" es el cliente de pruebas que consulta y responde por la API con
su propio token, como hace sentra_agent. Ninguna prueba toca un cortafuegos real.
"""

import base64
import os
import re
import sys
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session

from app.core import file_acl, secret_box
from app.core.config import Settings, get_settings
from app.core.file_acl import (
    ACCESS_ALLOWED_ACE_TYPE,
    DELETE,
    FILE_GENERIC_READ,
    FILE_WRITE_DATA,
    INHERITED_ACE,
    SID_ADMINISTRATORS,
    SID_AUTHENTICATED_USERS,
    SID_EVERYONE,
    SID_SYSTEM,
    SID_USERS,
    Ace,
    SecuritySnapshot,
)
from app.models.alert import Alert, AlertRule
from app.models.asset import Asset
from app.models.case_operations import NetworkControlRequest
from app.models.response import AgentCommand, ResponseExecution
from app.netresponse import endpoint, signing
from app.netresponse.signing import SigningUnavailableError
from tests.test_network_response_7g1 import NR, _case_with, _enable, _error, _login, _ok, _spec
from tests.test_network_response_7g2 import _approve
from tests.test_response import HEARTBEAT, _agent, _execute, _poll, _result, db
from tests.test_snmp_key_acl import (
    API_SERVICE,
    FULL,
    OTHER_USER,
    PROCESS_SID,
    FakeReader,
    _allow,
    _set_dacl,
    windows_only,
)

__all__ = ["db"]

AGENT_ID = "6f1c1d7e-2b9a-4c43-9d55-1f3e8a0b7c21"


# --- Firma: piezas puras -------------------------------------------------------------------


def _envelope(**overrides: Any) -> dict[str, Any]:
    now = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
    body = signing.build_envelope(
        op="block",
        rule_id=UUID("11111111-2222-4333-8444-555555555555"),
        agent_id=UUID(AGENT_ID),
        asset_id=UUID("99999999-8888-4777-8666-555555555555"),
        control_type="endpoint_block_ip",
        target={"address": "203.0.113.7", "protocol": "tcp", "port": "443"},
        direction=None,
        expires_at=now + timedelta(hours=1),
        dry_run=False,
        now=now,
        ttl_seconds=900,
        kid="k1",
    )
    body.update(overrides)
    return body


def test_envelope_contains_only_normalized_catalog_values() -> None:
    env = _envelope()
    assert set(env) == {
        "v",
        "op",
        "rule_id",
        "agent_id",
        "asset_id",
        "control_type",
        "address",
        "protocol",
        "port",
        "direction",
        "expires_at",
        "issued_at",
        "not_after",
        "nonce",
        "dry_run",
        "kid",
    }
    assert env["port"] == 443 and env["direction"] == "outbound"
    assert env["not_after"] == "2026-11-30T12:15:00+00:00"
    assert len(env["nonce"]) == 32 and env["nonce"] != _envelope()["nonce"]
    with pytest.raises(ValueError):
        signing.build_envelope(
            op="run",
            rule_id=UUID(int=1),
            agent_id=UUID(int=2),
            asset_id=UUID(int=3),
            control_type="endpoint_block_ip",
            target={"address": "203.0.113.7"},
            direction="outbound",
            expires_at=None,
            dry_run=False,
            now=datetime.now(UTC),
            ttl_seconds=60,
            kid="k1",
        )


def test_signature_is_bound_to_the_agent_and_the_content() -> None:
    master = b"m" * 32
    env = _envelope()
    key = signing.derive(master, AGENT_ID)
    sig = signing.sign(env, key)
    assert signing.verify(env, sig, key)
    # Otra clave de equipo, otro contenido o una firma malformada: rechazado.
    assert not signing.verify(env, sig, signing.derive(master, UUID(int=7)))
    assert not signing.verify({**env, "address": "198.51.100.1"}, sig, key)
    assert not signing.verify({**env, "dry_run": True}, sig, key)
    assert not signing.verify(env, "no-base64!", key)
    # El JSON canónico no depende del orden de las claves.
    assert signing.canonical(dict(reversed(list(env.items())))) == signing.canonical(env)


def test_fixed_vector_shared_with_the_agent() -> None:
    # El mismo vector está en agent/tests/test_netcontrol.py: servidor y helper firman igual.
    key = signing.derive(b"\x01" * 32, AGENT_ID)
    env = {"v": 1, "op": "block", "address": "203.0.113.7", "nonce": "00" * 16, "kid": "k1"}
    assert base64.b64encode(key).decode() == VECTOR_KEY
    assert signing.sign(env, key) == VECTOR_SIGNATURE


VECTOR_KEY = "lcOAuWNOhignaTHpTOdJLMHWy9j8IjmJiHpiLfpXSPw="
VECTOR_SIGNATURE = "rx34YNOVKr3jSvxesIoIPEq1sWdaVoo69ZzCINVgmj0="


def test_signing_fails_closed_without_a_usable_key_file(tmp_path: Path) -> None:
    with pytest.raises(SigningUnavailableError):
        signing.load_signing_keyring(Settings(network_response_signing_key_file=""))
    with pytest.raises(SigningUnavailableError):
        signing.load_signing_keyring(
            Settings(network_response_signing_key_file=str(tmp_path / "missing.keys"))
        )


def _keyfile(tmp_path: Path) -> Path:
    from app import cli

    path = tmp_path / "keys" / "netcontrol.keys"
    path.parent.mkdir(mode=0o700)
    assert cli._netcontrol_keygen(str(path), "k1", add=False) == 0
    return path


def test_cli_writes_keys_without_printing_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from app import cli

    path = _keyfile(tmp_path)
    assert cli._netcontrol_keygen(str(path), "k1", add=False) == 1  # nunca sobrescribe
    assert cli._netcontrol_keygen(str(path), "k2", add=True) == 0
    settings = Settings(network_response_signing_key_file=str(path))
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    out_file = tmp_path / "keys" / "agent.keys"
    assert cli._netcontrol_agent_key(AGENT_ID, str(out_file)) == 0
    assert cli._netcontrol_agent_key("not-a-uuid", str(out_file)) == 2
    assert cli._netcontrol_agent_key(AGENT_ID, str(out_file)) == 1  # ya existe
    printed = capsys.readouterr()
    keyring = signing.load_signing_keyring(settings)
    assert keyring.active_kid == "k2"
    lines = [ln for ln in out_file.read_text().splitlines() if ln and not ln.startswith("#")]
    assert lines == signing.agent_key_lines(keyring, AGENT_ID)
    assert [ln.split(":", 1)[0] for ln in lines] == ["k2", "k1"]
    for line in lines + [f"{k}:{base64.b64encode(v).decode()}" for k, v in keyring.keys.items()]:
        assert line.split(":", 1)[1] not in printed.out + printed.err
    if sys.platform == "win32":
        # 7G-Fix2: en NTFS st_mode no refleja quién puede leer el fichero (Python informa
        # 0o100666 sea cual sea la DACL). Se verifica la DACL real con el mismo código que usa
        # la API antes de leer un fichero de claves, más las exigencias propias de un fichero
        # recién creado con DACL protegida (ver _assert_private_key_file).
        _assert_private_key_file(out_file, file_acl.default_reader())
    else:
        assert out_file.stat().st_mode & 0o077 == 0
        assert out_file.stat().st_uid == os.getuid()


# --- Fichero de claves por equipo: DACL de Windows (7G-Fix2) ---------------------------------


def _assert_private_key_file(path: Path, reader: file_acl.SecurityReader) -> None:
    """Exige que `path` sea privado según su DACL. Lanza file_acl.AclError si no lo es.

    No basta con que el fichero se haya podido generar: se vuelve a comprobar, como hace la
    API al leer un fichero de claves (secret_box._read_windows), con las funciones reales de
    file_acl:

    - check_location: directorio contenedor y antecesores sin derechos para crear, borrar,
      renombrar o cambiar la seguridad fuera de la confianza total, y sin symlinks/junctions
      (protección contra sustitución del fichero o de un directorio de la ruta).
    - same_file + check_open_file: la DACL se lee del DESCRIPTOR abierto y ese descriptor es el
      fichero de la ruta (sin carrera entre comprobar y abrir); propietario de confianza, DACL
      presente y ningún principal ajeno con lectura o escritura.

    Además, más estricto que la política de lectura: write_private_file crea el fichero con
    DACL protegida ("D:P", sin herencia), así que no puede tener entradas heredadas ni de
    tipos distintos de "allow", y solo pueden figurar SYSTEM, Administradores, la cuenta que lo
    creó y la cuenta del servicio de la API (esta, solo lectura: la limita check_open_file).
    Los mensajes llevan SID y máscaras, nunca contenido del fichero.
    """
    policy = file_acl.build_policy(reader)
    file_acl.check_location(path, policy, reader)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        if not file_acl.same_file(fd, path):
            raise file_acl.AclError(f"{path} changed while it was being opened")
        file_acl.check_open_file(fd, path, policy, reader)
        snapshot = reader.file_security(fd)
    finally:
        os.close(fd)
    known = policy.trusted | policy.readers
    problems = [
        f"agent key file {path}: unexpected entry type 0x{ace.ace_type:x} flags 0x{ace.flags:x}"
        f" for {ace.sid}"
        for ace in snapshot.aces
        if ace.ace_type != ACCESS_ALLOWED_ACE_TYPE or ace.flags & INHERITED_ACE
    ]
    problems += [
        f"agent key file {path}: unexpected principal {ace.sid}"
        for ace in snapshot.aces
        if ace.sid not in known
    ]
    if problems:
        raise file_acl.AclError("; ".join(problems))


_SDDL_ACE = re.compile(r"\(A;;(FA|0x[0-9a-f]+);;;(S-[0-9-]+)\)")


def _from_sddl(sddl: str) -> SecuritySnapshot:
    """DACL que Windows daría al fichero creado con ese SDDL (solo los formatos que genera
    file_acl.creation_sddl). Sin "D:P" la DACL no estaría protegida: las entradas se marcan
    como heredadas para que la comprobación estricta lo detecte."""
    owner = re.match(r"^O:(S-[0-9-]+)", sddl)
    flags = 0 if "D:P" in sddl else INHERITED_ACE
    aces = tuple(
        Ace(ACCESS_ALLOWED_ACE_TYPE, flags, FULL if mask == "FA" else int(mask, 16), sid)
        for mask, sid in _SDDL_ACE.findall(sddl)
    )
    return SecuritySnapshot(owner.group(1) if owner else PROCESS_SID, True, aces)


class PortableReader(FakeReader):
    """Seguridad de Windows simulada que también funciona en Windows y macOS.

    FakeReader (test_snmp_key_acl) identifica el fichero abierto por /proc, que solo existe en
    Linux; aquí se identifica por (st_dev, st_ino) dentro de la carpeta de la prueba. Cada
    fichero creado recibe la DACL que pidió el código de producción (su SDDL).
    """

    def __init__(self, root: Path) -> None:
        super().__init__()
        self.root = root
        self.created: list[tuple[Path, str]] = []

    def file_security(self, fd: int) -> SecuritySnapshot:
        self.file_calls += 1
        opened = os.fstat(fd)
        for candidate in self.root.rglob("*"):
            try:
                current = os.lstat(candidate)
            except FileNotFoundError:
                continue
            if (current.st_dev, current.st_ino) == (opened.st_dev, opened.st_ino):
                return self._get(candidate)
        raise OSError(2, "open file is not under the test folder")


@pytest.fixture
def simulated_windows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[PortableReader]:
    """secret_box en modo Windows con seguridad simulada (en cualquier sistema)."""
    reader = PortableReader(tmp_path)

    def fake_create(path: Path, sddl: str) -> int:
        reader.created.append((path, sddl))
        reader.by_path[os.path.abspath(path)] = _from_sddl(sddl)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        return os.open(path, flags, 0o600)

    monkeypatch.setattr(secret_box, "_is_windows", lambda: True)
    monkeypatch.setattr(secret_box, "ACL_READER_FACTORY", lambda: reader)
    monkeypatch.setattr(secret_box, "CREATE_PRIVATE_FILE", fake_create)
    monkeypatch.setattr(file_acl, "process_is_admin", lambda: True)
    yield reader


def _export_agent_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    """Genera el keyring maestro y el fichero de un equipo; devuelve (ruta, texto secreto)."""
    from app import cli

    path = _keyfile(tmp_path)
    settings = Settings(network_response_signing_key_file=str(path))
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    out_file = tmp_path / "keys" / "agent.keys"
    assert cli._netcontrol_agent_key(AGENT_ID, str(out_file)) == 0
    return out_file, out_file.read_text()


def test_simulated_windows_agent_key_file_is_born_private(
    tmp_path: Path, simulated_windows: PortableReader, monkeypatch: pytest.MonkeyPatch
) -> None:
    out_file, _ = _export_agent_key(tmp_path, monkeypatch)
    path, sddl = simulated_windows.created[-1]
    assert path == out_file
    # DACL protegida desde la creación, propietario Administradores (CLI elevada) y la cuenta
    # del servicio de la API solo con lectura; nadie más.
    assert sddl.startswith(f"O:{SID_ADMINISTRATORS}D:P")
    assert f"(A;;0x{FILE_GENERIC_READ:x};;;{API_SERVICE})" in sddl
    assert {sid for _, sid in _SDDL_ACE.findall(sddl)} == {
        SID_SYSTEM,
        SID_ADMINISTRATORS,
        API_SERVICE,
    }
    _assert_private_key_file(out_file, simulated_windows)
    simulated_windows.file_calls = 0
    _assert_private_key_file(out_file, simulated_windows)
    assert simulated_windows.file_calls >= 1  # DACL leída del descriptor abierto


def _snapshot_of(path: Path, reader: PortableReader) -> SecuritySnapshot:
    return reader.by_path[os.path.abspath(path)]


def _with_ace(snapshot: SecuritySnapshot, ace: Ace) -> SecuritySnapshot:
    return SecuritySnapshot(snapshot.owner, snapshot.dacl_present, (ace, *snapshot.aces))


Tamper = Callable[[Path, PortableReader, pytest.MonkeyPatch], None]


def _file_ace(ace: Ace) -> Tamper:
    def tamper(out: Path, reader: PortableReader, _: pytest.MonkeyPatch) -> None:
        reader.by_path[os.path.abspath(out)] = _with_ace(_snapshot_of(out, reader), ace)

    return tamper


def _owner(owner: str) -> Tamper:
    def tamper(out: Path, reader: PortableReader, _: pytest.MonkeyPatch) -> None:
        snap = _snapshot_of(out, reader)
        reader.by_path[os.path.abspath(out)] = SecuritySnapshot(owner, True, snap.aces)

    return tamper


def _null_dacl(out: Path, reader: PortableReader, _: pytest.MonkeyPatch) -> None:
    reader.by_path[os.path.abspath(out)] = SecuritySnapshot(SID_ADMINISTRATORS, False, ())


def _inherited(out: Path, reader: PortableReader, _: pytest.MonkeyPatch) -> None:
    # Entradas de confianza pero heredadas: la DACL no está protegida (D:P) y cambiaría con la
    # del directorio. La política de lectura lo admite; un fichero recién exportado, no.
    snap = _snapshot_of(out, reader)
    aces = tuple(Ace(a.ace_type, a.flags | INHERITED_ACE, a.mask, a.sid) for a in snap.aces)
    reader.by_path[os.path.abspath(out)] = SecuritySnapshot(snap.owner, True, aces)


def _unsafe_parent(out: Path, reader: PortableReader, _: pytest.MonkeyPatch) -> None:
    reader.by_path[os.path.abspath(out.parent)] = _with_ace(
        _from_sddl(f"O:{SID_ADMINISTRATORS}D:P(A;;FA;;;{SID_SYSTEM})"),
        _allow(SID_USERS, FILE_WRITE_DATA),
    )


def _unsafe_ancestor(out: Path, reader: PortableReader, _: pytest.MonkeyPatch) -> None:
    reader.by_path[os.path.abspath(out.parent.parent)] = _with_ace(
        _from_sddl(f"O:{SID_ADMINISTRATORS}D:P(A;;FA;;;{SID_SYSTEM})"),
        _allow(SID_AUTHENTICATED_USERS, DELETE),
    )


def _junction(out: Path, reader: PortableReader, _: pytest.MonkeyPatch) -> None:
    reader.reparse.add(os.path.abspath(out.parent))


def _replaced(out: Path, reader: PortableReader, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(file_acl, "same_file", lambda fd, path: False)


def _unreadable(out: Path, reader: PortableReader, _: pytest.MonkeyPatch) -> None:
    reader.fail.add(os.path.abspath(out))


@pytest.mark.parametrize(
    ("tamper", "expected"),
    [
        pytest.param(_file_ace(_allow(SID_USERS, FILE_GENERIC_READ)), SID_USERS, id="users-read"),
        pytest.param(_file_ace(_allow(SID_EVERYONE, FULL)), SID_EVERYONE, id="everyone-full"),
        pytest.param(_file_ace(_allow(OTHER_USER, FILE_GENERIC_READ)), OTHER_USER, id="user-read"),
        pytest.param(
            _file_ace(_allow(SID_AUTHENTICATED_USERS, FILE_WRITE_DATA)),
            SID_AUTHENTICATED_USERS,
            id="auth-users-write",
        ),
        pytest.param(_file_ace(_allow(API_SERVICE, FULL)), API_SERVICE, id="api-service-write"),
        pytest.param(_owner(OTHER_USER), "owner", id="untrusted-owner"),
        pytest.param(_null_dacl, "no DACL", id="null-dacl"),
        pytest.param(_inherited, "flags 0x10", id="inherited-dacl"),
        pytest.param(_unsafe_parent, "directory", id="parent-writable"),
        pytest.param(_unsafe_ancestor, SID_AUTHENTICATED_USERS, id="ancestor-deletable"),
        pytest.param(_junction, "junction", id="junction-in-path"),
        pytest.param(_replaced, "changed while", id="replaced-file"),
        pytest.param(_unreadable, "cannot read the DACL", id="unreadable-dacl"),
    ],
)
def test_simulated_windows_unsafe_agent_key_file_is_detected(
    tmp_path: Path,
    simulated_windows: PortableReader,
    monkeypatch: pytest.MonkeyPatch,
    tamper: Tamper,
    expected: str,
) -> None:
    out_file, text = _export_agent_key(tmp_path, monkeypatch)
    tamper(out_file, simulated_windows, monkeypatch)
    with pytest.raises(file_acl.AclError, match=re.escape(expected)) as error:
        _assert_private_key_file(out_file, simulated_windows)
    for line in text.splitlines():
        if line and not line.startswith("#"):
            assert line.split(":", 1)[1] not in str(error.value)


def test_simulated_windows_export_refuses_an_unsafe_directory(
    tmp_path: Path,
    simulated_windows: PortableReader,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from app import cli

    path = _keyfile(tmp_path)
    settings = Settings(network_response_signing_key_file=str(path))
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    exposed = tmp_path / "exposed"
    exposed.mkdir()
    simulated_windows.by_path[os.path.abspath(exposed)] = _with_ace(
        _from_sddl(f"O:{SID_ADMINISTRATORS}D:P(A;;FA;;;{SID_SYSTEM})"),
        _allow(SID_USERS, FILE_WRITE_DATA, INHERITED_ACE),
    )
    capsys.readouterr()
    assert cli._netcontrol_agent_key(AGENT_ID, str(exposed / "agent.keys")) == 1
    assert not (exposed / "agent.keys").exists()  # no se escribe nada
    printed = capsys.readouterr()
    assert "refusing to create" in printed.err and SID_USERS in printed.err
    keyring = signing.load_signing_keyring(settings)
    for line in signing.agent_key_lines(keyring, AGENT_ID):
        assert line.split(":", 1)[1] not in printed.out + printed.err


@windows_only
def test_windows_real_agent_key_file_with_users_read_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # NTFS real: el fichero exportado pasa la comprobación y deja de pasarla en cuanto su DACL
    # concede lectura a Users (BU). Prueba que la verificación no es un "siempre OK".
    out_file, _ = _export_agent_key(tmp_path, monkeypatch)
    reader = file_acl.default_reader()
    _assert_private_key_file(out_file, reader)
    me = reader.process_sid()
    _set_dacl(out_file, f"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me})(A;;FR;;;BU)")
    with pytest.raises(file_acl.AclError, match=SID_USERS):
        _assert_private_key_file(out_file, reader)


# --- Flujo completo con un agente simulado -------------------------------------------------


@pytest.fixture
def keys(tmp_path: Path) -> Iterator[Path]:
    yield _keyfile(tmp_path)


def _setup(
    client: TestClient, db: Session, engine: Engine, keys: Path | None, tag: str
) -> tuple[dict[str, str], Asset, dict[str, Any], TestClient]:
    agent = _agent(client, hostname=f"PC-{tag}")
    asset = db.scalars(select(Asset).where(Asset.public_id == UUID(agent["asset_id"]))).one()
    case = _case_with(client, asset)
    _enable(client, network_response_signing_key_file=str(keys) if keys else "")
    analyst = _login(client, engine, "analyst", f"ana-{tag}")
    return agent, asset, case, analyst


def _approved(
    client: TestClient,
    engine: Engine,
    analyst: TestClient,
    case: dict[str, Any],
    asset: Asset,
    tag: str,
    **spec: Any,
) -> dict[str, Any]:
    created = _ok(
        analyst.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(asset, execution_mode="managed", **spec),
        ),
        201,
    )
    first = _ok(_approve(_login(client, engine, "admin", f"a1-{tag}"), created))
    second = _ok(_approve(_login(client, engine, "admin", f"a2-{tag}"), first))
    assert second["state"] == "approved"
    return second


def _dispatch(client: TestClient, control: dict[str, Any]) -> dict[str, Any]:
    return _ok(
        client.post(f"{NR}/controls/{control['id']}/dispatch", json={"version": control["version"]})
    )


def _get(client: TestClient, control: dict[str, Any]) -> dict[str, Any]:
    return _ok(client.get(f"{NR}/controls/{control['id']}"))


def _report(command: dict[str, Any], **info: Any) -> dict[str, Any]:
    env = command["params"]["envelope"]
    return {"netcontrol": {"rule_id": env["rule_id"], "nonce": env["nonce"], **info}}


def _alerts(db: Session, asset: Asset) -> list[Alert]:
    db.expire_all()
    return list(
        db.scalars(
            select(Alert).where(
                Alert.asset_id == asset.id, Alert.rule == AlertRule.NETWORK_CONTROL_STATE
            )
        )
    )


def test_apply_and_revert_through_a_signed_envelope(
    client: TestClient, db: Session, engine: Engine, keys: Path
) -> None:
    agent, asset, case, analyst = _setup(client, db, engine, keys, "7g3a")
    approved = _approved(client, engine, analyst, case, asset, "7g3a")
    queued = _dispatch(client, approved)
    assert queued["state"] == "queued"
    [command] = _ok(_poll(client, agent["agent_id"]))["commands"]
    assert command["type"] == "netcontrol_apply"
    assert set(command["params"]) == {"envelope", "signature"}
    env = command["params"]["envelope"]
    assert env["rule_id"] == approved["id"] and env["agent_id"] == agent["agent_id"]
    assert env["address"] == "203.0.113.7" and env["op"] == "block" and env["dry_run"] is False
    # La firma vale con la clave derivada de ESTE agente (la que se instala en el equipo).
    keyring = signing.load_signing_keyring(Settings(network_response_signing_key_file=str(keys)))
    key = signing.derive(keyring.keys[env["kid"]], agent["agent_id"])
    assert signing.verify(env, command["params"]["signature"], key)
    expires = (datetime.now(UTC) + timedelta(minutes=60)).isoformat()
    data = _report(
        command,
        outcome="applied",
        verified=True,
        method="nftables",
        rules=["inet sentra_netcontrol out4"],
        expires_at=expires,
    )
    _ok(_result(client, agent["agent_id"], command["request_id"], data=data))
    applied = _get(client, approved)
    assert applied["state"] == "applied"
    kinds = [e["kind"] for e in applied["events"]]
    assert kinds[-4:] == ["dispatched", "applying", "verifying", "applied"]
    # Un resultado repetido no reabre nada.
    again = _result(client, agent["agent_id"], command["request_id"], data=data)
    assert again.json()["duplicate"] is True
    # Revertir: otra orden firmada con op=unblock.
    reverting = _ok(
        client.post(
            f"{NR}/controls/{approved['id']}/revert",
            json={"version": applied["version"], "note": "Falso positivo confirmado"},
        )
    )
    assert reverting["state"] == "reverting"
    [undo] = _ok(_poll(client, agent["agent_id"]))["commands"]
    assert undo["type"] == "netcontrol_revert"
    assert undo["params"]["envelope"]["op"] == "unblock"
    assert undo["params"]["envelope"]["nonce"] != env["nonce"]
    _ok(
        _result(
            client, agent["agent_id"], undo["request_id"], data=_report(undo, outcome="removed")
        )
    )
    final = _get(client, approved)
    assert final["state"] == "reverted"
    assert _alerts(db, asset) == []


def test_dry_run_reaches_the_helper_and_never_applies(
    client: TestClient, db: Session, engine: Engine, keys: Path
) -> None:
    agent, asset, case, analyst = _setup(client, db, engine, keys, "7g3b")
    draft = _ok(
        analyst.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(asset, execution_mode="dry_run"),
        ),
        201,
    )
    # El analista lo pide, pero enviarlo al helper del equipo exige network_controls:execute.
    _error(
        analyst.post(f"{NR}/controls/{draft['id']}/simulate", json={"version": 1}),
        403,
        "permission_denied",
    )
    sim = _ok(client.post(f"{NR}/controls/{draft['id']}/simulate", json={"version": 1}))
    assert sim["state"] == "queued"
    [command] = _ok(_poll(client, agent["agent_id"]))["commands"]
    assert command["params"]["envelope"]["dry_run"] is True
    # Un helper que dijera "applied" a un dry_run no convierte la simulación en aplicación.
    lying = _report(command, outcome="applied", verified=True)
    _ok(_result(client, agent["agent_id"], command["request_id"], data=lying))
    assert _get(client, draft)["state"] == "unknown"
    # Una simulación correcta termina en simulated, sin nada aplicado.
    again = _ok(
        analyst.post(
            f"{NR}/incidents/{case['incident_id']}/controls",
            json=_spec(asset, execution_mode="dry_run", target={"address": "198.51.100.30"}),
        ),
        201,
    )
    _ok(client.post(f"{NR}/controls/{again['id']}/simulate", json={"version": 1}))
    [command2] = _ok(_poll(client, agent["agent_id"]))["commands"]
    data = _report(command2, outcome="simulated", verified=False, method="nftables")
    _ok(_result(client, agent["agent_id"], command2["request_id"], data=data))
    simulated = _get(client, again)
    assert simulated["state"] == "simulated"
    assert simulated["result"] == {"outcome": "simulated", "applied": False}


def test_results_that_do_not_match_or_are_unverified_go_to_unknown(
    client: TestClient, db: Session, engine: Engine, keys: Path
) -> None:
    agent, asset, case, analyst = _setup(client, db, engine, keys, "7g3c")
    first = _approved(client, engine, analyst, case, asset, "7g3c")
    _dispatch(client, first)
    [command] = _ok(_poll(client, agent["agent_id"]))["commands"]
    forged = {"netcontrol": {"rule_id": first["id"], "nonce": "ff" * 16, "outcome": "applied"}}
    _ok(_result(client, agent["agent_id"], command["request_id"], data=forged))
    doubtful = _get(client, first)
    assert doubtful["state"] == "unknown"
    assert doubtful["result"]["error_code"] == "result_mismatch"
    [alert] = _alerts(db, asset)
    assert alert.severity == "critical"
    # Aplicado pero sin lectura de vuelta: tampoco es "aplicado".
    second = _approved(
        client, engine, analyst, case, asset, "7g3c2", target={"address": "198.51.100.20"}
    )
    _dispatch(client, second)
    [command2] = _ok(_poll(client, agent["agent_id"]))["commands"]
    unverified = _report(command2, outcome="applied", verified=False, error_code="verify_failed")
    _ok(_result(client, agent["agent_id"], command2["request_id"], data=unverified))
    assert _get(client, second)["state"] == "unknown"


def test_clean_rejections_fail_and_doubtful_errors_stay_unknown(
    client: TestClient, db: Session, engine: Engine, keys: Path
) -> None:
    agent, asset, case, analyst = _setup(client, db, engine, keys, "7g3d")
    clean = _approved(client, engine, analyst, case, asset, "7g3d")
    _dispatch(client, clean)
    [command] = _ok(_poll(client, agent["agent_id"]))["commands"]
    rejected = _report(command, outcome="failed", error_code="protected_address")
    _ok(
        _result(
            client,
            agent["agent_id"],
            command["request_id"],
            "failed",
            error_code="protected_address",
            data=rejected,
        )
    )
    failed = _get(client, clean)
    assert failed["state"] == "failed" and failed["result"]["applied"] is False
    assert _alerts(db, asset) == []
    # Un fallo del cortafuegos a mitad o el tiempo de espera del helper dejan la duda.
    doubt = _approved(
        client, engine, analyst, case, asset, "7g3d2", target={"address": "198.51.100.21"}
    )
    _dispatch(client, doubt)
    [command2] = _ok(_poll(client, agent["agent_id"]))["commands"]
    timeout = _report(command2, outcome="failed", residual_possible=True)
    _ok(
        _result(
            client,
            agent["agent_id"],
            command2["request_id"],
            "failed",
            error_code="helper_timeout",
            data=timeout,
        )
    )
    assert _get(client, doubt)["state"] == "unknown"
    assert len(_alerts(db, asset)) == 1


def test_dispatch_without_signing_key_fails_closed(
    client: TestClient, db: Session, engine: Engine
) -> None:
    agent, asset, case, analyst = _setup(client, db, engine, None, "7g3e")
    approved = _approved(client, engine, analyst, case, asset, "7g3e")
    result = _dispatch(client, approved)
    assert result["state"] == "failed"
    assert result["result"]["error_code"] == "signing_unavailable"
    assert _ok(_poll(client, agent["agent_id"]))["commands"] == []


def test_netcontrol_actions_cannot_be_run_directly_from_response(client: TestClient) -> None:
    agent = _agent(client)
    params = {"envelope": {"v": 1}, "signature": "A" * 44}
    body = _error(
        _execute(client, "netcontrol_apply", agent["asset_id"], parameters=params, confirm=True),
        409,
        "response_blocked",
    )
    assert "network_control_required" in str(body)
    assert _ok(_poll(client, agent["agent_id"]))["commands"] == []


# --- Conciliación por heartbeat y barrido --------------------------------------------------


def _beat(client: TestClient, agent: dict[str, str], rules: list[dict[str, Any]]) -> None:
    report = {"helper": "ready", "method": "nftables", "rules": rules}
    _ok(client.post(HEARTBEAT, json={"agent_id": agent["agent_id"], "netcontrol": report}))


def _applied(
    client: TestClient,
    db: Session,
    engine: Engine,
    keys: Path,
    tag: str,
    **spec: Any,
) -> tuple[dict[str, str], Asset, dict[str, Any]]:
    agent, asset, case, analyst = _setup(client, db, engine, keys, tag)
    approved = _approved(client, engine, analyst, case, asset, tag, **spec)
    _dispatch(client, approved)
    [command] = _ok(_poll(client, agent["agent_id"]))["commands"]
    data = _report(command, outcome="applied", verified=True, method="nftables")
    _ok(_result(client, agent["agent_id"], command["request_id"], data=data))
    return agent, asset, _get(client, approved)


def test_heartbeat_reconciles_missing_and_orphan_rules(
    client: TestClient, db: Session, engine: Engine, keys: Path
) -> None:
    agent, asset, control = _applied(client, db, engine, keys, "7g3f")
    assert control["state"] == "applied"
    active = {"rule_id": control["id"], "state": "active", "verified": True}
    _beat(client, agent, [active])
    assert _get(client, control)["state"] == "applied"
    # La regla desaparece del equipo antes de caducar: unknown y alerta, nunca "aplicado".
    _beat(client, agent, [])
    assert _get(client, control)["state"] == "unknown"
    assert len(_alerts(db, asset)) == 1
    # El equipo vuelve a confirmar la regla leída de vuelta: conciliado a applied.
    _beat(client, agent, [active])
    back = _get(client, control)
    assert back["state"] == "applied"
    assert back["events"][-1]["kind"] == "reconciled"
    # Una regla de Sentra sin control vivo: alerta, nunca se borra desde el servidor.
    orphan = {"rule_id": "00000000-0000-4000-8000-0000000000aa", "state": "active"}
    _beat(client, agent, [active, orphan])
    assert _ok(_poll(client, agent["agent_id"]))["commands"] == []
    open_alerts = [a for a in _alerts(db, asset) if a.status.value != "resolved"]
    assert open_alerts


def test_heartbeat_marks_expired_rules_as_reverted(
    client: TestClient, db: Session, engine: Engine, keys: Path
) -> None:
    agent, _asset, control = _applied(client, db, engine, keys, "7g3g")
    db.execute(
        update(NetworkControlRequest)
        .where(NetworkControlRequest.public_id == UUID(control["id"]))
        .values(active_until=datetime.now(UTC) - timedelta(minutes=5))
    )
    db.commit()
    _beat(client, agent, [{"rule_id": control["id"], "state": "expired"}])
    final = _get(client, control)
    assert final["state"] == "reverted"
    assert final["events"][-1]["kind"] == "expired_on_device"


def test_heartbeat_without_readable_helper_changes_nothing(
    client: TestClient, db: Session, engine: Engine, keys: Path
) -> None:
    agent, asset, control = _applied(client, db, engine, keys, "7g3h")
    report = {"helper": "error", "error_code": "status_unreadable", "rules": []}
    _ok(client.post(HEARTBEAT, json={"agent_id": agent["agent_id"], "netcontrol": report}))
    assert _get(client, control)["state"] == "applied"
    db.expire_all()
    row = db.get(Asset, asset.id)
    assert row is not None and (row.netcontrol_status or {}).get("helper") == "error"


def test_sweep_separates_undelivered_from_unanswered_orders(
    client: TestClient, db: Session, engine: Engine, keys: Path
) -> None:
    agent, asset, case, analyst = _setup(client, db, engine, keys, "7g3i")
    lost = _approved(client, engine, analyst, case, asset, "7g3i")
    _dispatch(client, lost)
    silent = _approved(
        client, engine, analyst, case, asset, "7g3i2", target={"address": "198.51.100.22"}
    )
    _dispatch(client, silent)
    [delivered, _second] = _ok(_poll(client, agent["agent_id"]))["commands"]

    def control_row(public_id: str) -> NetworkControlRequest:
        return db.scalars(
            select(NetworkControlRequest).where(NetworkControlRequest.public_id == UUID(public_id))
        ).one()

    db.expire_all()
    lost_row, silent_row = control_row(lost["id"]), control_row(silent["id"])
    # "lost": la orden nunca se entregó; "silent": se entregó y no hubo respuesta.
    db.execute(
        update(AgentCommand)
        .where(AgentCommand.execution_id == lost_row.apply_execution_id)
        .values(delivery_count=0)
    )
    db.execute(
        update(ResponseExecution)
        .where(
            ResponseExecution.id.in_([lost_row.apply_execution_id, silent_row.apply_execution_id])
        )
        .values(status="timed_out")
    )
    db.commit()
    counts = endpoint.sweep(db)
    assert counts == {"failed": 1, "unknown": 1}
    assert _get(client, lost)["state"] == "failed"
    assert _get(client, silent)["state"] == "unknown"
    assert delivered["type"] == "netcontrol_apply"


def test_settings_default_keeps_network_response_off() -> None:
    settings = get_settings()
    assert settings.network_response_enabled is False
    assert settings.network_response_signing_key_file == ""
