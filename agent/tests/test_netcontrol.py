"""Fase 7G.3: helper sentra-netcontrol, sobre firmado, backends y lado del agente.

Nunca se ejecuta nft, netsh ni PowerShell reales: los backends reciben un ejecutor falso y el
helper un backend en memoria. Lo que se comprueba aquí es la lógica (firma, anti-replay,
política, protección, verificación, caducidad, propiedad de reglas), no el efecto físico.
"""

import base64
import json
import secrets
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from sentra_agent.commands import CommandRejectedError, capabilities, parse_command_full
from sentra_agent.config import NetControlSettings
from sentra_agent.isolation.exchange import ExchangeDir
from sentra_agent.netcontrol import GROUP, NFT_TABLE, NetControlError
from sentra_agent.netcontrol.client import NetControlClient
from sentra_agent.netcontrol.envelope import load_keys, parse_order, sign
from sentra_agent.netcontrol.nft import (
    NftablesNetControlBackend,
    add_script,
    delete_script,
    parse_set,
    table_script,
)
from sentra_agent.netcontrol.policy import PolicyError, parse_policy, render_default_policy
from sentra_agent.netcontrol.rules import RuleSpec, rule_id_from_name
from sentra_agent.netcontrol.windows import (
    apply_script,
    backup_task_script,
    remove_script,
    rule_matches,
)
from sentra_agent.netcontrol_helper import NetControlHelper
from sentra_agent.runner import Agent
from sentra_agent.syscmd import CommandOutput
from tests.conftest import FakeApiState, make_client, make_store
from tests.test_runner import HOST, FakeEvents, processes, sample, snapshot

BASE = datetime(2026, 11, 30, 10, 0, tzinfo=UTC).timestamp()
SERVER = "203.0.113.10"
DNS = "192.0.2.53"
GATEWAY = "192.168.1.1"
KEY = bytes(range(32))
AGENT = UUID("11111111-2222-3333-4444-555555555555")


def envelope(**overrides: Any) -> dict[str, Any]:
    now = datetime.fromtimestamp(BASE, UTC)
    data: dict[str, Any] = {
        "v": 1,
        "op": "block",
        "rule_id": str(uuid.uuid4()),
        "agent_id": str(AGENT),
        "asset_id": str(uuid.uuid4()),
        "control_type": "endpoint_block_ip",
        "address": "198.51.100.7",
        "protocol": None,
        "port": None,
        "direction": "outbound",
        "expires_at": (now + timedelta(minutes=30)).isoformat(),
        "issued_at": now.isoformat(),
        "not_after": (now + timedelta(minutes=20)).isoformat(),
        "nonce": secrets.token_hex(16),
        "dry_run": False,
        "kid": "k1",
    }
    data.update(overrides)
    return data


def signed(**overrides: Any) -> tuple[dict[str, Any], str]:
    data = envelope(**overrides)
    return data, sign(data, KEY)


# --- Sobre ---------------------------------------------------------------------------------


def test_envelope_signature_and_shape() -> None:
    now = datetime.fromtimestamp(BASE, UTC)
    data, sig = signed()
    order = parse_order(data, sig, {"k1": KEY}, now)
    assert order.address == "198.51.100.7" and order.direction == "outbound"

    def code(env: Any, signature: Any, keys: dict[str, bytes] | None = None) -> str:
        with pytest.raises(NetControlError) as exc:
            parse_order(env, signature, keys or {"k1": KEY}, now)
        return exc.value.code

    # Cualquier cambio tras firmar invalida la firma (también el objetivo).
    assert code({**data, "address": "198.51.100.8"}, sig) == "bad_signature"
    assert code(data, sig, {"k1": bytes(32)}) == "bad_signature"
    assert code(data, sig, {"k2": KEY}) == "unknown_key"
    # Claves extra (aunque estén firmadas) o tipos inválidos: rechazo.
    extra = {**data, "command": "netsh advfirewall set allprofiles state off"}
    assert code(extra, sign(extra, KEY)) == "invalid_envelope"
    for bad in (
        {"address": "198.51.100.7; rm -rf /"},
        {"address": "198.51.100.0/24"},
        {"op": "shell"},
        {"direction": "sideways"},
        {"control_type": "endpoint_block_flow"},  # sin protocolo ni puerto
        {"protocol": "tcp", "port": 443},  # un bloqueo de IP no lleva puerto
        {"nonce": "x"},
        {"dry_run": "no"},
    ):
        env, signature = signed(**bad)
        assert code(env, signature) == "invalid_envelope", bad
    flow, flow_sig = signed(control_type="endpoint_block_flow", protocol="tcp", port=0)
    assert code(flow, flow_sig) == "invalid_envelope"
    # Caducidad, emisión en el futuro y validez excesiva.
    past, past_sig = signed(
        not_after=(datetime.fromtimestamp(BASE, UTC) - timedelta(seconds=1)).isoformat()
    )
    assert code(past, past_sig) == "envelope_expired"
    future, future_sig = signed(
        issued_at=(datetime.fromtimestamp(BASE, UTC) + timedelta(hours=1)).isoformat()
    )
    assert code(future, future_sig) == "envelope_expired"
    long, long_sig = signed(
        not_after=(datetime.fromtimestamp(BASE, UTC) + timedelta(hours=5)).isoformat()
    )
    assert code(long, long_sig) == "envelope_expired"


def test_key_file_and_policy(tmp_path: Path) -> None:
    key_file = tmp_path / "netcontrol.key"
    key_file.write_text(f"# x\nk1:{base64.b64encode(KEY).decode()}\n")
    assert load_keys(key_file) == {"k1": KEY}
    key_file.write_text("k1:not-base64\n")
    with pytest.raises(NetControlError):
        load_keys(key_file)
    assert parse_policy("").enabled is False
    with pytest.raises(PolicyError):
        parse_policy("enabled = true\nunknown = 1\n")
    with pytest.raises(PolicyError):
        parse_policy("max_minutes = 0\n")
    with pytest.raises(PolicyError):
        parse_policy("protected = ['not-an-ip']\n")
    default = parse_policy(render_default_policy("/etc/sentra-agent/agent.toml", "/k"))
    assert default.enabled is False and default.max_rules == 32


# --- Backends (scripts y lectura, sin ejecutar nada) ---------------------------------------


def spec(**overrides: Any) -> RuleSpec:
    data: dict[str, Any] = {
        "rule_id": UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        "address": "198.51.100.7",
        "protocol": None,
        "port": None,
        "direction": "both",
        "expires_at": datetime.fromtimestamp(BASE, UTC) + timedelta(minutes=30),
    }
    data.update(overrides)
    return RuleSpec(**data)


def test_rule_spec_rejects_non_canonical_values() -> None:
    for bad in (
        {"address": "198.51.100.007"},
        {"address": "198.51.100.7'; Remove-NetFirewallRule -All; '"},
        {"protocol": "icmp", "port": 1},
        {"protocol": "tcp", "port": None},
        {"protocol": "tcp", "port": 70000},
    ):
        with pytest.raises((NetControlError, ValueError)):
            spec(**bad)
    assert rule_id_from_name("SentraNC-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee-in") == UUID(
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    )
    assert rule_id_from_name("Core Networking - DNS (UDP-Out)") is None


def test_windows_scripts_only_touch_own_named_rules() -> None:
    flow = spec(protocol="tcp", port=443)
    script = apply_script(flow)
    assert "-Name 'SentraNC-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee-out'" in script
    assert "-Direction Inbound" in script and "-Direction Outbound" in script
    assert "-RemotePort 443" in script and "-LocalPort 443" in script
    assert f"-Group '{GROUP}'" in script
    assert "Set-NetFirewallProfile" not in script and "-Enabled False" not in script
    removal = remove_script(flow.rule_id)
    assert "Remove-NetFirewallRule -Name 'SentraNC-" in removal
    assert "-Group" not in removal  # nunca se borra por grupo ni con comodines
    task = backup_task_script(flow)
    assert "S-1-5-18" in task and "SentraNC-aaaaaaaa" in task
    item = {
        "name": "SentraNC-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee-out",
        "direction": "Outbound",
        "action": "Block",
        "enabled": "True",
        "remote": ["198.51.100.7"],
        "protocol": "TCP",
        "localport": ["Any"],
        "remoteport": ["443"],
    }
    assert rule_matches(item, flow, "outbound")
    assert not rule_matches({**item, "remoteport": ["80"]}, flow, "outbound")
    assert not rule_matches({**item, "action": "Allow"}, flow, "outbound")


class FakeRun:
    def __init__(self, listing: dict[str, Any] | None = None) -> None:
        self.calls: list[list[str]] = []
        self.scripts: list[str] = []
        self.listing = listing or {}

    def __call__(self, argv: list[str], **_: Any) -> CommandOutput:
        self.calls.append(argv)
        if "-f" in argv:
            self.scripts.append(Path(argv[-1]).read_text(encoding="ascii"))
        if argv[1:3] == ["list", "tables"]:
            return CommandOutput(f"table inet {NFT_TABLE}\n".encode(), "", 0)
        if argv[1:4] == ["-j", "list", "set"]:
            elems = self.listing.get(argv[-1], [])
            body = {"nftables": [{"set": {"table": NFT_TABLE, "name": argv[-1], "elem": elems}}]}
            return CommandOutput(json.dumps(body).encode(), "", 0)
        return CommandOutput(b"", "", 0)


def test_nft_uses_own_table_with_kernel_timeouts(tmp_path: Path) -> None:
    flow = spec(protocol="udp", port=53, address="2001:db8::7", direction="outbound")
    now = datetime.fromtimestamp(BASE, UTC)
    script = add_script(flow, now)
    assert f"table inet {NFT_TABLE}" in script and "flags timeout" in script
    assert "add element inet sentra_netcontrol out6f { 2001:db8::7 . udp . 53 timeout 1800s" in (
        script
    )
    assert "policy accept" in table_script() and "policy drop" not in table_script()
    assert "delete table" not in script  # nunca se vacía la tabla: hay otros controles
    assert delete_script(flow, ("outbound",)).strip() == (
        "delete element inet sentra_netcontrol out6f { 2001:db8::7 . udp . 53 }"
    )
    parsed = parse_set(
        json.dumps(
            {
                "nftables": [
                    {
                        "set": {
                            "table": NFT_TABLE,
                            "name": "out4f",
                            "elem": [
                                {"elem": {"val": {"concat": ["198.51.100.7", 6, 443]}}},
                                "198.51.100.8",
                            ],
                        }
                    }
                ]
            }
        )
    )
    assert ("198.51.100.7", "tcp", "443") in parsed and ("198.51.100.8",) in parsed
    # remove con `keep`: la dirección compartida con otro control vivo no se toca.
    run = FakeRun({"out4": ["198.51.100.7"], "in4": ["198.51.100.7"]})
    backend = NftablesNetControlBackend(tmp_path, run=run, nft="/usr/sbin/nft", wall=lambda: now)
    backend.remove(spec(), keep=frozenset({"outbound"}))
    assert run.scripts == ["delete element inet sentra_netcontrol in4 { 198.51.100.7 }\n"]


# --- Helper (backend en memoria) -------------------------------------------------------------


class MemoryBackend:
    method = "nftables"

    def __init__(self) -> None:
        self.rules: dict[str, RuleSpec] = {}
        self.calls: list[str] = []
        self.fail_verify = False
        self.unreadable = False

    def precheck(self) -> None:
        self.calls.append("precheck")

    def apply(self, spec: RuleSpec) -> list[str]:
        self.calls.append("apply")
        self.rules[str(spec.rule_id)] = spec
        return [f"rule {spec.rule_id}"]

    def verify(self, spec: RuleSpec) -> bool:
        return not self.fail_verify and str(spec.rule_id) in self.rules

    def present(self, spec: RuleSpec) -> bool | None:
        if self.unreadable:
            return None
        return any(
            (r.address, r.protocol, r.port) == (spec.address, spec.protocol, spec.port)
            for r in self.rules.values()
        )

    def remove(self, spec: RuleSpec, keep: frozenset[str] = frozenset()) -> None:
        self.calls.append(f"remove:{','.join(sorted(keep))}")
        if not keep:
            self.rules.pop(str(spec.rule_id), None)


class Rig:
    def __init__(self, tmp: Path, policy: str = "enabled = true\nmax_minutes = 60\n") -> None:
        self.tmp = tmp
        self.clock = [BASE]
        self.backend = MemoryBackend()
        (tmp / "agent.toml").write_text('api_url = "https://sentra.example:8443"\n')
        (tmp / "netcontrol.key").write_text(f"k1:{base64.b64encode(KEY).decode()}\n")
        self.set_policy(policy)
        self.helper = self.new_helper()

    def set_policy(self, text: str) -> None:
        extra = (
            f"agent_config = '{(self.tmp / 'agent.toml').as_posix()}'\n"
            f"key_file = '{(self.tmp / 'netcontrol.key').as_posix()}'\n"
        )
        (self.tmp / "netcontrol.toml").write_text(text + extra)

    def new_helper(self) -> NetControlHelper:
        return NetControlHelper(
            self.tmp / "netcontrol.toml",
            ExchangeDir(self.tmp / "netcontrol", secure=False),
            self.tmp / "nc-state",
            self.backend,
            resolve=lambda host, port: [SERVER],
            network=lambda: {"gateways": [GATEWAY], "dns_servers": [DNS]},
            dhcp_server=lambda: None,
            wall=lambda: self.clock[0],
        )

    def run(self, **overrides: Any) -> dict[str, Any]:
        self.helper.startup()
        data, sig = signed(**overrides)
        result = self.helper.process(data, sig)
        assert result is not None
        return result


def test_helper_disabled_by_default(tmp_path: Path) -> None:
    rig = Rig(tmp_path, policy="")
    assert rig.run()["error_code"] == "helper_disabled"
    assert rig.backend.calls == []


def test_helper_applies_verifies_and_ignores_replays(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.helper.startup()
    data, sig = signed()
    first = rig.helper.process(data, sig)
    assert first is not None and first["outcome"] == "applied" and first["verified"] is True
    again = rig.helper.process(data, sig)
    assert again == first
    assert rig.backend.calls.count("apply") == 1
    assert rig.helper.rules[data["rule_id"]]["state"] == "active"
    # Reinicio del helper: el nonce sigue recordado (estado privado en disco).
    rig.helper = rig.new_helper()
    rig.helper.startup()
    assert rig.helper.process(data, sig) == first
    assert rig.backend.calls.count("apply") == 1


@pytest.mark.parametrize(
    ("address", "policy"),
    [
        (SERVER, ""),
        (DNS, ""),
        (GATEWAY, ""),
        ("10.20.0.5", "protected = ['10.20.0.0/16']\n"),
        ("127.0.0.1", ""),
        ("169.254.10.10", ""),
    ],
)
def test_helper_never_blocks_protected_addresses(tmp_path: Path, address: str, policy: str) -> None:
    rig = Rig(tmp_path, policy="enabled = true\n" + policy)
    assert rig.run(address=address)["error_code"] == "protected_address"
    assert "apply" not in rig.backend.calls


def test_helper_local_limits(tmp_path: Path) -> None:
    rig = Rig(tmp_path, policy="enabled = true\nmax_minutes = 10\nmax_rules = 1\n")
    assert rig.run()["error_code"] == "duration_exceeds_policy"
    short = (datetime.fromtimestamp(BASE, UTC) + timedelta(minutes=5)).isoformat()
    assert rig.run(expires_at=short)["outcome"] == "applied"
    assert rig.run(expires_at=short, address="198.51.100.9")["error_code"] == "too_many_rules"
    rig.set_policy("enabled = true\nallow_inbound = false\n")
    rig.helper.startup()
    assert rig.run(expires_at=short, direction="inbound")["error_code"] == "inbound_not_allowed"
    pinned = f"enabled = true\nagent_id = '{uuid.uuid4()}'\n"
    rig.set_policy(pinned)
    assert rig.run(expires_at=short, address="198.51.100.10")["error_code"] == "agent_mismatch"


def test_helper_dry_run_changes_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run(dry_run=True)
    assert result["outcome"] == "simulated" and result["verified"] is False
    assert "apply" not in rig.backend.calls and rig.backend.rules == {}


def test_helper_reverts_when_verification_fails(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.backend.fail_verify = True
    result = rig.run()
    assert result["outcome"] == "failed" and result["error_code"] == "verification_failed"
    assert result["residual_possible"] is False and rig.backend.rules == {}


def test_helper_unblock_expiry_and_ownership(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rule_id = str(uuid.uuid4())
    assert rig.run(rule_id=rule_id)["outcome"] == "applied"
    removed = rig.run(rule_id=rule_id, op="unblock")
    assert removed["outcome"] == "removed" and rig.backend.rules == {}
    # Un rule_id que este helper no aplicó y cuya dirección bloquea OTRA regla: no es suyo.
    assert rig.run(address="198.51.100.20")["outcome"] == "applied"
    foreign = rig.run(rule_id=str(uuid.uuid4()), op="unblock", address="198.51.100.20")
    assert foreign["error_code"] == "not_owned"
    assert len(rig.backend.rules) == 1
    # Ya ausente: idempotente.
    gone = rig.run(rule_id=str(uuid.uuid4()), op="unblock", address="198.51.100.99")
    assert gone["outcome"] == "absent"
    # Caducidad local: el helper la retira aunque nadie lo pida.
    rig.clock[0] += 31 * 60
    rig.helper.step()
    assert rig.backend.rules == {}
    assert {r["state"] for r in rig.helper.rules.values()} <= {"expired"}


def test_helper_shared_elements_are_kept(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    first, second = str(uuid.uuid4()), str(uuid.uuid4())
    assert rig.run(rule_id=first, direction="outbound")["outcome"] == "applied"
    assert rig.run(rule_id=second, direction="both")["outcome"] == "applied"
    rig.run(rule_id=second, op="unblock", direction="both")
    assert "remove:outbound" in rig.backend.calls


def test_helper_recovers_on_start_and_detects_external_removal(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rule_id = str(uuid.uuid4())
    assert rig.run(rule_id=rule_id)["outcome"] == "applied"
    # Alguien borra la regla fuera de Sentra: se informa, no se vuelve a aplicar.
    rig.backend.rules.clear()
    rig.clock[0] += 120
    rig.helper.step()
    assert rig.helper.rules[rule_id]["state"] == "removed_externally"
    assert rig.backend.calls.count("apply") == 1
    # Política desactivada con una regla viva: se retira al arrancar.
    other = str(uuid.uuid4())
    assert rig.run(rule_id=other, address="198.51.100.30")["outcome"] == "applied"
    rig.set_policy("enabled = false\n")
    rig.helper = rig.new_helper()
    rig.helper.startup()
    assert rig.helper.rules[other]["state"] == "expired"
    assert rig.helper.rules[other]["error_code"] == "policy_disabled"
    assert rig.backend.rules == {}


def test_helper_rejects_forged_orders(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.helper.startup()
    data = envelope()
    forged = rig.helper.process(data, sign(data, bytes(32)))
    assert forged is not None and forged["error_code"] == "bad_signature"
    assert rig.backend.calls == []
    # Un sobre falsificado no "gasta" el nonce: el bueno sigue funcionando.
    good = rig.helper.process(data, sign(data, KEY))
    assert good is not None and good["outcome"] == "applied"


# --- Agente --------------------------------------------------------------------------------


def nc_client(rig: Rig, wait: int = 10) -> NetControlClient:
    settings = NetControlSettings(
        exchange_dir=rig.tmp / "netcontrol", wait_seconds=wait, status_max_age_seconds=180
    )

    def sleep(seconds: float) -> None:
        rig.clock[0] += seconds
        rig.helper.step()

    return NetControlClient(settings, wall=lambda: rig.clock[0], sleep=sleep)


def test_client_status_and_request_round_trip(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    agent_side = nc_client(rig)
    assert agent_side.status()["helper"] == "absent"
    rig.helper.startup()
    assert agent_side.ready()
    data, sig = signed()
    status, _, body, code = agent_side.request(data, sig)
    assert status == "succeeded" and code is None
    info = body["netcontrol"]
    assert info["rule_id"] == data["rule_id"] and info["nonce"] == data["nonce"]
    assert info["outcome"] == "applied" and info["verified"] is True
    report = agent_side.status()
    assert report["rules"][0]["rule_id"] == data["rule_id"]
    assert report["rules"][0]["state"] == "active"
    # Helper parado: estado viejo = error, la capacidad deja de anunciarse.
    rig.clock[0] += 600
    assert agent_side.status()["helper"] == "error" and not agent_side.ready()


def test_client_timeout_is_doubtful_not_clean(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.helper.startup()
    settings = NetControlSettings(exchange_dir=tmp_path / "netcontrol", wait_seconds=5)

    def sleep(seconds: float) -> None:
        rig.clock[0] += seconds  # el helper no avanza: nunca responde

    agent_side = NetControlClient(settings, wall=lambda: rig.clock[0], sleep=sleep)
    data, sig = signed()
    status, _, body, code = agent_side.request(data, sig)
    assert status == "failed" and code == "helper_timeout"
    assert body["netcontrol"]["residual_possible"] is True


def test_commands_accept_only_the_envelope_contract() -> None:
    data, sig = signed()
    raw = {
        "request_id": str(uuid.uuid4()),
        "type": "netcontrol_apply",
        "params": {"envelope": data, "signature": sig},
    }
    assert parse_command_full(raw).params["signature"] == sig
    for params in (
        {"envelope": data},
        {"envelope": data, "signature": sig, "script": "x"},
        {"envelope": "x", "signature": sig},
        {"envelope": {str(i): i for i in range(30)}, "signature": sig},
    ):
        with pytest.raises(CommandRejectedError):
            parse_command_full({**raw, "params": params})
    assert "netcontrol_apply" not in capabilities("linux")
    assert "netcontrol_apply" in capabilities("linux", netcontrol=True)
    assert "netcontrol_apply" not in capabilities("darwin", netcontrol=True)


netcontrol_platform = pytest.mark.skipif(sys.platform == "darwin", reason="macOS: solo plan manual")


@netcontrol_platform
def test_runner_reports_and_runs_netcontrol_with_a_ready_helper(
    fake_api: tuple[str, FakeApiState], make_config: Any, tmp_path: Path
) -> None:
    url, state = fake_api
    rig_dir = tmp_path / "rig"
    rig_dir.mkdir()
    rig = Rig(rig_dir, policy="enabled = false\n")
    rig.helper.startup()
    config = make_config(url)
    agent = Agent(
        config,
        make_client(config),
        make_store(config),
        host_info=lambda: HOST,
        metrics=sample,
        inventory=snapshot,
        events=FakeEvents(),
        processes=processes,
        netcontrol=nc_client(rig),
    )
    agent.cycle()
    heartbeat = dict(state.requests)["/agents/heartbeat"]
    assert heartbeat["netcontrol"]["helper"] == "disabled"
    assert "netcontrol_apply" not in heartbeat["host"]["capabilities"]
    rig.set_policy("enabled = true\n")
    rig.helper.step()
    assert "netcontrol_apply" in agent._capabilities()
    data, sig = signed(agent_id=str(agent.identity.agent_id))
    command = {
        "request_id": str(uuid.uuid4()),
        "type": "netcontrol_apply",
        "params": {"envelope": data, "signature": sig},
    }
    state.commands[str(agent.identity.agent_id)] = [command]
    agent.cycle()
    done = dict(state.command_results)[str(command["request_id"])]
    assert done["status"] == "succeeded"
    assert done["data"]["netcontrol"]["outcome"] == "applied"
    agent.cycle()
    heartbeats = [body for path, body in state.requests if path == "/agents/heartbeat"]
    print(heartbeats[-1]["netcontrol"])
    assert heartbeats[-1]["netcontrol"]["rules"][0]["rule_id"] == data["rule_id"]


def test_fixed_vector_shared_with_the_server() -> None:
    # Mismo vector que backend/tests/test_network_response_7g3.py: la clave derivada que el
    # servidor escribe para el equipo firma exactamente igual aquí.
    key = base64.b64decode("lcOAuWNOhignaTHpTOdJLMHWy9j8IjmJiHpiLfpXSPw=")
    env = {"v": 1, "op": "block", "address": "203.0.113.7", "nonce": "00" * 16, "kid": "k1"}
    assert sign(env, key) == "rx34YNOVKr3jSvxesIoIPEq1sWdaVoo69ZzCINVgmj0="


PACKAGING = Path(__file__).resolve().parents[1] / "packaging"


def test_linux_netcontrol_unit_is_hardened_and_not_enabled_by_default() -> None:
    linux = PACKAGING / "linux"
    unit = (linux / "sentra-netcontrol.service").read_text()
    keys = dict(
        line.split("=", 1) for line in unit.splitlines() if "=" in line and not line.startswith("#")
    )
    assert keys["ExecStart"].startswith("/opt/sentra-agent/bin/sentra-agent netcontrol-helper")
    assert keys["CapabilityBoundingSet"] == "CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN"
    assert keys["NoNewPrivileges"] == "true" and keys["ProtectSystem"] == "strict"
    assert keys["StateDirectory"] == "sentra-netcontrol"
    for script in ("install-sentra-agent.sh", "debian/postinst"):
        text = (linux / script).read_text()
        assert "enable sentra-netcontrol" not in text and "start sentra-netcontrol" not in text
    prerm = (linux / "debian" / "prerm").read_text()
    assert "netcontrol-helper revert" in prerm
    example = parse_policy((linux / "netcontrol.toml.example").read_text())
    assert example.enabled is False
    uninstall = (PACKAGING / "windows" / "uninstall-sentra-agent.ps1").read_text(
        encoding="utf-8-sig"
    )
    assert "sentra_agent.netcontrol_helper', 'revert'" in uninstall
