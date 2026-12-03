"""Rendimiento sintético de la Fase 7G (SOAR y respuesta de red controlada).

Solo datos SINTÉTICOS y en memoria, salvo el punto 4 (lectura de la base de DATABASE_URL,
nunca producción, sin escribir nada). Ninguna medida toca una red, un firewall ni un agente.

1. Huella material (7G.2): huellas SHA-256 por segundo.
2. Direcciones protegidas (7G.1): comprobaciones por segundo con N entradas.
3. Firma de órdenes (7G.3): firmas HMAC y verificaciones por segundo.
4. Live SOC (7G.7): coste de LiveReader.poll en los cinco canales, con y sin seguimiento de
   huecos de commit.

Uso (desde backend/, con el entorno del backend activo):

    PYTHONPATH=. python ../qa/perf_soar.py [--n 20000] [--protected 2000] [--runs 30]
"""

import argparse
import json
import random
import statistics
import time
from typing import Any

from app.core.permissions import Role, permissions_for
from app.db.session import get_engine
from app.live.stream import GapTracker, LiveReader, allowed_channels
from app.netresponse import protection, signing
from app.netresponse.material import material, material_hash

# Datos sintéticos reproducibles; no es criptografía.
rng = random.Random(7)  # noqa: S311


def rate(count: int, seconds: float) -> float:
    return round(count / seconds, 1) if seconds > 0 else float("inf")


def bench_material(n: int) -> dict[str, Any]:
    started = time.perf_counter()
    for i in range(n):
        material_hash(
            material(
                control_type="endpoint_block_ip",
                target={"address": f"203.0.{i % 250}.{i % 200 + 1}"},
                direction="outbound",
                execution_mode="managed",
                executor_kind="endpoint_agent",
                asset_public_id=f"asset-{i}",
                site_public_id="site",
                executor_agent_id=f"agent-{i}",
                adapter_public_id=None,
                duration_minutes=60,
            )
        )
    return {"material_hashes_per_s": rate(n, time.perf_counter() - started)}


def bench_protection(n: int, entries: int) -> dict[str, Any]:
    protected = [
        e
        for e in (
            protection.entry(f"10.{i // 256 % 256}.{i % 256}.0/24", "critical", "lab", "admin")
            for i in range(entries)
        )
        if e is not None
    ]
    addresses = [f"198.51.{rng.randint(0, 255)}.{rng.randint(1, 254)}" for _ in range(n)]
    started = time.perf_counter()
    for address in addresses:
        protection.evaluate(address, protected)
    return {"protection_checks_per_s": rate(n, time.perf_counter() - started), "entries": entries}


def bench_signing(n: int) -> dict[str, Any]:
    key = signing.derive(b"\x01" * 32, "6f1c1d7e-2b9a-4c43-9d55-1f3e8a0b7c21")
    envelopes = [
        {
            "v": 1,
            "op": "block",
            "address": f"203.0.113.{i % 250 + 1}",
            "nonce": f"{i:032x}",
            "kid": "k1",
        }
        for i in range(n)
    ]
    started = time.perf_counter()
    signatures = [signing.sign(e, key) for e in envelopes]
    signed = time.perf_counter() - started
    started = time.perf_counter()
    ok = all(signing.verify(e, s, key) for e, s in zip(envelopes, signatures, strict=True))
    verified = time.perf_counter() - started
    return {"signs_per_s": rate(n, signed), "verifies_per_s": rate(n, verified), "all_valid": ok}


def bench_live(runs: int) -> dict[str, Any]:
    engine = get_engine()
    reader = LiveReader(engine, None)
    channels = allowed_channels(permissions_for(Role.ADMIN))
    cursor = reader.heads()

    def measure(gaps: GapTracker | None) -> dict[str, float]:
        samples = []
        for _ in range(runs):
            started = time.perf_counter()
            reader.poll(cursor, channels, gaps)
            samples.append((time.perf_counter() - started) * 1000)
        samples.sort()
        return {
            "p50_ms": round(statistics.median(samples), 2),
            "p95_ms": round(samples[int(len(samples) * 0.95) - 1], 2),
        }

    return {
        "channels": list(channels),
        "poll_without_gaps": measure(None),
        "poll_with_gaps": measure(GapTracker(60)),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--n", type=int, default=20_000)
    parser.add_argument("--protected", type=int, default=2_000)
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--no-db", action="store_true", help="omite la medida del Live SOC")
    args = parser.parse_args()
    report: dict[str, Any] = {}
    report.update(bench_material(args.n))
    report.update(bench_protection(args.n, args.protected))
    report.update(bench_signing(args.n))
    if not args.no_db:
        report["live"] = bench_live(args.runs)
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
