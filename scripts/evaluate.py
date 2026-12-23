"""Measure detection quality and latency.

Detection: compares engine output against the analyst labels in
fixtures/nhi_fixtures.json and reports precision, recall and F1 for
(a) high-risk classification (score >= 50) and (b) policy rule hits.

Latency: times the full Ed25519 handshake (challenge + signed exchange),
an authenticated request with revocation check, and per-record scoring,
all in-process against a temporary SQLite database.

Usage: python scripts/evaluate.py [--iterations N] [--json-out FILE] [--min-f1 X]
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from app.client import generate_keypair, sign_challenge  # noqa: E402
from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from engine import InventoryBatch, assess  # noqa: E402
from engine.assess import HIGH_RISK_THRESHOLD  # noqa: E402

FIXTURES = ROOT / "fixtures" / "nhi_fixtures.json"


def prf(tp: int, fp: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
    }


def percentile(samples: list[float], pct: float) -> float:
    ordered = sorted(samples)
    k = max(0, min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1))))
    return ordered[k]


def latency_summary(samples_s: list[float]) -> dict[str, float]:
    ms = [s * 1000 for s in samples_s]
    return {
        "p50_ms": round(statistics.median(ms), 3),
        "p95_ms": round(percentile(ms, 95), 3),
        "p99_ms": round(percentile(ms, 99), 3),
        "n": len(ms),
    }


def evaluate_detection(data: dict[str, Any]) -> dict[str, Any]:
    batch = InventoryBatch.model_validate(data["batch"])
    truth: dict[str, Any] = data["ground_truth"]
    tp = fp = fn = tn = 0
    rtp = rfp = rfn = 0
    misses: list[dict[str, Any]] = []
    for rec in batch.identities:
        a = assess(rec, batch.collected_at)
        predicted = a.score >= HIGH_RISK_THRESHOLD
        actual = bool(truth[rec.id]["high_risk"])
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif actual and not predicted:
            fn += 1
        else:
            tn += 1
        if predicted != actual:
            misses.append(
                {"nhi_id": rec.id, "score": a.score, "labelled_high_risk": actual, "why_labelled": truth[rec.id]["why"]}
            )
        fired = {v.rule_id for v in a.violations}
        expected = set(truth[rec.id]["rules"])
        rtp += len(fired & expected)
        rfp += len(fired - expected)
        rfn += len(expected - fired)
    return {
        "records": len(batch.identities),
        "high_risk_classification": {**prf(tp, fp, fn), "tn": tn},
        "policy_rules": prf(rtp, rfp, rfn),
        "misclassified": misses,
    }


def evaluate_latency(iterations: int, data: dict[str, Any]) -> dict[str, Any]:
    batch = InventoryBatch.model_validate(data["batch"])
    with tempfile.TemporaryDirectory() as tmp:
        key, pub = generate_keypair()
        settings = Settings(
            auth_rate_limit_per_minute=1_000_000,
            db_path=str(Path(tmp) / "bench.db"),
            bootstrap_admin_name="bench-admin",
            bootstrap_admin_public_key=pub,
        )
        app = create_app(settings)
        admin = app.state.db.get_identity_by_name("bench-admin")
        handshake: list[float] = []
        protected: list[float] = []
        with TestClient(app) as client:
            for _ in range(5):  # warm-up
                n = client.post("/v1/auth/challenge", json={"identity_id": admin.id}).json()["nonce"]
                client.post(
                    "/v1/auth/token",
                    json={"identity_id": admin.id, "nonce": n, "signature": sign_challenge(key, admin.id, n)},
                )
            token: str | None = None
            for _ in range(iterations):
                t0 = time.perf_counter()
                nonce = client.post("/v1/auth/challenge", json={"identity_id": admin.id}).json()["nonce"]
                r = client.post(
                    "/v1/auth/token",
                    json={"identity_id": admin.id, "nonce": nonce, "signature": sign_challenge(key, admin.id, nonce)},
                )
                handshake.append(time.perf_counter() - t0)
                if r.status_code != 200:
                    raise RuntimeError(f"handshake failed during benchmark: {r.text}")
                token = r.json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}
            for _ in range(iterations):
                t0 = time.perf_counter()
                r = client.get("/v1/whoami", headers=headers)
                protected.append(time.perf_counter() - t0)
                if r.status_code != 200:
                    raise RuntimeError("protected call failed during benchmark")

    scoring: list[float] = []
    for _ in range(max(1, iterations // len(batch.identities))):
        for rec in batch.identities:
            t0 = time.perf_counter()
            assess(rec, batch.collected_at)
            scoring.append(time.perf_counter() - t0)
    return {
        "handshake_challenge_plus_token": latency_summary(handshake),
        "protected_request_with_revocation_check": latency_summary(protected),
        "risk_assessment_per_record": latency_summary(scoring),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--iterations", type=int, default=500)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--min-f1", type=float, default=0.0, help="exit 1 if high-risk F1 falls below this")
    args = parser.parse_args()

    data = json.loads(FIXTURES.read_text(encoding="utf-8"))
    detection = evaluate_detection(data)
    latency = evaluate_latency(args.iterations, data)
    report = {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "iterations": args.iterations,
        },
        "detection": detection,
        "latency": latency,
    }

    cls, rules = detection["high_risk_classification"], detection["policy_rules"]
    print(f"nhi-sentinel-core evaluation  (Python {platform.python_version()}, {platform.system()})")
    print(f"\nDetection on {detection['records']} synthetic fixtures")
    print(f"  {'metric':<28}{'precision':>10}{'recall':>10}{'F1':>10}")
    print(f"  {'high-risk (score >= 50)':<28}{cls['precision']:>10.3f}{cls['recall']:>10.3f}{cls['f1']:>10.3f}")
    print(f"  {'policy rules R1-R5':<28}{rules['precision']:>10.3f}{rules['recall']:>10.3f}{rules['f1']:>10.3f}")
    for miss in detection["misclassified"]:
        print(
            f"  miss: {miss['nhi_id']} scored {miss['score']}, labelled high-risk={miss['labelled_high_risk']}"
            f" ({miss['why_labelled']})"
        )
    print(f"\nLatency ({args.iterations} iterations, in-process)")
    print(f"  {'operation':<42}{'p50 ms':>10}{'p95 ms':>10}{'p99 ms':>10}")
    for name, s in latency.items():
        print(f"  {name:<42}{s['p50_ms']:>10.3f}{s['p95_ms']:>10.3f}{s['p99_ms']:>10.3f}")

    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if cls["f1"] < args.min_f1:
        print(f"\nFAIL: high-risk F1 {cls['f1']} < required {args.min_f1}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
