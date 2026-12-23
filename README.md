# nhi-sentinel-core

[![CI](https://github.com/nullviper1/nhi-sentinel-core/actions/workflows/ci.yml/badge.svg)](https://github.com/nullviper1/nhi-sentinel-core/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Zero-trust runtime enforcement and evidence-based risk governance for non-human identities (NHIs):
API keys, service accounts, workload tokens and AI agents.**

## A single-use challenge

The first exchange succeeds. Reusing the same challenge returns HTTP 401 and records the reason in the audit log.

```text
first 200
repeat 401
['nonce_replayed']
```

<details>
<summary>Reproduce this example</summary>

Run from the repository root with the development dependencies installed. This example uses synthetic data.

```bash
python - <<'PY'
from tempfile import TemporaryDirectory
from contextlib import contextmanager
from tests.conftest import harness, FakeClock
with TemporaryDirectory() as tmp, contextmanager(harness.__wrapped__)(tmp + '/test.db', FakeClock()) as h:
    agent = h.register('demo-agent')
    nonce = h.challenge(agent.identity_id)['nonce']
    for label in ('first', 'repeat'):
        print(label, h.exchange(agent, nonce).status_code)
    print([reason for reason in h.audit_reasons('auth.token') if reason])
PY
```

</details>

Machine identities outnumber human ones in most organizations, yet they usually authenticate with long-lived
static secrets, have no clear owner, and are missing from the inventory. nhi-sentinel-core tackles both halves
of that problem:

| Layer | Package | What it does |
|---|---|---|
| 1. Runtime enforcement | `app/` | Proves *who* an NHI is on every session and cuts it off the instant it's revoked |
| 2. Risk & governance | `engine/` | Scores *how risky* each NHI is, explains why, and routes risky ones to human review |

## Architecture

```mermaid
flowchart LR
    subgraph Client["NHI client (agent / service / workload)"]
        K[Ed25519 private key]
    end

    subgraph L1["Layer 1 · app/ · runtime zero-trust"]
        CH["POST /v1/auth/challenge<br/>256-bit one-time nonce, 60 s TTL"]
        TK["POST /v1/auth/token<br/>burn nonce, verify Ed25519 sig"]
        AUTHZ["Bearer check on every request<br/>expiry + token + identity revocation"]
        RBAC["RBAC admin API<br/>register / revoke / audit"]
    end

    subgraph L2["Layer 2 · engine/ · risk & governance"]
        ING["Inventory ingestion<br/>Pydantic validation + provenance (SHA-256)"]
        SC["Weighted 0-100 score<br/>6 explainable factors, unknown ≠ safe"]
        POL["Deterministic rules R1-R5"]
        REV["Reviewer workflow<br/>approve / remediate / accept_risk"]
    end

    DB[("SQLite<br/>identities · nonces · token hashes<br/>audit_log · assessments · reviews")]

    K -- "1. request challenge" --> CH
    K -- "2. sign(context | id | nonce)" --> TK
    TK -- "3. short-lived token (5 min)" --> K
    K -- "4. Bearer token" --> AUTHZ
    AUTHZ --> RBAC
    RBAC -- admin only --> ING
    ING --> SC --> POL --> REV
    CH & TK & AUTHZ & RBAC & REV --> DB
```

## Verification

```
pytest            113 passed
ruff check        All checks passed (lint + format)
mypy --strict     no issues in 14 source files
bandit            0 issues
```

The suite covers the positive handshake, **replay** (verbatim request replay, a nonce reused after success, a nonce
burned by a forged attempt, a cross-identity nonce), **expiry boundaries** (valid at TTL − 1 ms, rejected at exactly
the TTL, for both nonces and tokens), **immediate revocation** (same clock instant, all tokens, pending nonces,
other identities untouched), RBAC on every admin route for every non-admin role, audit persistence across restarts,
and all **12 synthetic risk fixtures** (exact scores and rule hits).

## Benchmarks

Measured with `python scripts/evaluate.py --iterations 1000` (full output in [`benchmarks.json`](benchmarks.json)):
Python 3.13.14, Windows 11, AMD Ryzen 5 4600H laptop, in-process, file-backed SQLite in WAL mode.

**Detection** against analyst labels on the 12 synthetic fixtures:

| Task | Precision | Recall | F1 |
|---|---:|---:|---:|
| High-risk classification (score ≥ 50) | 1.000 | 0.833 | 0.909 |
| Policy rule hits R1-R5 (10 expected hits) | 1.000 | 1.000 | 1.000 |

The one miss is real and left in on purpose. `nhi-009` is an admin-scoped AI agent in production whose credential
type isn't reported. An analyst labels it high-risk, but it scores 46 because only one factor is unknown. This shows
where a weighted score needs a rule behind it. A natural next rule: admin-scoped AI agent with an unknown
credential type.

> These fixtures are synthetic and small. The labels were written alongside the rules, so treat these numbers as a
> correctness check on documented behavior, not as accuracy on real-world inventories.

**Latency** (1000 iterations):

| Operation | p50 | p95 | p99 |
|---|---:|---:|---:|
| Full handshake (challenge + Ed25519-signed token exchange) | 7.2 ms | 11.7 ms | 15.9 ms |
| Protected request incl. revocation check | 3.9 ms | 8.1 ms | 10.3 ms |
| Risk assessment, per NHI record | 0.049 ms | 0.068 ms | 0.083 ms |

Latency varies from run to run on a laptop. CI re-runs the evaluation and uploads `benchmarks-ci.json` as an artifact.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
python scripts/evaluate.py
```

Run the API:

```bash
export NHI_BOOTSTRAP_ADMIN_PUBKEY=$(python scripts/keygen.py keys/admin.pem)   # private key stays in keys/
uvicorn app.server:app --reload                                                # docs at http://127.0.0.1:8000/docs
```

Or with Docker (non-root, read-only root filesystem, all capabilities dropped, bound to localhost):

```bash
NHI_BOOTSTRAP_ADMIN_PUBKEY=$(python scripts/keygen.py keys/admin.pem) docker compose up --build
```

Client handshake in Python:

```python
from app.client import sign_challenge
import httpx

c = httpx.Client(base_url="http://127.0.0.1:8000")
nonce = c.post("/v1/auth/challenge", json={"identity_id": ID}).json()["nonce"]
token = c.post(
    "/v1/auth/token", json={"identity_id": ID, "nonce": nonce, "signature": sign_challenge(private_key, ID, nonce)}
).json()["access_token"]
c.get("/v1/whoami", headers={"Authorization": f"Bearer {token}"})
```

## Design notes and limits

- **Single-node SQLite** with a process-wide lock keeps nonce consumption and revocation atomic. Scaling out would
  mean moving to Postgres and using `UPDATE ... RETURNING` for the same compare-and-set.
- **No TLS in-process.** Run it behind a TLS-terminating proxy. Bearer tokens must never cross plaintext.
- **Clock.** Expiry uses server time only. Clients never supply timestamps.
- **Out of scope for v0.1:** key rotation for registered NHIs, mTLS / SPIFFE federation, shared (multi-process) rate
  limiting, and live connectors to cloud IAM for inventory collection.

## Reference

Layer 1: runtime zero-trust enforcement (`app/`), Layer 2: evidence-based risk & governance (`engine/`) and the API are in [docs/reference.md](docs/reference.md).

## License

MIT
