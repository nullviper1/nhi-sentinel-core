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

## Layer 1: runtime zero-trust enforcement (`app/`)

| Control | Implementation |
|---|---|
| Proof of possession | Each NHI registers a raw Ed25519 public key. It authenticates by signing `nhi-sentinel/v1/token-request\|<identity_id>\|<nonce>`. The context prefix provides domain separation, so the signature can't be replayed in another protocol. |
| Freshness / anti-replay | The server issues a 256-bit `secrets.token_urlsafe` nonce, bound to one identity, with a 60 s TTL. The nonce is **burned before the signature is checked**, so each nonce gets exactly one attempt, valid or forged. |
| Short-lived credentials | Access tokens are 256-bit `secrets.token_urlsafe` values with a 5 min TTL. Only their SHA-256 hash is stored, so a database leak doesn't expose live tokens. |
| Immediate revocation | Every protected request re-reads token and identity state from the database. Revoking an identity kills all its tokens and pending nonces in one transaction, with no cache and no grace period. |
| RBAC | Roles are `admin`, `service`, `agent` and `workload`. Admin and governance endpoints return 403 for other roles, and each denial is audited. |
| Audit | A persistent SQLite `audit_log` records every issuance, denial (with the specific reason), admin action and review decision. Clients only ever see a generic `authentication failed`, so the API doesn't enable account enumeration. |

## Layer 2: evidence-based risk & governance (`engine/`)

**Provenance.** Every ingested batch records its source system, collector, evidence time (`collected_at`), the admin
who ingested it, and a SHA-256 of the canonical payload. All ages are measured against the evidence time, so results
are deterministic and reproducible.

**Explainable 0-100 score.** Six weighted factors. Every factor reports its points, its status
(`observed` / `unknown` / `not_applicable`) and a plain-language reason.

| Factor | Weight | Worst case |
|---|---:|---|
| privilege | 25 | `*`, `admin`, `:*` scopes |
| rotation | 20 | static secret unrotated for > 365 days |
| dormancy | 15 | enabled but unused for > 90 days |
| ownership | 15 | no accountable owner |
| exposure | 15 | production |
| credential_type | 10 | static (federated = 0) |

**Unknown is not safe.** A factor with no telemetry scores **60% of its weight**. It's recorded in
`unknown_fields` and lowers `confidence`. A record with no telemetry at all scores 66/100 (high), not 0.

**Deterministic policy rules.** These are independent of the score.

| Rule | Fires when | Severity |
|---|---|---|
| R1 | admin-scoped **static** credential in **production** | critical |
| R2 | no accountable owner | high |
| R3 | static credential rotation overdue (> 90 days) | high |
| R4 | dormant (> 90 days unused) but still enabled | medium |
| R5 | ≥ 2 telemetry fields unknown, so the NHI can't be assessed safely | medium |

**Reviewer workflow.** An NHI with a high/critical score, an R1-R3 hit, or R5 gets a `pending` review. Admins close
it as `approved`, `remediation_required` or `risk_accepted`, with a note. Every decision is audited, and a closed
review can't be re-decided.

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

## API

| Method | Path | Auth |
|---|---|---|
| GET | `/healthz` | none |
| POST | `/v1/auth/challenge` | none |
| POST | `/v1/auth/token` | signed nonce |
| POST | `/v1/auth/revoke` | bearer (self) |
| GET | `/v1/whoami` | bearer |
| POST / GET | `/v1/admin/identities` | admin |
| POST | `/v1/admin/identities/{id}/revoke` | admin |
| GET | `/v1/admin/audit` | admin |
| POST | `/v1/governance/inventory` | admin |
| GET | `/v1/governance/findings[/{nhi_id}]` | admin |
| GET | `/v1/governance/reviews` | admin |
| POST | `/v1/governance/reviews/{id}/decision` | admin |

## Design notes and limits

- **Single-node SQLite** with a process-wide lock keeps nonce consumption and revocation atomic. Scaling out would
  mean moving to Postgres and using `UPDATE ... RETURNING` for the same compare-and-set.
- **No TLS in-process.** Run it behind a TLS-terminating proxy. Bearer tokens must never cross plaintext.
- **Clock.** Expiry uses server time only. Clients never supply timestamps.
- **Out of scope for v0.1:** key rotation for registered NHIs, mTLS / SPIFFE federation, rate limiting on
  `/v1/auth/*`, and live connectors to cloud IAM for inventory collection.

## License

MIT
