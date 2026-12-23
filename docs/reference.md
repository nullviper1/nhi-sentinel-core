# nhi-sentinel-core reference

[Back to the README](../README.md)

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
review can't be re-decided. If the evidence changes while a review is pending, that review is marked `superseded`.

**Limits.** Unauthenticated requests are limited per client address (`NHI_AUTH_RATE_LIMIT_PER_MINUTE`, default 120, in
memory, per process), each identity keeps at most 100 outstanding challenges, and the last active admin cannot be
revoked.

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
