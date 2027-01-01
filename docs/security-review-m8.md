# M8 Security Review & Measurement Report

Date: 2027-01-01 (local macOS ARM64 validation; Linux ARM64/AMD64 container validation pending).

## 1. Security Invariants Verified by Automated Tests

| Invariant | Verification |
|---|---|
| `unsafe_code = "forbid"`, strict clippy (`unwrap`/`expect`/`panic`/`print_*` denied) | `cargo clippy --workspace --all-targets -- -D warnings` (PASS) |
| Public-repo secret & privacy scanning (tracked, staged, history, `.dockerignore`, AI tooling) | `scripts/secrets-check.sh` + Gitleaks (PASS) |
| Exact `Origin` check on mutations; Apple `form_post` callback isolated | `foundry-server/tests/api_and_cli.rs` (PASS) |
| WebAuthn passkeys: labels, multi-key, step-up reauth, revocation, last-method guard | `foundry-auth/tests/auth_lifecycle.rs` (PASS) |
| Sign in with Apple: ES256 client-secret JWT, RS256 JWKS rotation, replay cache, `(issuer, subject)` only | `foundry-auth/tests/apple_flow.rs` (PASS) |
| Persistent SQLite sessions (hash-only) survive restart; emergency reset revokes all creds atomically | `foundry-auth/tests/auth_lifecycle.rs` (PASS) |
| Post-restore token revocation kills sessions/API keys/CLI tokens | `foundry-admin` smoke + `auth_lifecycle.rs` (PASS) |
| OpenAPI & Swagger UI require owner session; app-wide CSP never weakened | `foundry-server/tests/api_and_cli.rs` (PASS) |
| Bounded in-memory rate limits return HTTP 429 + `Retry-After` | `foundry-server/tests/api_and_cli.rs` + unit tests (PASS) |
| Scoped API keys, RFC 8628 device auth, PKCE S256 (single-use handoff) | `foundry-auth` + `foundry-server/tests/api_and_cli.rs` (PASS) |
| Path traversal, namespace escape, redirect blocking, ambiguous writes, circuit breaker | `foundry-storage` (30 failure-injection + 13 mock + 6 resilience + 4 revision tests, PASS) |
| Checksummed SQLite migrations + Online Backup API + `PRAGMA integrity_check` | `foundry-auth/src/db.rs` unit tests + `foundry-admin` smoke (PASS) |
| Service worker excludes `/api/*`, `/healthz`, non-GET, cross-origin, redirects | Inspected + `web-template/public/sw.js` |
| Safari 15.8 color fallback preserved in compiled CSS | Verified `#e400141a` / `#ff656833` + `@supports (color: color-mix(...))` |

## 2. Measured Performance (macOS ARM64, Release Builds)

Measured on actual compiled binaries (not projections):

| Artifact | Binary Size | Idle RSS | `/healthz` Latency (50 reqs, urllib) | `healthcheck` Probe |
|---|---|---|---|---|
| `foundry-server` (minimal skeleton) | `2.4 MiB` (stripped) | `7.0 MiB` (`7120 KiB`) | `p50=0.15 ms`, `p95=0.21 ms` | `exit=0` |
| `foundry-admin` (host-only CLI) | `2.1 MiB` (stripped) | n/a (CLI) | n/a | n/a |
| `foundry-cli` (`foundry-client` CLI) | `4.2 MiB` (stripped) | n/a (CLI) | n/a | n/a |
| `reference-app` (full stack: SQLite + WebAuthn + Apple + OpenAPI + Swagger UI) | `24 MiB` *(unstripped, prior to adding `[profile.release]`)* | `11.0 MiB` (`11312 KiB`) | `p50=0.18 ms`, `p95=0.21 ms` | `exit=0` |

Note: `reference-app` `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`) was added to `templates/app-minimal` and `apps/reference-app` after this initial measurement. Idle RSS (`11.0 MiB`) sits squarely inside the `5–25 MiB` target.

## 3. Remaining Verification (Honest Status — Not Yet Performed)

- **Live `age` encryption/decryption round-trip test** (`scripts/backup.sh` + `VERIFY_ONLY=1 scripts/restore.sh`): pending `age` installation on dev/backup hosts.
- **Linux ARM64 (Raspberry Pi 5) and AMD64 container build + integration smoke**: pending isolated Docker build/run approval.
- **Real physical-device iOS 15.8.8 & modern iOS standalone PWA verification** (especially return-to-PWA after `appleid.apple.com` redirect).
- **Real Nextcloud live test** for `foundry-storage` (`#[ignore]`, opt-in only; DayPlan `35.0.4.3` findings preserved).
- **M9 — Mandatory DayPlan migration** and **M10 — Production stabilization / v0.1 release tag** (both gated on explicit owner approval).
- **`cargo-deny` / automated dependency license scan** before public v0.1 release tag.
