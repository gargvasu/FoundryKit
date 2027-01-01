# M8 Security Review & Validation Report

Date: 2027-01-01.

## 1. Security & Acceptance Invariants (Verified)

| Check | Evidence | Status |
|---|---|---|
| `unsafe_code = "forbid"`, strict clippy (`-D warnings`) | `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| Public-repo secret & privacy scan + full-history Gitleaks | `scripts/secrets-check.sh` + `gitleaks detect --log-opts="--all"` (10 commits, 0 leaks) | PASS |
| `age v1.4.0` key detection (both X25519 & post-quantum `AGE-SECRET-KEY-PQ-1...`) | Caught & fixed during M8; verified against real `age-keygen` output | PASS |
| Real `age` encrypted Git backup & full restore round trip (13 checks) | Temp keypairs, temp bare Git remote, live snapshot, integrity check, 1 backup = 1 commit, push + `ls-remote` verify, overlap lock blocked, failure JSON recorded, unchanged skip, wrong key rejected, corrupted archive rejected, full restore into fresh DB, data equivalence (`notes=2`), post-restore revocation (`sessions=0`, `api_keys=0`, `cli=0`, `passkeys=1`), zero plaintext/keys in Git history | PASS |
| Real `foundry-admin` non-root guard | Effective UID != 0 refused (`emergency-reset must be run with sudo`) | PASS |
| Full M8 security acceptance suite (`security_acceptance.rs`) | Unauthorized `401`, enrollment permanently closed, owner auth, API key scopes (`notes:read` allowed, `notes:write` `403`), headless RFC 8628 + browser PKCE CLI flows, session & revocation persistence across DB restart, passkey reauth step-up + individual revocation, live emergency reset invalidating session/CLI immediately, expired & prior recovery code rejection, single-use recovery + data preservation + enrollment re-closing | PASS |
| Out-of-tree generated app (`scripts/foundry-new.sh` in temp dir) | Zero DayPlan references (fixed stray doc comment), zero AI files, builds independently with copied `rust-toolchain.toml`, unit test green, starts, `/healthz` `200`, `/api/v1/auth/status` `200`, unauth `/api/v1/openapi.json` & `/api/v1/notes` `401` | PASS |
| Auth-protected OpenAPI / vendored Swagger UI & strict CSP | `foundry-server/tests/api_and_cli.rs` | PASS |
| Bounded in-memory rate limits (`429` + `Retry-After`) | `foundry-server/tests/api_and_cli.rs` + unit tests | PASS |
| Apple cross-site `form_post`, ES256 JWT, RS256 JWKS rotation, replay cache | `foundry-auth/tests/apple_flow.rs` (synthetic mock only) | PASS |
| Storage path traversal, redirect blocking, ambiguous writes, circuit breaker, revisions | `foundry-storage` (30 failure-injection + 13 mock + 6 resilience + 4 revision tests) | PASS |
| Safari 15.8 CSS fallback in compiled bundle | Verified `#e400141a` / `#ff656833` + `@supports (color: color-mix(...))` | PASS |

## 2. Actual Resource & Docker Measurements

### Native macOS ARM64 Release Binaries
- `foundry-server` (skeleton): `2.4 MiB` stripped, `7.0 MiB` idle RSS, `/healthz` `p50=0.15 ms` / `p95=0.21 ms`, `healthcheck` `exit=0`.
- `foundry-admin`: `2.1 MiB` stripped.
- `foundry-cli`: `4.2 MiB` stripped.
- `reference-app` (full stack: SQLite + WebAuthn + Apple + OpenAPI/Swagger UI): `11.0 MiB` idle RSS, `/healthz` `p50=0.18 ms` / `p95=0.21 ms`, `healthcheck` `exit=0`. (`24 MiB` unstripped before `[profile.release]` was added to `templates/app-minimal`.)

### Native Linux ARM64 Docker Container (`foundrykit-smoke:arm64`, Docker Desktop)
- Image size: **`10,165,940` bytes (`9.70 MiB`)** distroless non-root.
- Ready latency: `1577.5 ms` (cold container start to first `200` on `/healthz`).
- Idle memory: **`4.953 MiB`**, Idle CPU: **`0.00%`**.
- Hardening verified: `User: nonroot`, `ReadOnlyRootfs: true`, `cap_drop: ALL`, `no-new-privileges`, `/run/secrets` mounted read-only (`RW: false`).
- Embedded SPA `/`, `/manifest.webmanifest`, `/sw.js` return `200`; unknown `/api/nope` returns `404`; `app-server healthcheck` PASS; graceful `SIGTERM` shutdown & restart PASS.

### Emulated Linux AMD64 Docker Container (`foundrykit-smoke:amd64`, QEMU on ARM64 host)
- Image size: **`10,410,705` bytes (`9.93 MiB`)** distroless non-root.
- Idle memory: **`7.504 MiB`**, Idle CPU: **`0.00%`**.
- `healthz`: `ok`, embedded SPA `/`: `200`, `app-server healthcheck`: `PASS`, graceful `SIGTERM` stop: `PASS`.

## 3. Items Not Yet Verified (Reported Honestly)

- **Physical-device iOS 15.8.8 & modern iOS standalone PWA verification** (including return-to-PWA after `appleid.apple.com` redirect).
- **Real Sign in with Apple credentials** (synthetic ES256/RS256 mock server used only).
- **Interactive `sudo foundry-admin ... auth emergency-reset` with UID 0** (real binary UID-0 refusal tested; atomic `emergency_reset` transaction tested live against running server).
- **Native AMD64 VPS & physical Raspberry Pi 5 container benchmarks** (ARM64 measured on Docker Desktop Linux VM; AMD64 emulated).
- **M9 — DayPlan migration** (plan ready in [`dayplan-migration-plan.md`](dayplan-migration-plan.md); implementation gated on approval).
- **M10 — Production stabilization & `v0.1` release tag** (gated on approval).
