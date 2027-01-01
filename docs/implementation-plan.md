# FoundryKit Implementation Plan

Approved roadmap (M0–M10). DayPlan is a mandatory real production consumer in M9 — FoundryKit v0.1 is not complete solely because the generated reference app works.

## Milestones

| Milestone | Scope | Key Outputs | Status |
|---|---|---|---|
| **M0** | DayPlan audit (`94deebb`), reuse matrix, architecture, ADRs | Phase 0 docs | Complete |
| **M1** | Core workspace (`1.100.0`), strict lints, `foundry-server` skeleton, `web-template` shell, secret & privacy scanner, `Makefile` | Single binary serving embedded SPA; `make check` green | Complete |
| **M2** | `rusqlite` bundled DB worker (WAL, FK, checksummed migrations, Online Backup API), `foundry-auth` extraction (passkeys, Apple `form_post`, labels/revocation, persistent hash-only sessions), `foundry-admin` (`auth emergency-reset`) | Full auth lifecycle + emergency reset tests | Complete |
| **M3** | `foundry-storage` extraction (`byos-storage`, optional features), NFS mount check helper, `pending_object_ops` SQLite staging & recovery | Contract, failure-injection, circuit breaker & staging tests | Complete |
| **M4** | `utoipa` + optional `utoipa-swagger-ui` (vendored, auth-protected, CSP-safe), `/api/v1/*`, request IDs, bounded in-memory rate limits (429 + `Retry-After`), scoped API keys, `foundry-client` + usable CLI binary (PKCE + RFC 8628 `--headless`, keyring + Linux fallback) | API key, CLI auth, rate-limit & OpenAPI tests | Complete |
| **M5** | `age`-encrypted Git backup & restore scripts (cron-ready, flock, online snapshot, integrity check, compress, encrypt, push, remote verify, post-restore cred revocation), secrets conventions | Synthetic round-trip backup/restore verification | Complete (live `age` test pending tool install) |
| **M6** | Reusable frontend admin/settings screens (setup, login, passkeys, Apple link, sessions, CLI installs, API keys, storage/backup health, audit log, version), Safari 15.8 & PWA hardening | Vitest coverage + CSS fallback audit | Complete |
| **M7** | App generator (`templates/app-minimal` + `foundry new` workflow), multi-stage ARM64/AMD64 distroless Dockerfile, parameterized Compose/Caddy/deploy scripts, independent `apps/reference-app` | Independently generated app builds & runs without DayPlan | Complete |
| **M8** | Security review, isolated Linux ARM64 (+ applicable AMD64) integration validation, real performance measurements (RSS, CPU, startup, latency, image size) | Benchmark report, `THIRD_PARTY_NOTICES.md` | Complete (physical iOS & Pi 5 native checks remain pending) |
| **M9** | DayPlan migration to FoundryKit (requires separate explicit approval before touching DayPlan or production data) | Staging equivalence, migration, rollback & cutover | Plan ready (`docs/dayplan-migration-plan.md`); gated |
| **M10** | Production stabilization and FoundryKit v0.1 release | Release authorization & tag | Pending (gated) |
| **M11** | FoundryCliKit & native BYOB server foundation: complete typed OpenAPI 3.1 contracts, centralized `AuthPolicy`, host-only initial setup-code regen, v2/v3 CLI installation metadata + atomic PKCE/device wiring, generic `ClientType`, `SecuritySettings` UI, compatibility discovery (incl. additive `clients` map), opt-in `Server-Timing`, populated migration & E2E auth acceptance | `feat/foundryclikit-server-foundation` | Complete (pending merge/publish approval) |

## Verification Strategy

- Iterate with targeted tests; at each milestone boundary run `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, frontend `typecheck`/`lint`/`test`, and `scripts/secrets-check.sh`.
- Physical-device iPhone (iOS 15.8 / modern) standalone PWA checks are reported separately from automated/virtual-authenticator tests.

## Milestone Ledger

| Milestone | Commit | Summary | Validation |
|---|---|---|---|
| **M0** | `eee503f`, `564b363` | Verified DayPlan `94deebb`, initialized public repo with `PolyForm-Noncommercial-1.0.0`, local AI excludes, secret scanner, and approved ADRs | `secrets-check: PASS` |
| **M1** | `1c82f81` | Cargo workspace (`1.100.0`), `foundry-server` skeleton, `web-template` shell (with Safari 15.8 tokens & SW), `Makefile` | 11 Rust tests, 7 Vitest tests, clippy/eslint/tsc clean, Vite build 82 ms, `secrets-check: PASS` |
| **M2** | `8e7e9b5` | `foundry-auth` (`rusqlite` bundled + Online Backup API, WebAuthn labels/revocation, persistent sessions, Apple `form_post`, audit log) + host-only `foundry-admin` | 18 Rust tests green (incl. `apple_flow` & `auth_lifecycle`), clippy `-D warnings` clean |
| **M3** | `e62095c` | `foundry-storage` extracted from DayPlan `byos-storage` (feature-gated `webdav`) + `pending_object_ops` SQLite staging queue | All contract, failure-injection (30), mock WebDAV (13), resilience (6), revisions (4), local, and staging tests pass; `--no-default-features` green |
| **M4** | `e8ed395` | `utoipa` + optional `utoipa-swagger-ui`, bounded in-memory rate limits (`429` + `Retry-After`), scoped API keys, RFC 8628 device auth, PKCE, `foundry-client` + `foundry-cli` | All 5 crates clippy clean, `--no-default-features` green, `api_and_cli` integration suite green (0.05 s) |
| **M5** | `da874b2` | `scripts/{backup,restore,backup-list}.sh`, `deploy/cron.example`, `docs/backups-and-secrets.md` | `bash -n`, `secrets-check: PASS`, real `foundry-admin` backup/verify/post-restore-revoke smoke passed (`age` encryption round-trip pending `age` install) |
| **M6** | `7242cf3` | Reusable `web-template` auth screens, `SecuritySettings` (passkeys, Apple, sessions, CLI device approval, API keys, health, audit, theme, version), `PwaBanner` | Prettier, `tsc`, `eslint --max-warnings 0`, 8 Vitest tests, Vite build 1.07 s, CSS fallback & SW hash verified |
| **M7** | `1e2e799` | `deploy/{Dockerfile,compose.production.yml,env.example,caddy/*}`, `scripts/{foundry-new,deploy}.sh`, `templates/app-minimal`, `apps/reference-app`, `docs/deployment.md`, `Makefile` targets | `bash -n`, standalone `apps/reference-app` generated & tested (`1/1 ok`, zero DayPlan dependency) |
| **M8** | `2d1a9ea` + validation | Real `age` v1.4.0 backup/restore (13/13 checks, PQ key regex fix), `security_acceptance` suite, out-of-tree generated app (`rust-toolchain.toml` fix), native ARM64 (`9.70 MiB` image, `4.95 MiB` RSS) & emulated AMD64 (`9.93 MiB` image, `7.50 MiB` RSS) Docker smoke tests, M9 migration plan | All automated checks & full-history Gitleaks PASS |
| **M11** | `7e34165` + finalization | Centralized `AuthPolicy`, host-only setup-code regen, v2/v3 CLI installation metadata, atomic PKCE/device wiring, generic `ClientType` (`native_ios`/`native_macos`/`web_pwa`), `slow_down` polling, typed OpenAPI 3.1 response schemas (`36` paths / `40` ops / `33` schemas), `SecuritySettings` UI, compatibility discovery (+ additive `clients` map & validation), opt-in `Server-Timing`, `docs/native-clients.md` | `make check` PASS, 10/10 Vitest PASS, `cargo audit` 0 vulns (1 inactive `chrono 0.4.46` warning), `secrets-check` PASS, release `foundry-server` 2.4M (`150.80 ms` startup, `7,424 KiB` RSS, `/healthz` p50 `0.12 ms`), standalone generator app `1/1` PASS |
