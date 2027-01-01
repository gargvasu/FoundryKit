# DayPlan Reuse Assessment

- **Reference repository:** `https://github.com/gargvasu/DayPlan` (read-only)
- **Git remote:** `git@github.com:gargvasu/DayPlan.git`
- **Branch / HEAD:** `main` @ `94deebbcaaaf79d67d512f35be256eb49cdb6151` (`docs: add portfolio project metadata`, 2027-01-01)
- **Working tree:** Clean (no untracked or modified files)
- **Authorship:** 100% Vasu Garg (`16/16` squashed/visible commits)
- **DayPlan License:** `PolyForm-Noncommercial-1.0.0` (`LICENSE`, `NOTICE`: `Required Notice: Copyright (c) 2027 Vasu Garg`)
- **Test inventory verified:** 142 Rust `#[test]`/`#[tokio::test]` annotations across `crates/`, 13 Rust integration test files (incl. opt-in `nextcloud_live.rs`), 8 Vitest frontend test files, 1 browser E2E suite (`tests/e2e/e2e.mjs`).

## 1. Reuse Classification Matrix

| Capability | DayPlan Path(s) | Classification | Relevant Tests | Required Modifications | FoundryKit Destination |
|---|---|---|---|---|---|
| Workspace config, strict lints, release profile | `Cargo.toml`, `rust-toolchain.toml`, `clippy.toml`, `.editorconfig` | **Reusable after generalization** | Workspace checks | Remove `dayplan-*` members; decide license field; keep `unsafe_code = "forbid"` & clippy denies | `Cargo.toml`, `rust-toolchain.toml` |
| BYOS storage core, path validation, errors, types | `crates/byos-storage/src/{lib,any,error,local,path,probe,types}.rs` | **Directly reusable** | `tests/local.rs`, `tests/common/contract.rs`, unit tests in `path.rs` | None needed beyond rename/re-export; zero DayPlan coupling already verified | `crates/foundry-storage/src/` |
| Nextcloud WebDAV client + XML parser | `crates/byos-storage/src/webdav/{mod,xml}.rs` | **Directly reusable** | `tests/webdav_mock.rs`, `tests/webdav_failures.rs`, `tests/nextcloud_live.rs` | Change default `user_agent` string; preserve `Accept-Encoding: identity`, `no_proxy`, no-redirect, `PROPFIND` collection check for 200-no-ETag quirk | `crates/foundry-storage/src/webdav/` |
| Resilience, circuit breaker, health snapshot | `crates/byos-storage/src/resilience.rs` | **Directly reusable** | `tests/resilience.rs` | None; already provider-independent | `crates/foundry-storage/src/resilience.rs` |
| Immutable revision store | `crates/byos-storage/src/revisions.rs` | **Directly reusable** | `tests/revisions.rs`, live suite in `tests/nextcloud_live.rs` | Optional utility — keep in `foundry-storage` for apps needing append-only object revisions | `crates/foundry-storage/src/revisions.rs` |
| WebAuthn passkeys & setup gate | `crates/dayplan-auth/src/{lib,random,setup,error}.rs` | **Requires modification** | `crates/dayplan-server/tests/auth_flow.rs` | Parameterize `rp_name` and `DAYPLAN_*` error prefixes; migrate credential store from `credentials.json` to SQLite; add passkey labels, listing, individual revocation, and last-method guard | `crates/foundry-auth/src/` |
| Sign in with Apple (ES256 JWT + RS256 JWKS + `form_post`) | `crates/dayplan-auth/src/apple.rs` | **Reusable after generalization** | `crates/dayplan-auth/tests/apple_flow.rs` | Generalize config env prefix/file path; integrate with SQLite `apple_identity` + `apple_disabled` flag (for emergency reset) | `crates/foundry-auth/src/apple.rs` |
| Sessions | `crates/dayplan-auth/src/sessions.rs` | **Requires modification** | Unit tests in `sessions.rs`, `auth_flow.rs` | Replace in-memory `HashMap` with SQLite-backed sessions (hash-only, device label, user-agent hint, created/last_seen, individual revocation, immediate invalidation on emergency reset) | `crates/foundry-auth/src/sessions.rs` |
| Credential JSON store | `crates/dayplan-auth/src/store.rs` | **Not required (replace)** | Unit tests in `store.rs` | Replace with SQLite schema + atomic transactions; keep permission-hardening & corrupt-state fail-closed lessons | Replaced by SQLite in `foundry-auth` |
| HTTP security headers, `Origin` check, cookie helpers | `crates/dayplan-server/src/security.rs` | **Reusable after generalization** | `auth_flow.rs` | Parameterize cookie names (`__Host-<app>_session`, `__Host-<app>_apple_tx`); add Bearer/API-key auth path, scoped permissions, request ID, and rate-limiting hook | `crates/foundry-server/src/security.rs` |
| Auth HTTP routes & Apple callback | `crates/dayplan-server/src/auth_routes.rs` | **Requires modification** | `auth_flow.rs` | Version under `/api/v1/auth/*`; add passkey list/rename/revoke, session list/revoke, API key CRUD, device-auth approval; keep `apple_callback_router` isolated from `require_origin` | `crates/foundry-server/src/auth_routes.rs` |
| App router, embedded SPA, `build.rs`, `healthcheck.rs`, error envelope, `Secret` | `crates/dayplan-server/{build.rs,src/{lib,app,config,error,healthcheck,main}.rs}` | **Reusable after generalization** | Unit tests in `lib.rs`, `config.rs`, `healthcheck.rs` | Parameterize env prefix, binary name, bind/storage config; add SQLite lifecycle, `TimeoutLayer`, JSON/human tracing, OpenAPI/Swagger, `request_id` in `ApiError` | `crates/foundry-server/src/` |
| DayPlan domain (`dayplan-core`, `service.rs`, `api.rs`) | `crates/dayplan-core/*`, `crates/dayplan-server/src/{api,service}.rs` | **Not required** | `core.rs`, `api.rs` | DayPlan-specific task/rollover business logic — do **not** copy | Excluded |
| UI primitives & Safari 15.8 CSS fixes | `web/src/components/ui/*`, `web/src/index.css`, `web/src/components/{EmptyState,ErrorState}.tsx` | **Directly reusable** | `web/src/App.test.tsx` | Keep `rgba()` tokens + `@supports (color: color-mix(...))` progressive enhancement; parameterize brand tint | `web-template/src/` |
| Auth frontend & WebAuthn helpers | `web/src/features/auth/*`, `web/src/lib/{webauthn,base64url,api,theme}.ts` | **Reusable after generalization** | `webauthn.test.ts`, `api.test.ts` | Replace `"DayPlan"` strings & `'dayplan.theme'` key; add passkey list/revoke, sessions, API keys, CLI device approval screens | `web-template/src/` |
| PWA & service worker lifecycle | `web/public/{sw.js,theme-init.js,manifest.webmanifest}`, `web/src/pwa.ts`, `web/vite.config.ts`, `web/src/features/shell/PwaBanner.tsx` | **Reusable after generalization** | `web/src/pwa.test.tsx` | Parameterize cache prefix (`__APP_SW_VERSION__`, `<app>-shell-`), manifest name/icons; keep `updateViaCache: 'none'`, manual `SKIP_WAITING`, strict `/api/*` & `/healthz` exclusion | `web-template/` |
| Settings & shell layout | `web/src/features/settings/SettingsView.tsx`, `web/src/features/shell/*`, `web/src/features/notice/*` | **Reusable after generalization** | `notice-context.test.ts` | Remove planner-specific timezone/horizon form; add reusable panels for sessions, passkeys, CLI installs, API keys, backup health, audit log, app version | `web-template/src/features/` |
| Planner & history UI | `web/src/features/{planner,history}/*`, `web/src/lib/{dates,horizon,ids,plan}.ts`, `web/src/hooks/{usePlan,useHistory,useToday}.ts` | **Not required** | `dates/horizon/plan.test.ts` | DayPlan-specific UI and logic — do **not** copy | Excluded |
| Dockerfile & `.dockerignore` | `Dockerfile`, `.dockerignore` | **Reusable after generalization** | Build verification | Parameterize binary name, env vars, add `/data/db` directory | `deploy/Dockerfile`, `.dockerignore` |
| Compose & Caddy examples | `deploy/compose.production.yml`, `examples/caddy/*` | **Reusable after generalization** | Manual review | Parameterize project/container/env names, add `/data/db` volume | `deploy/` |
| Secret scanner | `scripts/secrets-check.sh` | **Directly reusable** | Self-test in `make check` | Generalize secret regexes (add `age` private key `AGE-SECRET-KEY-` and FoundryKit API key prefixes) | `scripts/secrets-check.sh` |
| Deploy/Pi/smoke scripts & `Makefile` | `Makefile`, `scripts/{prod,prod-remote,pi,pi-remote,smoke,e2e-smoke,nextcloud-live-test,gen-icons}.sh` | **Reusable after generalization** | Used across milestones | Parameterize app name/paths/ports; replace plaintext `tar.gz` backup with `age`-encrypted Git backup & restore scripts | `Makefile`, `scripts/` |
| Emergency recovery (`foundry-admin`) | — | **Requires new implementation** | — | Not present in DayPlan | `crates/foundry-admin/` |
| SQLite layer, migrations, backup snapshot | — | **Requires new implementation** | — | Not present in DayPlan (DayPlan used JSON file / WebDAV revisions) | `crates/foundry-server/src/db.rs` |
| Scoped API keys, CLI client, device auth | — | **Requires new implementation** | — | Not present in DayPlan | `crates/foundry-auth/`, `crates/foundry-client/` |
| OpenAPI / Swagger UI | — | **Requires new implementation** | — | Not present in DayPlan | `crates/foundry-server/src/openapi.rs` |
| In-memory rate limiting & request IDs | — | **Requires new implementation** | — | DayPlan only had `SetupGate` lockout + `ConcurrencyLimitLayer(64)` | `crates/foundry-server/src/middleware.rs` |
| Encrypted Git backups (`age`) & cron scripts | — | **Requires new implementation** | — | DayPlan `prod-remote.sh` wrote local `tar.gz` only | `scripts/{backup,restore}.sh` |
| Persistent SQLite audit events | — | **Requires new implementation** | — | DayPlan logged via `tracing` only | `crates/foundry-server/src/audit.rs` |
| Project generator / template | — | **Requires new implementation** | — | Not present in DayPlan | `templates/`, `apps/reference-app/` |

## 2. Verified Real-World Lessons from DayPlan

From DayPlan `docs/nextcloud-integration-testing.md` (Nextcloud `35.0.4.3` behind Caddy, 2027-01-01):
1. **Same-second ETag reuse causes proven lost updates on mutable `PUT (If-Match)`.** ETags only rotated across server integer-second `mtime` boundaries. FoundryKit must never assume Nextcloud mutable `If-Match` is atomic CAS; use immutable `If-None-Match: *` creation (`RevisionStore`) or SQLite-coordinated writes for authoritative state.
2. **SabreDAV collection `GET` quirk:** Returns `HTTP 200 text/html` with no `ETag` on collections. `byos-storage::WebDavStorage::get()` already handles this via `PROPFIND Depth: 0`.
3. **Immutable revisions verified safe on real Nextcloud 35.0.4.3:** 10-way concurrent `If-None-Match: *` race produced 1 winner and 9 `412`/`423` with zero lost updates.

From DayPlan `docs/safari-compatibility.md`:
1. **Tailwind v4 `bg-<color>/<alpha>`** falls back to opaque `var(--color)` on Safari `< 16.2` (no `color-mix()`), producing `1.00:1` invisible destructive buttons. Keep DayPlan's explicit `rgba()` tokens + `@supports` progressive enhancement.
2. **iOS cookie isolation:** Safari tabs and installed Home Screen PWAs keep separate cookie jars and `localStorage`.
3. **Theme key mismatch trap:** Keep `theme-init.js` and `lib/theme.ts` reading the exact same `localStorage` key (derive/parameterize from app name).

From DayPlan `benchmarks/m1-storage.md` (SHA `00a3d40`, Rust `1.100.0`):
- Local 10 KiB GET: `0.022 ms` (Mac) / `0.023 ms` (Pi 5). Local PUT fsync on: `8.0 ms` (Mac `F_FULLFSYNC`) / `1.6 ms` (Pi 5).
- Adding `byos-storage` grows stripped Mac release binary `~1.96 MB → ~5.70 MB` (worth keeping object storage optional via Cargo feature or runtime config!).

## 3. Security-Sensitive Extraction Points

1. `apple_callback_router` must remain the **only** route bypassing `require_origin`, while keeping `state`, `nonce`, `HttpOnly; SameSite=None; Secure` tx cookie, RS256 JWKS verification, replay cache, and live session hash validation for linking.
2. `auth_routes.rs` currently logs generic errors and returns uniform `login_failed` on bad passkey assertions — preserve this to avoid credential/oracle leaks.
3. `store.rs` fails closed on corrupt/unreadable `credentials.json` so enrollment never silently reopens — carry the exact same invariant into SQLite schema/startup checks.
4. `setup.rs` logs the initial setup code once at startup — acceptable for first run only; emergency recovery codes must **never** be logged.
5. `WebDavStorage` enforces `https_only`, `no_proxy`, `Policy::none()` redirects, sensitive `Authorization` header, and `Accept-Encoding: identity` — preserve all of these verbatim.

## 4. Licensing & Dependency Obligations

- DayPlan's first-party code is 100% authored by Vasu Garg and licensed under `PolyForm-Noncommercial-1.0.0`. As sole copyright holder, Vasu can license extracted FoundryKit code as desired (open decision in `ADR-0005`).
- Third-party Rust graph (DayPlan `THIRD_PARTY_NOTICES.md`, 279 external crates for `aarch64-unknown-linux-gnu`): **zero GPL/AGPL/LGPL/SSPL/unlicensed crates**. Six unmodified `MPL-2.0` crates (`crypto-glue`, `webauthn-rs`, `webauthn-rs-core`, `webauthn-rs-proto`, `webauthn-authenticator-rs`, `webauthn-attestation-ca`) require preserving upstream notices and keeping any direct edits to those files under MPL-2.0.
- Third-party npm graph (477 packages): zero GPL/AGPL/LGPL/SSPL. Two build-time `MPL-2.0` (`lightningcss*`), one `CC-BY-4.0` (`caniuse-lite`), one transitive `OFL-1.1` (`@fontsource-variable/geist` — unused since system fonts are used).
- Preserve `THIRD_PARTY_NOTICES.md` and `NOTICE` in FoundryKit. Regenerate notices when adding SQLite, OpenAPI, keyring, or CLI crates.

## 5. Local Environment Check (Observed 2027-01-01)

- `rustc` default on PATH: `1.99.1`; `1.100.0-aarch64-apple-darwin` **is installed** via `rustup` (activated automatically by `rust-toolchain.toml`).
- `node`: `v24.16.0`, `pnpm`: `11.10.0`, `docker`: `29.7.2`, `gitleaks`: `8.30.1`, `sqlite3`: `3.51.0`.
- `age`: **not installed** in the local dev environment (needed before M5 live backup tests).
