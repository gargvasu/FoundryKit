# FoundryKit Architecture

## 1. High-Level Model

FoundryKit is a **library + template + operations repository**, not a runtime platform. Each generated application compiles to a single Rust executable (with embedded React/Vite static assets) deployed in a single Docker container with its own SQLite database, optional object storage, secrets, and backup repository.

```text
┌────────────────────────────────────────────────────────────────────┐
│  Generated Application Container (single binary, non-root, RO FS)  │
│                                                                    │
│  ┌─────────────────────┐   ┌────────────────────────────────────┐  │
│  │ Embedded SPA (dist) │   │ foundry-server (Axum + Tower)      │  │
│  │ React/TS/Tailwind   │   │  • Request ID, tracing, audit      │  │
│  │ Safari 15.8 + PWA   │   │  • In-memory rate limits & limits  │  │
│  └─────────────────────┘   │  • Security headers & Origin/CSRF  │  │
│                            │  • /api/v1/* + private OpenAPI     │  │
│                            │  • /healthz (process liveness)     │  │
│                            └───────────┬────────────┬───────────┘  │
│                                        │            │              │
│                            ┌───────────▼──┐    ┌────▼───────────┐  │
│                            │ foundry-auth │    │ App Domain     │  │
│                            │ WebAuthn     │    │ (app-specific  │  │
│                            │ Apple OIDC   │    │  routes/repos) │  │
│                            │ Sessions/PAT │    └────┬───────────┘  │
│                            │ Device Auth  │         │              │
│                            └──────┬───────┘         │              │
│                                   │                 │              │
│                            ┌──────▼─────────────────▼───────────┐  │
│                            │ Local SQLite (WAL, FK, migrations) │  │
│                            └────────────────────────┬───────────┘  │
│                                                     │ (optional)   │
│                                              ┌──────▼───────────┐  │
│                                              │ foundry-storage  │  │
│                                              │ Local / Nextcloud│  │
│                                              │ NFS / Resilience │  │
│                                              └──────────────────┘  │
└────────────────────────────────────────────────────────────────────┘
         ▲                                          ▲
         │ HTTPS (Caddy / Tailscale)                │ Host-only (sudo)
  Browser / App CLI                         foundry-admin + backup.sh
```

## 2. Crate Boundaries (Small & Purposeful)

| Crate | Purpose | Origin |
|---|---|---|
| `crates/foundry-storage` | Optional BYOS object storage: `Storage` trait, `StoragePath`, `LocalStorage`, `WebDavStorage` (Nextcloud), optional NFS check helper, `ResilientStorage`, `CircuitBreaker`, `RevisionStore`, conditional-write probe | Extracted directly from DayPlan `crates/byos-storage` |
| `crates/foundry-auth` | Single-owner auth backed by SQLite: WebAuthn passkeys (multi-passkey, labels, revoke, last-method guard), Sign in with Apple (`form_post`, ES256 client secret, RS256 JWKS), persistent sessions (hash-only, device metadata, revoke), scoped API keys, OAuth 2.0 device/browser-PKCE CLI auth, recovery-code verification & emergency-reset transaction | Generalized from DayPlan `crates/dayplan-auth` + new SQLite/token/CLI modules |
| `crates/foundry-server` | Reusable Axum foundation: config loading + redacted `Secret`, SQLite pool/WAL/migrations/online-backup helper, request ID + structured tracing (human/JSON), persistent audit writer, in-memory rate limiting, body/concurrency/timeout layers, security headers + `Origin` check + cookie helpers, auth/session/scope extractors, OpenAPI/Swagger mount (gated), `/healthz` + `healthcheck` subcommand, embedded SPA fallback | Generalized from DayPlan `crates/dayplan-server` + new middleware/SQLite/OpenAPI |
| `crates/foundry-client` | Reusable API client & CLI auth library: PKCE browser login, RFC 8628-style device authorization (`--headless`), OS keyring integration with safe Linux fallback, scoped credential handling, JSON/human output & exit codes, transport abstraction ready for future stdio MCP adapter | New (M4) |
| `crates/foundry-admin` | Host-only CLI binary (`foundry-admin`): `auth emergency-reset`, backup snapshot/verify helpers. Directly operates on host-local SQLite with root ownership + explicit confirmation; never mounted into HTTP/Swagger/normal CLI | New (M2/M5) |

Domain logic is intentionally **not** in FoundryKit crates. Each generated app owns its own `crates/<app>-core` / `crates/<app>-server` (or single app crate) and imports FoundryKit crates via versioned Git tag or workspace path.

## 3. Proposed Repository Structure

```text
FoundryKit/
├── Cargo.toml                  # Workspace, pinned lints & dependency versions
├── rust-toolchain.toml         # 1.100.0 (matching DayPlan)
├── .node-version               # 24
├── .dockerignore               # Secret exclusions enforced by secrets-check.sh
├── Makefile                    # dev, check, test, build, docker, deploy, etc.
├── crates/
│   ├── foundry-storage/        # Extracted from DayPlan byos-storage
│   ├── foundry-auth/           # Generalized from DayPlan dayplan-auth + SQLite
│   ├── foundry-server/         # Axum shell, SQLite runtime, OpenAPI, middleware
│   ├── foundry-client/         # Reusable API client + CLI auth + keyring
│   └── foundry-admin/          # Host-only sudo emergency-reset & admin CLI
├── web-template/               # Reusable React/TS/Vite/Tailwind/PWA shell
│   ├── src/components/ui/      # shadcn/Radix components + Safari 15.8 tokens
│   ├── src/features/auth/      # Setup, login, passkeys, Apple link, CLI approve
│   ├── src/features/settings/  # Security, sessions, API keys, storage, backup, audit
│   ├── src/features/shell/     # Responsive shell, PwaBanner, StorageStatus
│   └── src/lib/                # api.ts, webauthn.ts, base64url.ts, theme.ts
├── templates/                  # App generator profiles (foundry new / cargo-generate)
│   └── app-minimal/            # Base profile with optional storage/Apple toggles
├── apps/
│   └── reference-app/          # Independently generated sample app (notes/bookmarks)
├── deploy/
│   ├── compose.production.yml  # Parameterized hardened Compose file
│   ├── Dockerfile              # Multi-stage ARM64/AMD64 distroless build
│   └── caddy/                  # Example Caddyfiles (private/tailnet & custom domain)
├── scripts/
│   ├── secrets-check.sh        # Extracted & generalized from DayPlan
│   ├── backup.sh               # age-encrypted Git backup + verification (cron-ready)
│   ├── restore.sh              # Decrypt, verify, restore (invalidates old sessions/keys)
│   ├── deploy.sh / remote.sh   # Parameterized SSH/Docker deploy, rollback, status
│   └── nextcloud-live-test.sh  # Opt-in real Nextcloud verification wrapper
└── docs/
    ├── adr/
    ├── requirements.md
    ├── architecture.md
    ├── dayplan-reuse-assessment.md
    └── implementation-plan.md
```

## 4. Key Subsystems

### 4.1 SQLite & Consistency
- Single local file at `<data_dir>/db/app.db` (NVMe recommended). Never on WebDAV/Nextcloud/NFS.
- Opened with: `WAL` journal mode, `synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 5000`.
- Embedded SQL versioned migrations tracked in `schema_migrations` with checksum validation; refuses startup on checksum mismatch or newer unknown schema version.
- Graceful shutdown runs `PRAGMA wal_checkpoint(TRUNCATE)` and closes cleanly.
- Backups use SQLite online backup (`VACUUM INTO` or SQLite Backup API) followed by `PRAGMA integrity_check` — never raw `cp` of a live WAL DB.
- **SQLite + Remote Object Consistency:** Object mutations record a row in SQLite (`pending_object_ops`) with checksum and state (`pending` → `staged` → `uploading` → `committed` | `ambiguous` | `failed`). Local reads/writes stay functional during Nextcloud outages; pending uploads are bounded and surfaced honestly in storage health. No silent success on pending remote writes.

### 4.2 Authentication & Credential Lifecycle
- All persistent auth state lives in SQLite: `owner_account`, `passkeys`, `apple_identity`, `sessions`, `api_keys`, `cli_installations`, `device_auth_requests`, `recovery_tokens`, `audit_events`.
- Only **SHA-256 hashes** of bearer session tokens, API keys, CLI tokens, and recovery codes are stored (compared in constant time via `subtle`).
- Initial setup uses a one-time setup code (or host-provisioned token) and closes permanently once enrolled.
- **Sign in with Apple:** Reuses DayPlan's audited `apple.rs` flow; linked identity checked by `(issuer, subject)` only. Cross-site `form_post` callback bypasses only `require_origin`, while validating `state`, `nonce`, `HttpOnly; SameSite=None; Secure` tx cookie, RS256 ID token + JWKS, replay cache, and live initiating session hash for linking.
- **Passkey reauth step-up:** Linking/unlinking Apple, removing passkeys, or creating long-lived high-privilege API keys require a recent passkey assertion (5-minute single-use window).
- **Last-method guard:** Cannot delete the last passkey unless a linked & enabled Apple Account exists (and cannot unlink Apple when zero passkeys exist).
- **Emergency Reset (`sudo foundry-admin APP auth emergency-reset`):** Executed directly on the host with sudo; runs a single atomic SQLite transaction that clears passkeys, revokes all sessions/CLI creds/API keys, sets `apple_disabled = 1`, records an audit event, and inserts a hashed single-use recovery code (15-min TTL). Because the server checks DB rows on every request (no stale in-memory session allowlist), revocations take effect immediately even if the container is running.

### 4.3 CLI & Machine Access
- **Browser-authorized login (`app auth login`):** RFC 8252 native-app loopback redirect + PKCE (S256). Owner signs in via browser, reviews requested scopes & device label, approves; CLI receives a scoped token bound to a `cli_installations` row.
- **Headless login (`app auth login --headless`):** RFC 8628 device authorization flow (short user code + polling interval + expiry). Owner approves from any authenticated browser session.
- **No custom crypto.** Token format: prefixed random 256-bit secret (e.g., `fk_<id>_<secret>`); server verifies SHA-256 hash in constant time and updates `last_used_at` (throttled to reduce SQLite writes).
- Storage: OS keyring (`keyring` crate) on macOS/Windows/Linux desktop; `0600` file fallback (explicit opt-in/env flag) for headless Linux.

### 4.4 API, Rate Limiting & OpenAPI
- Routes versioned under `/api/v1/*` (health liveness at `/healthz` remains unversioned and never depends on Nextcloud).
- Consistent error JSON envelope: `{ "error": { "code": "...", "message": "...", "request_id": "..." } }`.
- OpenAPI generated from typed Rust structs (candidate: `utoipa` + `utoipa-swagger-ui` — confirmed in ADR-0001/M4). Mounted **only** behind owner session auth or disabled by default in public mode.
- In-memory rate limiting (no Redis): bounded token-bucket/GCRA map keyed by client IP (for auth endpoints; honours configured trusted proxy header count only) and by credential ID (for authenticated API calls). Emits `429 Too Many Requests` + `Retry-After`.
- Global Tower layers: `RequestBodyLimit`, `ConcurrencyLimitLayer`, `TimeoutLayer`, request ID + tracing span, security headers (`CSP`, `nosniff`, `same-origin`, `DENY`, `no-store` on `/api`).

### 4.5 Frontend & Safari 15.8 Strategy
- Reuse DayPlan's `web/` stack verbatim: React 19, TypeScript, Vite 8 (`target: ['es2020', 'safari15']`), Tailwind v4, shadcn/Radix, `lucide-react`, system fonts (zero font download).
- Preserve all DayPlan `rgba()` fallbacks + `@supports (color: color-mix(...))` progressive enhancement in `index.css` so Safari 15.8 never renders 1:1 invisible buttons.
- Online-first SW (`sw.js`) with build-hash cache rotation, manual update banner (`SKIP_WAITING`), and strict exclusion of `/api/*`, `/healthz`, auth callbacks, non-GET, cross-origin, and redirects.

## 5. Confirmed Decisions vs. Assumptions & Unknowns

| Category | Item |
|---|---|
- **Confirmed:** Single binary + single container per app; `rusqlite` (bundled SQLite + Online Backup API) authoritative via bounded blocking executor; optional BYOS object storage (compile-time/runtime optional); `utoipa` + optional `utoipa-swagger-ui` (vendored, auth-protected, CSP-safe); Nextcloud `If-Match` NOT trusted for mutable CAS; no central FoundryKit runtime; `age`-encrypted Git backups; host-only `sudo foundry-admin` emergency reset; DayPlan `94deebb` is the sole reference repo; `PolyForm-Noncommercial-1.0.0`.
| **Assumptions** | Single-owner traffic fits well within SQLite single-writer WAL + in-memory rate limiting. `age` will be installed prior to M5 live backup tests. |
| **Unknowns / Open** | Whether iOS 15.8 standalone Home Screen PWA reliably returns from `appleid.apple.com` (DayPlan marked this *not yet verified on physical device*). |
| **Future Work** | Local stdio MCP adapter built over `foundry-client`; S3-compatible backup destination; automated multi-arch GHCR builds if desired. |
