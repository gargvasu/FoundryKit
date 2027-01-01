# FoundryKit Requirements

Condensed, authoritative requirements extracted from the project brief. Decisions already settled are marked **Confirmed**; items requiring owner input or later validation are tracked in `docs/adr/`.

## 1. Priorities & Constraints

- Development speed, correctness, security, low memory (~5–25 MiB idle target), near-zero idle CPU, minimal dependencies, architectural simplicity, data ownership, independent deployments, reuse over reimplementation.
- Dev environment: Apple Silicon macOS (or Linux). Targets: Raspberry Pi 5 (Linux ARM64) and AMD64 VPS via Docker, Tailscale, Caddy HTTPS, optional Cloudflare DNS.
- Provisional targets (measured, not guaranteed): simple local API <10 ms (excluding remote network), startup ~1 s, small multi-stage container images.

## 2. Application Model (Confirmed)

- Single-user, single-owner, single-instance, privately deployed.
- Accessible via browser, CLI, and REST API across multiple devices.
- No public registration, no web-managed passwords, no central auth runtime.
- Per-app isolation: auth state, sessions, passkeys, API keys, CLI credentials, SQLite DB, object storage namespace, secrets, backups.
- Single executable + single Docker container per app with embedded frontend assets.

## 3. Authentication & Device Support (Confirmed)

- WebAuthn passkeys (multiple per app, individual revocation, prevent removing last usable method).
- Sign in with Apple (server-side code flow, dynamic ES256 client-secret JWT, RS256 ID token + JWKS verification, `(issuer, subject)` matching only — never email).
- One-time initial enrollment (closed permanently once owner is enrolled; never allow arbitrary Apple Accounts to enroll).
- Account linking and unlinking require active session + fresh passkey reauthentication.
- Security properties: `Secure`/`HttpOnly`/`__Host-` cookies on HTTPS, `SameSite=Lax` session cookie, `SameSite=None; Secure` single-use Apple tx cookie, CSRF/`Origin` check, WebAuthn challenge expiration, user verification, session rotation, OAuth `state`/`nonce` validation, cross-site `form_post` handling.
- Device compatibility: modern iPhone, iPhone on iOS 15.8 (via Apple login), iPad, macOS, Windows, Android, Linux browsers/security keys.

## 4. Emergency Recovery (Confirmed)

- Host-only command: `sudo foundry-admin APP auth emergency-reset`.
- Requires fresh sudo auth, explicit confirmation, root-controlled interface.
- Never exposed via HTTP, Swagger, normal CLI, or MCP.
- Atomically invalidates all passkeys, revokes all sessions, revokes all CLI credentials and API keys, temporarily disables linked Apple auth, preserves application data.
- Generates a cryptographically random single-use recovery code (15-min TTL), stores only its verification hash, invalidates previous codes, never logs it, allows exactly one recovery enrollment, then closes enrollment again.
- Document that unrestricted root/Docker access bypasses ordinary app-level controls.

## 5. CLI, API Keys & Machine Access (Confirmed)

- Reusable Rust API client + CLI foundation (`app auth login`, `app auth login --headless`).
- Browser-authorized login and headless device-authorization flow using established standards (no custom crypto).
- Per-CLI-installation metadata: unique ID, device label, scopes, created/last-used timestamps, expiration, revocation state.
- OS credential store where available; safe fallback for headless Linux.
- Human-readable and JSON output, meaningful exit codes, scoped API keys, credential rotation/revocation, separate automation credentials.
- AI agents never automatically receive unrestricted access.
- API client designed so a local stdio MCP adapter can be added later (non-blocking for v0.1).

## 6. API Infrastructure (Confirmed)

- Versioned REST conventions (`/api/v1/...`), OpenAPI generation, Swagger UI (not publicly exposed).
- Typed request/response DTOs, consistent error envelope, request correlation IDs, validation, pagination, idempotency, optimistic concurrency where required.
- In-memory rate limiting (no Redis): auth-specific limits, per-credential limits, body size limits, bounded concurrency, request timeouts, trusted reverse-proxy config, HTTP 429 with `Retry-After`.

## 7. Persistence & Storage (Confirmed)

- Local SQLite (WAL, foreign keys, transactions, versioned migrations + validation, consistent snapshots, integrity check, graceful shutdown, pre-upgrade backups) on local host storage (NVMe preferred).
- Never run live SQLite on Nextcloud, WebDAV, NFS, or synced desktop folders.
- Optional object storage (apps do not have to enable it): local filesystem, Nextcloud WebDAV over HTTPS, optional host-mounted NFS.
- Preserve DayPlan storage safeguards: path traversal prevention, namespace isolation, size limits, safe redirect blocking, conditional-write capability checks, checksums, timeouts, bounded safe retries, circuit breakers, explicit ambiguous-write handling, health snapshots.
- Do not assume Nextcloud ETags provide atomic mutable compare-and-swap.
- Explicit SQLite + remote object consistency/recovery rules; bounded local staging if uploads must survive outages; never report pending remote writes as completed; no bidirectional sync.

## 8. Encrypted Git Backups & Secrets (Confirmed)

- Dedicated private Git backup repo per app (separate from source repo); 1 backup = 1 commit; never plaintext.
- `age` public-key encryption (application host holds recipient public key; private decryption key stays offline/off-host in separate protected storage).
- Workflow: lock against overlap → consistent SQLite snapshot → metadata → integrity check → compress → encrypt → securely remove temp plaintext → commit → push → verify remote sync → record result.
- Manual, cron-scheduled (daily default), pre-upgrade backups; verification, listing, restore by ID, health status; no auto force-push/rewrite.
- Large objects backed up separately (e.g., Nextcloud), not bloated into Git.
- Restore must never silently reactivate revoked sessions or machine credentials.
- File-based secrets mounted read-only; no secrets in repos, Docker images, logs, or frontend bundles; redaction, scanning, rotation docs.

## 9. Frontend, PWA & Compatibility (Confirmed)

- React + TypeScript + Vite + Tailwind + shadcn/Radix (matching DayPlan).
- Mobile-first + desktop, dark/light/system themes, Safari 15.8+ compatibility (preserve `rgba()` fallbacks for `color-mix()`/`bg-<color>/<alpha>`), safe areas, keyboard a11y, accessible contrast, non-disruptive SW updates.
- Online-first PWA; clear offline and storage-degraded states; no offline mutations; never cache `/api/*`, `/healthz`, or auth callbacks in SW.
- Reusable screens: initial setup, login, passkey management, Apple linking, sessions, CLI installations, API keys/scopes, storage health, backup health, audit activity, general settings, app version.

## 10. Observability, Deployment & Operations (Confirmed)

- Rust `tracing` (human + JSON logs), correlation IDs, error classification, latency, auth events, storage & backup freshness, persistent SQLite audit events (atomic with domain writes where practical; server-verified actor/credential identity only).
- No Elasticsearch, Grafana, Loki, Prometheus, or OpenTelemetry required.
- Multi-stage Docker (ARM64 + AMD64), non-root, read-only rootfs where practical, `cap_drop: [ALL]`, `no-new-privileges`, memory/CPU limits, graceful shutdown, liveness separated from storage availability.
- Standard `Makefile` targets: `dev`, `check`, `test`, `build`, `docker`, `deploy`, `update`, `status`, `logs`, `backup`, `restore`, `rollback`.
- Project generator workflow (`foundry new example-app`) with a small number of tested profiles; generated apps do not depend on DayPlan.

## 11. Explicitly Out of Scope (v0.1)

Multi-tenancy, multi-user collaboration, enterprise RBAC, public registration, billing, subscriptions, password auth, custom crypto, centralized SSO, Kubernetes, microservices, distributed DBs, mandatory PostgreSQL, Redis, Kafka, Elasticsearch, bidirectional file sync, offline mutation sync, plugin marketplaces, HA clusters, enterprise framework features.
