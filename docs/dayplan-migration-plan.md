# M9 — DayPlan Migration Plan (Planning Only — Not Yet Executed)

> **Status:** Planning approved; **implementation NOT yet authorized.** DayPlan (`https://github.com/gargvasu/DayPlan`, commit `94deebbcaaaf79d67d512f35be256eb49cdb6151`) has not been modified and will not be modified until M9 is explicitly approved.

## 1. Current DayPlan Architecture

- Four-crate Rust workspace (`dayplan-core`, `byos-storage`, `dayplan-auth`, `dayplan-server`), edition 2024, Rust `1.100.0`, `PolyForm-Noncommercial-1.0.0`.
- Pure domain (`dayplan-core`): `Document`, `Task`, `Settings`, read-time rollover (`max(scheduled_date, local_today)`), `jiff` timezones, commands, history pagination.
- Storage (`byos-storage`): local FS or Nextcloud WebDAV over HTTPS, `ResilientStorage` + `CircuitBreaker`, immutable revision store (`revisions/{n:012}.json` via `If-None-Match: *`). Live Nextcloud `35.0.4.3` confirmed same-second ETag reuse breaks mutable `If-Match`.
- Auth (`dayplan-auth`): local `credentials.json` (mode `0600`) storing WebAuthn passkeys + linked `AppleIdentity`, in-memory session `HashMap`, `SetupGate`, Sign in with Apple (`form_post`, ES256 client-secret JWT, RS256 JWKS).
- Frontend (`web/`): React 19, TypeScript, Vite 8 (`target: ['es2020', 'safari15']`), Tailwind v4 with Safari 15.8 `rgba()` fallbacks + `@supports`, online-first PWA `sw.js`, embedded via `rust-embed`.
- Single distroless container (`gcr.io/distroless/cc-debian12:nonroot`), read-only rootfs, loopback-bound behind Caddy HTTPS, local `tar.gz` backups.

## 2. Existing FoundryKit Capabilities

- `foundry-storage` (direct extraction of `byos-storage`, feature-gated `webdav`).
- `foundry-auth` (`rusqlite` bundled SQLite + Online Backup API, checksummed migrations, passkeys with labels/revocation, Sign in with Apple, persistent hash-only sessions, scoped API keys, RFC 8628 device auth, PKCE S256, audit log, `pending_object_ops` staging, `emergency_reset`).
- `foundry-server` (Axum shell, `utoipa` + optional vendored `utoipa-swagger-ui`, rate limits w/ `429` + `Retry-After`, request IDs, JSON/human tracing, strict CSP + `Origin` check, `/healthz` + `healthcheck`).
- `foundry-client` / `foundry-cli` (PKCE + headless device auth, macOS keyring helper + `0600` fallback).
- `foundry-admin` (host-only `sudo` emergency reset, DB backup/verify, post-restore revocation).
- `web-template/` (reusable auth screens, `SecuritySettings`, `PwaBanner`, Safari 15.8 CSS tokens, PWA SW).
- `scripts/{backup,restore,backup-list}.sh` (`age`-encrypted Git backups with post-restore revocation).

## 3. Components Replaced

| DayPlan Component | Replaced By |
|---|---|
| `crates/byos-storage` | `foundry-storage` |
| `crates/dayplan-auth` (`credentials.json` + in-memory `sessions.rs`) | `foundry-auth` (SQLite-backed) |
| `dayplan-server/src/{security,healthcheck,config,error}.rs` + `auth_routes.rs` | `foundry-server` |
| `web/src/features/auth/*`, `PwaBanner`, `webauthn.ts`, `base64url.ts` | `web-template` shared modules |
| Plaintext local `tar.gz` backups in `prod-remote.sh` | `age`-encrypted Git backup (`scripts/backup.sh` / `restore.sh`) |

## 4. DayPlan-Specific Logic That Remains Unchanged

- `crates/dayplan-core` **unchanged** (task model, validation, read-time rollover, overdue math, `sort_key` reordering, `Settings`, history pagination).
- Domain API behavior under `/api/{plan,history,settings,tasks,reorder,storage/health}` preserved for existing frontend/PWA compatibility (optionally aliased alongside `/api/v1/*`).
- Planner & history UI (`web/src/features/{planner,history}/*`, `usePlan`, `useHistory`, `useToday`, `dates.ts`, `horizon.ts`, `plan.ts`).

## 5. Dependency and Versioning Strategy

- Pin FoundryKit crates by **explicit Git tag** (or fixed commit SHA during M9 staging prior to v0.1 tag) — never unpinned `main`.
- Keep `rust-toolchain.toml` at `1.100.0` and `PolyForm-Noncommercial-1.0.0` license alignment.
- Avoid copying DayPlan source back into FoundryKit; maintain shared security code solely in FoundryKit.

## 6. Existing Authentication-State Migration (One-Time Import)

Provide a dedicated, idempotent, dry-run-capable migration subcommand (e.g., `dayplan-migrate import-auth --credentials credentials.json --db app.db`) that:
1. Reads existing `credentials.json` (verifying `version == 1`).
2. Inside one SQLite transaction: inserts `owner_state.user_id` **verbatim**, imports every `Passkey` JSON into `passkeys` (preserving `cred_id`, counters, backup flags; assigning default labels `"Imported Passkey #1"`), and imports `apple` into `apple_identity` with `apple_disabled = 0`.
3. **Does not** touch or delete the source `credentials.json` (kept as rollback fallback).
4. **Does not** create a `recovery_codes` row, so enrollment stays **closed** immediately.
5. Verifies imported counts match source counts byte-for-byte / structurally before exiting `0`.

## 7. Passkey Compatibility

- Preserve the **exact existing `RP_ID` and `ORIGIN`**.
- Preserve the **exact `owner_state.user_id` UUID** and serialized `webauthn-rs` `Passkey` objects (including `cred_id`, COSE public key, sign count, backup state).
- **Result:** Zero forced passkey reenrollment for existing devices.
- Cookie names: preserve `__Host-dayplan_session` / `__Host-dayplan_apple_tx` (via `FOUNDRY_APP_NAME=dayplan`) so cutover behavior is identical (users simply log in once with their existing passkey after cutover because old in-memory sessions vanish on restart anyway).

## 8. Apple Account Linking Compatibility

- Preserve `issuer`, `subject`, `email_hint`, and `linked_at_ms` verbatim in `apple_identity`.
- Keep the existing Apple Services ID, Key ID, Team ID, `.p8` key file mount, and redirect URI (`/api/auth/apple/callback`) — `foundry-server::auth_routes::apple_callback_router` already mounts **both** `/api/auth/apple/callback` and `/api/v1/auth/apple/callback` specifically for seamless DayPlan compatibility!
- Preserve `apple_disabled = 0` during ordinary migration so iOS 15.8 login works immediately without relinking.

## 9. Existing Task and History Migration

- Keep task/history import **completely independent** from auth migration.
- Read the latest validated `tasks.json` + `settings.json` (or latest verified immutable `RevisionEnvelope` from `revisions/`).
- Validate `schema_version == 1`, task count (`<= 5000`), unique IDs, and timezone validity via `dayplan_core::Document::validate_loaded()`.
- Record SHA-256 of canonical payload + task count + completed count + highest `revision` before and after import.

## 10. Immutable-Revision vs. SQLite Persistence Decision

**Recommended two-phase approach (minimize risk, avoid big-bang rewrite):**
- **M9a (Auth + Infrastructure first):** Keep DayPlan's existing `TaskService` + `foundry-storage` (immutable revisions for WebDAV / conditional FS for local) unchanged while adopting `foundry-auth` (SQLite auth/sessions/audit/API keys), `foundry-server` (security, rate limits, OpenAPI), `foundry-admin`, and `age` backups.
- **M9b (Optional follow-up — only if needed):** Migrate `tasks`/`settings` from immutable revisions into authoritative SQLite tables (using a `pending_object_ops`-backed optional Nextcloud export mirror), verified independently by exporting both stores to canonical JSON and diffing for exact equality.

This honors the principle: *do not assume SQLite task migration is mandatory on day one when existing immutable-revision persistence is already live-tested on Nextcloud `35.0.4.3`.*

## 11. Frontend Integration

- Keep DayPlan's planner and history views intact.
- Replace duplicate auth/settings security cards with FoundryKit's reusable `SetupScreen`, `LoginScreen`, `SecuritySettings`, and `PwaBanner`.
- Retain `dayplan.theme` key (or migrate once on load if changed) and keep Safari 15.8 `rgba()` + `@supports` CSS tokens and `sw.js` exclusions identical.

## 12. CLI and API Integration

- Add scoped DayPlan permissions (`tasks:read`, `tasks:write`, `settings:read`, `settings:write`).
- Keep existing browser session routes working unchanged under `/api/*` during transition while mounting `/api/v1/auth/*` and `/api/v1/openapi.json` (auth-protected).
- Enable a lightweight `dayplan` CLI built on `foundry-client` (e.g., list today's tasks, add task, complete task) using least-privilege scopes.

## 13. Backup and Restore Integration

- Configure a dedicated **private** backup Git repo for DayPlan (separate from source).
- Store only the `age` public recipient on the host; keep decryption key off-host.
- Run daily `scripts/backup.sh` for the SQLite auth/audit DB (and task DB if M9b is adopted); keep Nextcloud immutable revisions mirrored/exported independently until M9b.
- Verify one full off-host `scripts/restore.sh` drill before decommissioning old `tar.gz` backups.

## 14. Staging Deployment

- Run on an **isolated** staging container, port, volume, and synthetic `credentials.json` + synthetic `tasks.json`.
- Never point staging at production Nextcloud namespaces or production Apple keys (use mock Apple / separate test Services ID if testing OIDC).
- Run full migration dry-run, passkey login (virtual authenticator + real browser), task CRUD, emergency reset drill, and `age` backup/restore drill.

## 15. Production Cutover Strategy (Requires Explicit Approval)

1. Take verified pre-migration backups of `credentials.json`, task data/revisions, and current container image tag.
2. Stop the old DayPlan container (**zero overlapping old + new writers**).
3. Run `import-auth` (and `import-tasks` if M9b) against the new isolated `/data/db/app.db`; verify counts and `PRAGMA integrity_check`.
4. Start the new FoundryKit-backed DayPlan container against the **exact same `RP_ID`/`ORIGIN`** and mounted secrets.
5. Verify `/healthz`, passkey login with an existing device (zero reenrollment!), Sign in with Apple login on iOS 15.8, task read/write, and history accuracy.
6. Keep old image and untouched `credentials.json` + old task snapshot for an observation window (e.g., 7 days).

## 16. Rollback Procedure

- If cutover fails **before** new task writes occur: stop new container, start previous DayPlan image with untouched original `credentials.json` and data directory.
- If cutover fails **after** new task writes occur (M9a): `foundry-storage` immutable revisions remain backward-compatible with old DayPlan (or export latest snapshot before rolling back).
- If M9b was applied: run a reverse JSON export back to `tasks.json` / revision envelope before restarting the old image.

## 17. Required Validation Checklist

- Auth equivalence: `user_id`, passkey count/`cred_id`s, Apple `(issuer, subject)` match exactly; enrollment closed immediately.
- Data equivalence: canonical JSON diff of tasks, original dates, completion timestamps, sort order, and settings = empty.
- Compatibility: existing passkey logs in without reenrollment; existing linked Apple Account logs in (verify on real iOS 15.8 standalone PWA).
- Recovery: `sudo foundry-admin <db> auth emergency-reset` verified on staging only.
- Backups: real `age` encrypted backup pushed, decrypted, restored into fresh staging instance, revoked tokens stay dead.

## 18. Estimated M9 Effort

- **M9a (recommended first step — keep immutable revisions, adopt FoundryKit auth/server/admin/backups/CLI):** **~2–3 focused days** + isolated staging/physical-device checks.
- **M9b (optional migration of tasks/settings to authoritative SQLite):** **~1.5–2 additional days**.
