# ADR-0003: SQLite-Backed Auth State & Host-Only Emergency Recovery

- **Status:** Accepted (Confirmed)
- **Date:** 2027-01-01

## Context

DayPlan's `dayplan-auth` uses a local `credentials.json` file plus an in-memory session `HashMap`, with no individual passkey revocation, no API keys/CLI installations, and no structured emergency reset. FoundryKit requires persistent multi-device sessions, scoped machine credentials, immediate revocation, and a host-only recovery mechanism that is never exposed over HTTP.

## Decision

1. Reuse DayPlan's WebAuthn (`webauthn-rs`), Sign in with Apple (`apple.rs`), `SetupGate`, and `Origin`/cookie security model verbatim where applicable, replacing `store.rs` and the in-memory `sessions.rs` map with SQLite tables inside `foundry-auth`.
2. Store only **SHA-256 hashes** of session tokens, API keys, CLI tokens, and recovery codes; verify in constant time using `subtle`.
3. Validate active session/credential rows against SQLite on every authenticated request (no stale in-memory allowlist).
4. Implement `sudo foundry-admin APP auth emergency-reset` as a separate host-only binary (`foundry-admin`) that:
   - Requires fresh sudo auth under host policy and interactive confirmation.
   - Executes a single atomic SQLite transaction (WAL-safe) that deletes all passkeys, revokes all sessions/CLI creds/API keys, sets `apple_disabled = 1`, records an audit event, and inserts a hashed single-use recovery code (15-min TTL) while invalidating prior codes.
   - Never prints the recovery code to logs; displays it only once on the root TTY, allows exactly one recovery enrollment, and closes enrollment again immediately afterward.
   - Has zero HTTP, Swagger, normal CLI, or MCP exposure.
5. Document explicitly that unrestricted root or Docker access on the host can bypass ordinary application-level controls.

## Consequences

- Immediate revocation even while the application container stays running — no restart or custom admin HTTP socket required.
- Zero network attack surface for emergency recovery.
- Slightly higher per-request cost (~microseconds local SQLite indexed lookup by SHA-256 hash), well within the <10 ms budget.
- **Note:** Do not modify host sudoers, group membership, or SSH configuration from FoundryKit scripts.
