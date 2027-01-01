# FoundryKit

Reusable, lightweight, secure foundation for building, authenticating, deploying, and operating personal single-owner full-stack applications in Rust.

**FoundryKit is source-available software** licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE) (not OSI-approved open-source software). See [NOTICE](NOTICE) for copyright and attribution.

## Design Goals

- Single-user, single-owner, single-instance, privately deployed applications (no multi-tenancy, no public registration, no web-managed passwords, no central auth runtime).
- Single executable and single Docker container per application with embedded React/TypeScript/Vite/Tailwind assets.
- Rust (Axum, Tokio, Tower, `rusqlite` bundled SQLite, Serde) with WebAuthn passkeys and Sign in with Apple.
- Optional Bring-Your-Own-Storage (local filesystem, Nextcloud WebDAV over HTTPS, optional host-mounted NFS) with resilience and circuit breakers.
- Host-only emergency recovery (`sudo foundry-admin <app> auth emergency-reset`).
- Scoped API keys and browser/headless CLI authorization, designed for future local stdio MCP adapters.
- `age`-encrypted Git backups via dedicated private backup repositories.
- Tailscale-first private compute targeting Linux ARM64 (e.g. Raspberry Pi 5) and AMD64 VPS deployments behind optional Caddy HTTPS.

## Documentation

- [docs/requirements.md](docs/requirements.md) — Functional, security, operational, and out-of-scope requirements.
- [docs/architecture.md](docs/architecture.md) — Crate boundaries, runtime model, auth, persistence, backup, and frontend design.
- [docs/dayplan-reuse-assessment.md](docs/dayplan-reuse-assessment.md) — Reuse audit of [DayPlan](https://github.com/gargvasu/DayPlan) (`94deebb`).
- [docs/implementation-plan.md](docs/implementation-plan.md) — Approved M0–M11 roadmap, verification strategy, and ledger.
- [docs/native-clients.md](docs/native-clients.md) — Native BYOB client integration guide (iOS/macOS, PKCE S256, `ASWebAuthenticationSession`, compatibility).
- [docs/foundryclikit-ownership.md](docs/foundryclikit-ownership.md) — FoundryKit vs FoundryCliKit ownership boundaries.
- [docs/dayplan-m11-integration-plan.md](docs/dayplan-m11-integration-plan.md) — Read-only plan for adopting M11 contracts in DayPlan.
- [docs/adr/](docs/adr/README.md) — Architecture decision records.

## Status

Implementation in progress following approved Phase 0 architecture and ADR decisions.

## Reference Attribution

Selected infrastructure modules are extracted and generalized from [DayPlan](https://github.com/gargvasu/DayPlan) at commit `94deebbcaaaf79d67d512f35be256eb49cdb6151` (PolyForm Noncommercial 1.0.0, Copyright (c) 2027 Vasu Garg). Generated applications have no build-time or runtime dependency on DayPlan.
