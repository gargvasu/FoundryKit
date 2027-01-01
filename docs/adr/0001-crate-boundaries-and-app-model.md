# ADR-0001: Crate Boundaries & Single-Container Application Model

- **Status:** Accepted (Confirmed)
- **Date:** 2027-01-01

## Context

FoundryKit exists to rapidly build personal single-owner applications that stay lightweight (~5–25 MiB idle on Raspberry Pi 5), independent, and easy to operate. Over-splitting into micro-crates or introducing a central runtime service would slow iteration and raise operational overhead.

## Decision

1. Structure FoundryKit as **five focused crates** plus templates and scripts:
   - `foundry-storage` (extracted from DayPlan `byos-storage`)
   - `foundry-auth` (generalized from DayPlan `dayplan-auth`, SQLite-backed)
   - `foundry-server` (Axum boilerplate, SQLite runtime/migrations, security, rate limiting, OpenAPI, embedded SPA)
   - `foundry-client` (reusable API client + CLI auth + OS keyring)
   - `foundry-admin` (host-only `sudo foundry-admin` binary)
2. Do **not** create a generic `foundry-core` or universal ORM. Domain logic stays in each generated application.
3. Every generated app compiles to a single binary (with embedded frontend assets via `rust-embed`) and deploys as a single distroless Docker container with no centralized FoundryKit runtime service.
4. Keep object storage optional (apps needing only SQLite do not have to configure Nextcloud/WebDAV).

## Consequences

- Small dependency graph and straightforward upgrades via versioned library references.
- Zero inter-service RPC, no sidecars, no Redis, and independent per-app blast radius.
- **Confirmed decision:** Keep `utoipa` in `foundry-server`; put `utoipa-swagger-ui` behind an optional `swagger-ui` Cargo feature enabled by default in generated application templates, using vendored assets and authentication protection without weakening the app-wide CSP.
