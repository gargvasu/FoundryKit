# ADR-0002: SQLite as Authoritative DB with Optional BYOS Object Storage

- **Status:** Accepted (Confirmed)
- **Date:** 2027-01-01

## Context

DayPlan stored structured task JSON directly over WebDAV/Nextcloud. Live testing against Nextcloud `35.0.4.3` on 2027-01-01 proved that same-second ETag reuse causes silent lost updates on mutable `PUT (If-Match)`, whereas immutable `If-None-Match: *` creation worked cleanly (`docs/nextcloud-integration-testing.md`).

FoundryKit applications also require transactional auth state (sessions, API keys, CLI creds, revocation), audit events, and relational queries that object storage cannot provide safely or fast.

## Decision

1. **Local SQLite** (on local host storage, NVMe preferred; never on WebDAV, Nextcloud, NFS, or synced folders) is the authoritative transactional database for all app records, auth state, credentials, audit events, and pending remote-object operation metadata.
2. Configure SQLite with `WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 5000`, embedded checksummed migrations, and graceful checkpoint shutdown.
3. **Optional BYOS object storage** (`foundry-storage`) handles blobs/documents/attachments/exports on local FS, Nextcloud WebDAV over HTTPS, or host-mounted NFS.
4. Never assume Nextcloud ETags provide atomic mutable compare-and-swap. Use immutable `If-None-Match: *` revisions (`RevisionStore`) or SQLite coordination for multi-step operations.
5. Track cross-store writes in SQLite (`pending_object_ops`) with bounded local staging and explicit `pending` / `ambiguous` / `committed` states. Local features remain available during Nextcloud outages; pending writes are never reported as remotely committed.

## Consequences

- Fast (<10 ms local API target), ACID transactions, and resilience against Nextcloud downtime.
- Clean separation between transactional records and bulk objects.
- **Confirmed decision:** Use `rusqlite` with bundled SQLite and the native Online Backup API, executed via a small bounded blocking database worker (never running blocking SQLite calls directly on Tokio async threads). No `sqlx` or PostgreSQL in v0.1.
