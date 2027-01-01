# Encrypted Git Backups & Secrets Management

## Principles

- **Dedicated private backup repo per app**, completely separate from application source repos and the public FoundryKit repo.
- **One successful backup = one Git commit.** Never rewrite history or force-push automatically.
- **Mandatory `age` public-key encryption:**
  - The application host holds only the public recipient (`age1...`).
  - Private decryption keys (`AGE-SECRET-KEY-1...`) stay strictly off-host in separate protected storage.
  - Plaintext snapshots and decryption keys are never committed.
- **Local backups on the same physical disk are NOT independent disaster recovery.**

## Verification Distinction

- `backup.sh` records **encrypted-artifact creation + remote commit verification**.
- Only `VERIFY_ONLY=1 scripts/restore.sh` proves decryption + SQLite `PRAGMA integrity_check` success. Never conflate the two.

## Restore Safety Invariant

`scripts/restore.sh` invokes `foundry-admin <restored.db> auth post-restore-revoke` before moving the database into place so previously revoked sessions, API keys, and CLI tokens can never silently resurrect.

## Large Objects

Keep Git backup repositories small (default 50 MiB artifact cap). Store large attachments/exports in an independent object-storage backup destination (e.g., Nextcloud or separate encrypted archive).

## File-Based Secrets & Rotation

- Mount secrets read-only at `/run/secrets/` inside containers (mode `0600` on host, directory `0700`).
- Never embed secrets in source code, Git history, Docker images, frontend bundles, or logs.
- Rotate credentials periodically: Nextcloud app passwords, Git deploy keys, API keys (via `/api/v1/auth/api-keys/{id}/rotate`), and Apple `.p8` keys when needed.
- Keep raw secret backups separate from ordinary application backups and encrypted at rest.
