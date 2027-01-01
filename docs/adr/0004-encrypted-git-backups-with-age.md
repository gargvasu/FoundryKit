# ADR-0004: `age`-Encrypted Git Backups & Restore Revocation Rules

- **Status:** Accepted (Confirmed)
- **Date:** 2027-01-01

## Context

DayPlan's `prod-remote.sh` produces local unencrypted `tar.gz` backups on the Pi's disk only — not off-device disaster recovery and unsuitable for pushing to Git. FoundryKit needs simple, verifiable, off-device encrypted backups suitable for small personal apps using cron.

## Decision

1. Use dedicated **private Git repositories** (one per app, separate from source repos) as the default backup destination for small databases and metadata. One successful backup = one Git commit.
2. Encrypt archives with **`age`** using public-key encryption:
   - Host holds only the `age` recipient public key (cannot decrypt historical backups if compromised).
   - Private decryption keys remain off-host in separate protected storage.
   - Never store decryption keys or plaintext backups in Git.
3. Backup workflow (`scripts/backup.sh`): flock overlap guard → SQLite consistent snapshot (`VACUUM INTO` / Backup API) → metadata manifest → `PRAGMA integrity_check` → compress → `age -r <pubkey>` → remove temp plaintext → commit → push → verify remote commit matches HEAD → record status.
4. No automatic force-push or history rewrite. Monitor repo/file size; large object stores back up separately (e.g., Nextcloud or independent disk).
5. **Restore safety invariant (`scripts/restore.sh`):** After restoring a DB snapshot, automatically revoke all restored sessions, API keys, and CLI tokens (or apply a post-restore revocation step) so previously revoked credentials are never silently resurrected.

## Consequences

- True off-device disaster recovery with zero extra backup servers and minimal Pi CPU/memory impact.
- **Prerequisite:** Install `age` on backup/dev hosts (when approved) before M5 live tests.
- Local backups on the same physical Pi disk are explicitly documented as **not** independent disaster recovery.
