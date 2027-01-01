#!/usr/bin/env bash
# Decrypt, verify, and restore a FoundryKit age-encrypted backup archive.
#
# SAFETY: Automatically revokes all sessions, API keys, and CLI credentials inside the restored
# database so previously revoked credentials can never silently resurrect.
#
# Required env vars:
#   BACKUP_FILE       Path to *.tar.gz.age encrypted backup file
#   AGE_IDENTITY_FILE Path to private age decryption key file (never stored in Git!)
#   TARGET_DB_PATH    Destination SQLite database path (stop the app container first!)
# Optional env vars:
#   FOUNDRY_ADMIN_BIN Path to foundry-admin binary (default: foundry-admin)
#   VERIFY_ONLY=1     Decrypt, verify integrity & checksums without replacing TARGET_DB_PATH
set -Eeuo pipefail
umask 077

: "${BACKUP_FILE:?BACKUP_FILE is required}"
: "${AGE_IDENTITY_FILE:?AGE_IDENTITY_FILE is required}"
: "${TARGET_DB_PATH:?TARGET_DB_PATH is required}"

FOUNDRY_ADMIN_BIN=${FOUNDRY_ADMIN_BIN:-foundry-admin}
VERIFY_ONLY=${VERIFY_ONLY:-0}

die() { echo "restore: ERROR: $*" >&2; exit 1; }

command -v age >/dev/null 2>&1 || die "'age' is not installed"
command -v "$FOUNDRY_ADMIN_BIN" >/dev/null 2>&1 || die "foundry-admin binary not found: $FOUNDRY_ADMIN_BIN"
[ -f "$BACKUP_FILE" ] || die "backup file not found: $BACKUP_FILE"
[ -f "$AGE_IDENTITY_FILE" ] || die "age identity file not found: $AGE_IDENTITY_FILE"

WORK=$(mktemp -d)
cleanup() {
  find "$WORK" -type f -exec rm -f {} + 2>/dev/null || true
  rmdir "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

# 1. Verify ciphertext checksum if sidecar exists.
CHECKSUM_FILE="${BACKUP_FILE%.tar.gz.age}.sha256"
if [ -f "$CHECKSUM_FILE" ]; then
  EXPECTED=$(awk '{print $1}' "$CHECKSUM_FILE")
  ACTUAL=$(sha256sum "$BACKUP_FILE" 2>/dev/null | awk '{print $1}' || shasum -a 256 "$BACKUP_FILE" | awk '{print $1}')
  [ "$EXPECTED" = "$ACTUAL" ] || die "encrypted artifact checksum mismatch"
fi

# 2. Decrypt and unpack into private temp directory.
age -d -i "$AGE_IDENTITY_FILE" -o "$WORK/backup.tar.gz" "$BACKUP_FILE"
tar -C "$WORK" -xzf "$WORK/backup.tar.gz"
[ -f "$WORK/app.db" ] || die "archive is missing app.db"

# 3. Verify SQLite integrity before touching destination.
"$FOUNDRY_ADMIN_BIN" "$WORK/app.db" db verify >/dev/null

if [ "$VERIFY_ONLY" = "1" ]; then
  echo "restore: VERIFY_ONLY OK (decryption + SQLite integrity check succeeded)"
  exit 0
fi

# 4. Revoke all sessions, API keys, and CLI credentials on restored DB.
"$FOUNDRY_ADMIN_BIN" "$WORK/app.db" auth post-restore-revoke >/dev/null

# 5. Atomic replace (remove stale WAL/SHM sidecars if present).
mkdir -p "$(dirname "$TARGET_DB_PATH")"
rm -f "${TARGET_DB_PATH}-wal" "${TARGET_DB_PATH}-shm"
cp "$WORK/app.db" "${TARGET_DB_PATH}.restoring"
chmod 600 "${TARGET_DB_PATH}.restoring"
mv "${TARGET_DB_PATH}.restoring" "$TARGET_DB_PATH"

echo "restore: OK restored to $TARGET_DB_PATH (all sessions, API keys, and CLI credentials revoked)"
