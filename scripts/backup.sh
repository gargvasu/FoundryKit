#!/usr/bin/env bash
# Encrypted Git-based SQLite backup for FoundryKit applications (cron-ready).
#
# Uses public-key encryption via `age` (host stores ONLY the public recipient key;
# decryption keys remain off-host). Never commits plaintext snapshots or secrets.
#
# Required env vars:
#   APP_NAME          Application identifier (e.g. "notes")
#   DB_PATH           Path to live local SQLite database
#   BACKUP_REPO_DIR   Path to dedicated PRIVATE backup Git repository clone
#   AGE_RECIPIENT     age public recipient key (age1...)
# Optional env vars:
#   FOUNDRY_ADMIN_BIN Path to foundry-admin binary (default: foundry-admin)
#   BACKUP_REMOTE     Git remote name (default: origin)
#   BACKUP_BRANCH     Git branch name (default: main)
#   BACKUP_STATUS_FILE Path to write JSON status (default: $BACKUP_REPO_DIR/.status.json, ignored)
#   SKIP_PUSH=1       Commit locally without pushing (for dry-run/staging validation)
set -Eeuo pipefail
umask 077

: "${APP_NAME:?APP_NAME is required}"
: "${DB_PATH:?DB_PATH is required}"
: "${BACKUP_REPO_DIR:?BACKUP_REPO_DIR is required}"
: "${AGE_RECIPIENT:?AGE_RECIPIENT (public age1... key) is required}"

FOUNDRY_ADMIN_BIN=${FOUNDRY_ADMIN_BIN:-foundry-admin}
BACKUP_REMOTE=${BACKUP_REMOTE:-origin}
BACKUP_BRANCH=${BACKUP_BRANCH:-main}
BACKUP_STATUS_FILE=${BACKUP_STATUS_FILE:-"$BACKUP_REPO_DIR/.backup-status.json"}
SKIP_PUSH=${SKIP_PUSH:-0}
LOCK_FILE="${TMPDIR:-/tmp}/foundry-backup-${APP_NAME}.lock"
MAX_ARTIFACT_BYTES=${MAX_ARTIFACT_BYTES:-52428800} # 50 MiB guard for Git repo hygiene

die() {
  echo "backup: ERROR: $*" >&2
  record_status "failed" "$*" "" ""
  exit 1
}

record_status() {
  local state=$1 msg=$2 id=$3 bytes=$4
  local ts
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  mkdir -p "$(dirname "$BACKUP_STATUS_FILE")" 2>/dev/null || true
  printf '{"app":"%s","state":"%s","timestamp":"%s","backup_id":"%s","artifact_bytes":"%s","message":"%s"}\n' \
    "$APP_NAME" "$state" "$ts" "$id" "$bytes" "${msg//\"/\'}" >"$BACKUP_STATUS_FILE" 2>/dev/null || true
}

# 1. Prevent overlapping backup runs (portable flock fallback via mkdir lock).
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCK_FILE"
  flock -n 9 || die "another backup is already running"
else
  if ! mkdir "${LOCK_FILE}.d" 2>/dev/null; then
    die "another backup is already running"
  fi
  trap 'rmdir "${LOCK_FILE}.d" 2>/dev/null || true' EXIT
fi

command -v age >/dev/null 2>&1 || die "'age' is not installed on this host"
command -v git >/dev/null 2>&1 || die "'git' is not installed on this host"
command -v "$FOUNDRY_ADMIN_BIN" >/dev/null 2>&1 || die "foundry-admin binary not found: $FOUNDRY_ADMIN_BIN"
[[ "$AGE_RECIPIENT" == age1* ]] || die "AGE_RECIPIENT must be a public age1... recipient key (never a secret key)"
[ -f "$DB_PATH" ] || die "database file not found: $DB_PATH"
[ -d "$BACKUP_REPO_DIR/.git" ] || die "BACKUP_REPO_DIR is not a Git repository: $BACKUP_REPO_DIR"

WORK=$(mktemp -d)
cleanup() {
  # Best-effort secure cleanup of temporary plaintext snapshot and archive.
  find "$WORK" -type f -exec rm -f {} + 2>/dev/null || true
  rmdir "$WORK" 2>/dev/null || true
  rmdir "${LOCK_FILE}.d" 2>/dev/null || true
}
trap cleanup EXIT

TS=$(date -u +%Y%m%dT%H%M%SZ)
SNAP="$WORK/app.db"
ARCHIVE="$WORK/backup.tar.gz"
ENC_NAME="${APP_NAME}-${TS}.tar.gz.age"
ENC_REL="snapshots/${ENC_NAME}"
ENC_OUT="$BACKUP_REPO_DIR/$ENC_REL"

# 2. Consistent SQLite online snapshot + 3. integrity check.
"$FOUNDRY_ADMIN_BIN" "$DB_PATH" db backup "$SNAP" >/dev/null
"$FOUNDRY_ADMIN_BIN" "$SNAP" db verify >/dev/null

# 4. Compute content checksum (used to skip unchanged scheduled backups when requested).
CONTENT_SHA=$(sha256sum "$SNAP" 2>/dev/null | awk '{print $1}' || shasum -a 256 "$SNAP" | awk '{print $1}')
LAST_SHA_FILE="$BACKUP_REPO_DIR/.last-snapshot.sha256"
if [ "${SKIP_IF_UNCHANGED:-0}" = "1" ] && [ -f "$LAST_SHA_FILE" ] && [ "$(cat "$LAST_SHA_FILE")" = "$CONTENT_SHA" ]; then
  echo "backup: unchanged snapshot (sha256=${CONTENT_SHA:0:12}); skipping commit"
  record_status "skipped_unchanged" "snapshot unchanged since last verified backup" "" "0"
  exit 0
fi

printf '{"app":"%s","created_at":"%s","snapshot_sha256":"%s","format":"foundry-backup-v1"}\n' \
  "$APP_NAME" "$TS" "$CONTENT_SHA" >"$WORK/metadata.json"

# 5. Compress and 6. encrypt with age public key ONLY.
tar -C "$WORK" -czf "$ARCHIVE" app.db metadata.json
mkdir -p "$BACKUP_REPO_DIR/snapshots"
age -r "$AGE_RECIPIENT" -o "$ENC_OUT" "$ARCHIVE"

ARTIFACT_BYTES=$(wc -c <"$ENC_OUT" | tr -d ' ')
[ "$ARTIFACT_BYTES" -gt 0 ] || die "encrypted backup artifact is empty"
if [ "$ARTIFACT_BYTES" -gt "$MAX_ARTIFACT_BYTES" ]; then
  rm -f "$ENC_OUT"
  die "encrypted artifact (${ARTIFACT_BYTES}B) exceeds Git limit (${MAX_ARTIFACT_BYTES}B); move large objects to separate storage"
fi

# 7. Remove plaintext intermediates immediately before Git operations.
rm -f "$SNAP" "$ARCHIVE" "$WORK/metadata.json"

# Encrypted-artifact checksum (distinguished from full decrypted restore verification).
ENC_SHA=$(sha256sum "$ENC_OUT" 2>/dev/null | awk '{print $1}' || shasum -a 256 "$ENC_OUT" | awk '{print $1}')
printf '%s  %s\n' "$ENC_SHA" "$ENC_REL" >"$BACKUP_REPO_DIR/snapshots/${APP_NAME}-${TS}.sha256"

# 8. Commit encrypted artifact (1 backup = 1 commit; never force-push or rewrite history).
git -C "$BACKUP_REPO_DIR" add "$ENC_REL" "snapshots/${APP_NAME}-${TS}.sha256"
git -C "$BACKUP_REPO_DIR" commit -m "backup(${APP_NAME}): ${TS}" --quiet
LOCAL_SHA=$(git -C "$BACKUP_REPO_DIR" rev-parse HEAD)

# 9. Push and 10. verify remote commit matches HEAD.
if [ "$SKIP_PUSH" != "1" ]; then
  git -C "$BACKUP_REPO_DIR" push "$BACKUP_REMOTE" "$BACKUP_BRANCH" --quiet
  REMOTE_SHA=$(git -C "$BACKUP_REPO_DIR" ls-remote "$BACKUP_REMOTE" "refs/heads/${BACKUP_BRANCH}" | awk '{print $1}')
  [ "$REMOTE_SHA" = "$LOCAL_SHA" ] || die "remote verification failed (local=${LOCAL_SHA:0:12}, remote=${REMOTE_SHA:0:12})"
fi

printf '%s\n' "$CONTENT_SHA" >"$LAST_SHA_FILE"
# 11. Record accurate backup status.
record_status "ok" "encrypted artifact committed (restore test NOT performed by backup script)" "$ENC_NAME" "$ARTIFACT_BYTES"
echo "backup: OK id=${ENC_NAME} commit=${LOCAL_SHA:0:12} bytes=${ARTIFACT_BYTES}"
