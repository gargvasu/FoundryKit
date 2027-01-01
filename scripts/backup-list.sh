#!/usr/bin/env bash
# Lists available encrypted backups in a private backup Git repository.
set -euo pipefail

BACKUP_REPO_DIR=${1:?Usage: backup-list.sh <backup-repo-dir>}
[ -d "$BACKUP_REPO_DIR/snapshots" ] || { echo "No snapshots directory in $BACKUP_REPO_DIR" >&2; exit 1; }
ls -lh "$BACKUP_REPO_DIR/snapshots/"*.tar.gz.age 2>/dev/null || echo "No encrypted backups found."
echo "--- Recent backup commits ---"
git -C "$BACKUP_REPO_DIR" log -n 10 --oneline
