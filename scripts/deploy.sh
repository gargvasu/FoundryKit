#!/usr/bin/env bash
# Generic parameterized remote deployment helper for FoundryKit applications.
# Private host/path settings live strictly outside Git (e.g. ~/.config/foundrykit/<app>.env).
# Does NOT modify Caddy, Tailscale, DNS, Nextcloud, firewalls, or unrelated containers.
set -euo pipefail

CMD=${1:-help}
shift || true
DEPLOY_ENV=${FOUNDRY_DEPLOY_ENV:-""}

if [ -n "$DEPLOY_ENV" ] && [ -f "$DEPLOY_ENV" ]; then
  # shellcheck disable=SC1090
  . "$DEPLOY_ENV"
fi

die() { echo "deploy: ERROR: $*" >&2; exit 1; }
require_host() {
  : "${REMOTE_HOST:?Set REMOTE_HOST in FOUNDRY_DEPLOY_ENV}"
  : "${REMOTE_DIR:?Set REMOTE_DIR in FOUNDRY_DEPLOY_ENV}"
  : "${COMPOSE_PROJECT:?Set COMPOSE_PROJECT in FOUNDRY_DEPLOY_ENV}"
}

remote_compose() {
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE_HOST" \
    "cd '$REMOTE_DIR' && docker compose -p '$COMPOSE_PROJECT' --env-file .env -f compose.yaml $*"
}

case "$CMD" in
  deploy|update)
    require_host
    echo "deploy: Run pre-upgrade backup before restarting:"
    echo "  APP_NAME=\$APP_NAME DB_PATH=\$DB_PATH BACKUP_REPO_DIR=\$BACKUP_REPO_DIR AGE_RECIPIENT=\$AGE_RECIPIENT scripts/backup.sh"
    remote_compose "up -d --remove-orphans"
    ;;
  status)
    require_host
    remote_compose "ps"
    ;;
  logs)
    require_host
    remote_compose "logs --tail=${1:-100}"
    ;;
  rollback)
    require_host
    echo "deploy: Switch APP_IMAGE in $REMOTE_DIR/.env to the previous image tag, then run 'up -d'."
    echo "deploy: Note: application data is not automatically rolled back; use scripts/restore.sh if needed."
    ;;
  *)
    echo "Usage: FOUNDRY_DEPLOY_ENV=/path/to/private.env scripts/deploy.sh {deploy|update|status|logs [N]|rollback}"
    exit 2
    ;;
esac
