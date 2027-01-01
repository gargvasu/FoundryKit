#!/usr/bin/env bash
# Lightweight generator creating an independent FoundryKit application crate.
# Usage: scripts/foundry-new.sh <app-slug> [--dir <output-dir>] [--foundry-path <path>]
# Generated applications do NOT depend on DayPlan.
set -euo pipefail

APP_SLUG=${1:?Usage: scripts/foundry-new.sh <app-slug> [--dir <output-dir>] [--foundry-path <path>]}
shift

[[ "$APP_SLUG" =~ ^[a-z][a-z0-9_-]*$ ]] || {
  echo "foundry-new: ERROR: app-slug must match ^[a-z][a-z0-9_-]*$" >&2
  exit 2
}

OUT_DIR=""
FOUNDRY_PATH="../.."
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) OUT_DIR=${2:?missing --dir}; shift 2 ;;
    --foundry-path) FOUNDRY_PATH=${2:?missing --foundry-path}; shift 2 ;;
    *) echo "foundry-new: unknown option: $1" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
TEMPLATE="$REPO_ROOT/templates/app-minimal"
DEST=${OUT_DIR:-"$REPO_ROOT/apps/$APP_SLUG"}

[ ! -e "$DEST" ] || { echo "foundry-new: ERROR: destination already exists: $DEST" >&2; exit 1; }
mkdir -p "$DEST/src"

APP_CRATE=$(printf '%s' "$APP_SLUG" | tr '-' '_')
for file in Cargo.toml src/main.rs; do
  sed -e "s|__APP_SLUG__|$APP_SLUG|g" \
      -e "s|__APP_CRATE__|$APP_CRATE|g" \
      -e "s|__FOUNDRY_PATH__|$FOUNDRY_PATH|g" \
      "$TEMPLATE/$file" >"$DEST/$file"
done

cp "$REPO_ROOT/rust-toolchain.toml" "$DEST/rust-toolchain.toml"

echo "foundry-new: created independent app '$APP_SLUG' at $DEST"
