#!/usr/bin/env bash
# Generator creating an independent FoundryKit application crate or workspace.
# Usage:
#   scripts/foundry-new.sh <app-slug> [options]
#
# Options:
#   --dir <output-dir>        Destination directory (default: apps/<app-slug>)
#   --foundry-path <path>     Local path dependency to FoundryKit (default: ../..)
#   --foundry-git <url>       Git repository URL for pinned external dependency
#   --foundry-rev <sha|tag>   Explicit Git commit SHA or tag (required with --foundry-git)
#   --workspace               Scaffold core/server/cli multi-crate workspace
#   --with-web                Copy web-template frontend scaffold into <dest>/web
#   --with-deploy             Copy deploy/ and scripts/{backup,restore,backup-list,secrets-check}.sh
#
# Generated applications do NOT depend on DayPlan.
set -euo pipefail

APP_SLUG=${1:?Usage: scripts/foundry-new.sh <app-slug> [options]}
shift

[[ "$APP_SLUG" =~ ^[a-z][a-z0-9_-]*$ ]] || {
  echo "foundry-new: ERROR: app-slug must match ^[a-z][a-z0-9_-]*$" >&2
  exit 2
}

OUT_DIR=""
DISPLAY_NAME=""
FOUNDRY_PATH="../.."
FOUNDRY_GIT=""
FOUNDRY_REV=""
WORKSPACE=0
WITH_WEB=0
WITH_DEPLOY=0

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) OUT_DIR=${2:?missing --dir}; shift 2 ;;
    --display-name) DISPLAY_NAME=${2:?missing --display-name}; shift 2 ;;
    --foundry-path) FOUNDRY_PATH=${2:?missing --foundry-path}; shift 2 ;;
    --foundry-git) FOUNDRY_GIT=${2:?missing --foundry-git}; shift 2 ;;
    --foundry-rev) FOUNDRY_REV=${2:?missing --foundry-rev}; shift 2 ;;
    --workspace) WORKSPACE=1; shift ;;
    --with-web) WITH_WEB=1; shift ;;
    --with-deploy) WITH_DEPLOY=1; shift ;;
    *) echo "foundry-new: unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ -n "$FOUNDRY_GIT" ] && [ -z "$FOUNDRY_REV" ]; then
  echo "foundry-new: ERROR: --foundry-git requires --foundry-rev <sha|tag>" >&2
  exit 2
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
TEMPLATE="$REPO_ROOT/templates/app-minimal"
DEST=${OUT_DIR:-"$REPO_ROOT/apps/$APP_SLUG"}

[ ! -e "$DEST" ] || { echo "foundry-new: ERROR: destination already exists: $DEST" >&2; exit 1; }
mkdir -p "$DEST"

dep_spec() {
  local crate=$1
  if [ -n "$FOUNDRY_GIT" ]; then
    printf '{ git = "%s", rev = "%s" }' "$FOUNDRY_GIT" "$FOUNDRY_REV"
  else
    printf '{ path = "%s/crates/%s" }' "$FOUNDRY_PATH" "$crate"
  fi
}

APP_CRATE=$(printf '%s' "$APP_SLUG" | tr '-' '_')
AUTH_DEP=$(dep_spec foundry-auth)
SERVER_DEP=$(dep_spec foundry-server)
CLIENT_DEP=$(dep_spec foundry-client)

if [ "$WORKSPACE" -eq 1 ]; then
  mkdir -p "$DEST/crates/${APP_SLUG}-core/src" "$DEST/crates/${APP_SLUG}-server/src" "$DEST/crates/${APP_SLUG}-cli/src"
  cat >"$DEST/Cargo.toml" <<EOF
[workspace]
resolver = "3"
members = ["crates/${APP_SLUG}-core", "crates/${APP_SLUG}-server", "crates/${APP_SLUG}-cli"]

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.100"
publish = false
license = "PolyForm-Noncommercial-1.0.0"

[workspace.dependencies]
axum = { version = "0.8", default-features = false, features = ["http1", "tokio", "json", "query"] }
foundry-auth = ${AUTH_DEP}
foundry-server = ${SERVER_DEP}
foundry-client = ${CLIENT_DEP}
rusqlite = { version = "0.44", default-features = false, features = ["bundled", "backup"] }
serde = { version = "1", default-features = false, features = ["std", "derive"] }
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread", "signal"] }
tracing = "0.1"

[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"

[profile.release]
lto = "thin"
codegen-units = 1
strip = "symbols"
EOF
  cat >"$DEST/crates/${APP_SLUG}-core/Cargo.toml" <<EOF
[package]
name = "${APP_SLUG}-core"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
publish.workspace = true
license.workspace = true

[dependencies]
serde.workspace = true

[lints]
workspace = true
EOF
  echo "//! Pure domain crate for ${APP_SLUG}." >"$DEST/crates/${APP_SLUG}-core/src/lib.rs"
  cat >"$DEST/crates/${APP_SLUG}-server/Cargo.toml" <<EOF
[package]
name = "${APP_SLUG}-server"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
publish.workspace = true
license.workspace = true

[dependencies]
${APP_SLUG}-core = { path = "../${APP_SLUG}-core" }
axum.workspace = true
foundry-auth.workspace = true
foundry-server.workspace = true
rusqlite.workspace = true
serde.workspace = true
tokio.workspace = true
tracing.workspace = true

[lints]
workspace = true
EOF
  sed -e "s|__APP_SLUG__|$APP_SLUG|g" \
      -e "s|__APP_CRATE__|$APP_CRATE|g" \
      "$TEMPLATE/src/main.rs" >"$DEST/crates/${APP_SLUG}-server/src/main.rs"
  cat >"$DEST/crates/${APP_SLUG}-cli/Cargo.toml" <<EOF
[package]
name = "${APP_SLUG}-cli"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
publish.workspace = true
license.workspace = true

[dependencies]
foundry-client.workspace = true
tokio.workspace = true

[lints]
workspace = true
EOF
  cat >"$DEST/crates/${APP_SLUG}-cli/src/main.rs" <<EOF
//! CLI skeleton for ${APP_SLUG} built on foundry-client.
fn main() {
    let _ = foundry_client::CredentialStore::default_path("${APP_SLUG}");
}
EOF
else
  mkdir -p "$DEST/src"
  sed -e "s|__APP_SLUG__|$APP_SLUG|g" \
      -e "s|__APP_CRATE__|$APP_CRATE|g" \
      -e "s|foundry-auth = .*|foundry-auth = ${AUTH_DEP}|g" \
      -e "s|foundry-server = .*|foundry-server = ${SERVER_DEP}|g" \
      "$TEMPLATE/Cargo.toml" >"$DEST/Cargo.toml"
  sed -e "s|__APP_SLUG__|$APP_SLUG|g" \
      -e "s|__APP_CRATE__|$APP_CRATE|g" \
      "$TEMPLATE/src/main.rs" >"$DEST/src/main.rs"
fi

cp "$REPO_ROOT/rust-toolchain.toml" "$DEST/rust-toolchain.toml"

if [ "$WITH_WEB" -eq 1 ]; then
  mkdir -p "$DEST/web"
  cp -R "$REPO_ROOT/web-template/." "$DEST/web/"
  rm -rf "$DEST/web/node_modules" "$DEST/web/dist"
  APP_DISPLAY=${DISPLAY_NAME:-$APP_SLUG}
  # Escape sed replacement delimiters safely.
  ESCAPED_DISPLAY=$(printf '%s' "$APP_DISPLAY" | sed -e 's/[&|\\]/\\&/g' -e "s/'/\\\\'/g")
  if [ -f "$DEST/web/src/App.tsx" ]; then
    sed -e "s|const APP_NAME = 'FoundryKit'|const APP_NAME = '${ESCAPED_DISPLAY}'|g" \
        "$DEST/web/src/App.tsx" >"$DEST/web/src/App.tsx.tmp"
    mv "$DEST/web/src/App.tsx.tmp" "$DEST/web/src/App.tsx"
  fi
  if [ -f "$DEST/web/index.html" ]; then
    ESCAPED_HTML=$(printf '%s' "$APP_DISPLAY" | sed -e 's/[&|\\]/\\&/g')
    sed -e "s|<title>FoundryKit App</title>|<title>${ESCAPED_HTML}</title>|g" \
        "$DEST/web/index.html" >"$DEST/web/index.html.tmp"
    mv "$DEST/web/index.html.tmp" "$DEST/web/index.html"
  fi
fi

if [ "$WITH_DEPLOY" -eq 1 ]; then
  mkdir -p "$DEST/deploy" "$DEST/scripts"
  cp -R "$REPO_ROOT/deploy/." "$DEST/deploy/"
  for s in backup.sh restore.sh backup-list.sh secrets-check.sh; do
    cp "$REPO_ROOT/scripts/$s" "$DEST/scripts/$s"
    chmod +x "$DEST/scripts/$s"
  done
fi

if [ -n "$FOUNDRY_REV" ]; then
  printf '%s\n' "$FOUNDRY_REV" >"$DEST/.foundrykit-rev"
fi

echo "foundry-new: created independent app '$APP_SLUG' at $DEST"
