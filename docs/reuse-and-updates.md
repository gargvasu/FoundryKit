# Reuse & Security Update Strategy

FoundryKit distinguishes between **shared runtime dependencies** (updated by bumping a pinned Git commit/tag) and **generated application-owned scaffolding** (copied once at project generation and updated explicitly when needed).

## 1. Classification Matrix

| Asset | Ownership | Update Mechanism |
|---|---|---|
| `foundry-auth`, `foundry-server`, `foundry-client`, `foundry-storage` | **FoundryKit runtime** | Pinned Git dependency (`rev = "<sha>"` or tag). Bump SHA + `cargo update -p foundry-*` + run tests. |
| `foundry-admin` | **FoundryKit host CLI** | Built from the same pinned FoundryKit revision and installed on the host. |
| `web/src/lib/{authApi,webauthn,base64url}.ts`, `web/src/features/auth/*`, `web/src/features/settings/SecuritySettings.tsx`, `web/src/features/shell/PwaBanner.tsx` | **Template-originated UI** | Copied into the app's `web/` directory (avoiding premature npm package publishing). Track base SHA in `.foundrykit-rev`; diff/refresh from `web-template/` when upgrading. |
| `scripts/{backup,restore,backup-list,secrets-check}.sh` | **Operational scripts** | Copied once via `--with-deploy`. Refresh explicitly from FoundryKit at the target SHA and review `git diff` before committing. |
| `deploy/{Dockerfile,compose.production.yml,env.example,caddy/*}` | **App-owned deployment config** | Generated once via `--with-deploy` and customized per app. |

## 2. How Security Fixes Propagate

1. Fix and test the issue in FoundryKit (`feat/*` or `fix/*`), merge to `main`, and record the new commit SHA (or release tag).
2. In each consumer app (e.g. DayPlan):
   - Update `rev = "<new-sha>"` in `Cargo.toml` and run `cargo test --workspace`.
   - If the fix touches `web-template/` or `scripts/`, diff against the SHA recorded in `.foundrykit-rev`, apply the updated files, update `.foundrykit-rev`, and review `git diff`.
   - Rebuild the container image and run the smoke test before deploying.

## 3. Dependency & Configuration Notes

- **Pinned Git revisions:** Always pin `rev = "<40-char-sha>"` or an immutable release tag in `Cargo.toml` — never an unpinned moving branch.
- **Local dev overrides:** Use an untracked `.cargo/config.toml` with `[patch."https://github.com/gargvasu/FoundryKit.git"]` during local co-development. Never commit local path overrides.
- **Apple Sign In:** Loaded from a protected env file via `AppleConfig::load_from_env_file(Path::new(&path))` (e.g. `FOUNDRY_APPLE_ENV_FILE`).
- **API keys & CLI tokens:** API keys use the `fk_` prefix; CLI tokens use the `fc_` prefix (verified via constant-time SHA-256 hash lookup in SQLite).
- **Origin & Bearer policy:** Use `foundry_server::app::build_app_router_with::<Assets>(...)`. Browser auth endpoints (`/api/v1/auth/*`) enforce strict `Origin`; app API endpoints (`/api/v1/*`) enforce `require_origin_unless_bearer` (allowing non-cookie Bearer requests without `Origin`, and rejecting mixed `Cookie` + `Authorization: Bearer` with `400 ambiguous_auth`).
