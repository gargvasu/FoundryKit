# DayPlan M11 Integration Preparation Plan (Not Yet Executed)

When `feat/foundryclikit-server-foundation` is approved and published to FoundryKit `main`:

1. Update `rev` in DayPlan `Cargo.toml` to the published FoundryKit commit SHA.
2. Replace manual `check_scope` calls in `crates/dayplan-server/src/api.rs` with centralized `foundry_server::security::AuthPolicy::require_scopes(...)` route groups.
3. Pass a `CompatibilityConfig` to `build_app_router_with_compat`:
   - `application`: `"dayplan"`
   - `server_version`: `env!("CARGO_PKG_VERSION")`
   - `cli`: `minimum_version` / `recommended_version` as DayPlan CLI matures
   - `capabilities`: `["tasks.read", "tasks.write", "settings.read", "settings.write", "auth.pkce", "auth.device_flow", "credentials.whoami", "credentials.rename"]`
   - `release_url`: `"https://github.com/gargvasu/DayPlan/releases"`
4. Replace `serde_json::Value` response stubs in DayPlan's OpenAPI paths with concrete typed DTO schemas (`PlanResponse`, `HistoryPageDoc`, `TaskDoc`).
5. Add a populated v1 → v2 SQLite migration test in DayPlan verifying existing tasks, passkeys, Apple identity, sessions, API keys, and CLI credentials survive untouched.
6. Enable optional `FOUNDRY_SERVER_TIMING=1` only when profiling; leave off by default in production if desired.
7. Run full CI (`cargo fmt`, `clippy -D warnings`, `cargo test --workspace`, `cargo audit`, `web` checks), stage on Pi 5, snapshot SQLite with `sqlite3 .backup`, and upgrade cleanly with zero re-enrollment.
