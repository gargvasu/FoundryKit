# FoundryKit vs. FoundryCliKit Ownership & Reuse Strategy

## 1. Ownership Boundaries

| Responsibility | Owner |
|---|---|
| Server-side auth, passkeys, Apple Sign In, sessions, CSRF/Origin | **FoundryKit** (`foundry-auth`, `foundry-server`) |
| Credential issuance, SHA-256 verification, scope enforcement, `AuthPolicy` | **FoundryKit** |
| CLI installation & credential metadata persistence (SQLite v2), lifecycle APIs | **FoundryKit** |
| Compatibility discovery (`/api/compatibility` + `/api/v1/compatibility`) | **FoundryKit** |
| OpenAPI 3.1 composition, vendored Swagger UI, structured errors, optional `Server-Timing` | **FoundryKit** |
| Host-only recovery (`emergency-reset`, `regenerate-setup-code`) | **FoundryKit** (`foundry-admin`) |
| Local CLI framework, profiles, installation ID persistence, OS keychain UX | **FoundryCliKit** (future) |
| Local stdio MCP adapter, TUI, ASCII art, charts, Markdown/JSON output, completions | **FoundryCliKit** (future) |
| Client-side compatibility evaluation, caching, manual upgrade notices | **FoundryCliKit** (future) |

## 2. Transition Strategy for `foundry-client` and `foundry-cli`

- Keep `foundry-client` and `foundry-cli` intact in FoundryKit so existing consumers (e.g., DayPlan `dayplan-cli`) continue working without disruption.
- When FoundryCliKit is created as an independent repository, it can depend on FoundryKit's published API contract (OpenAPI 3.1 JSON + compatibility JSON) or re-export protocol helpers without creating circular repository dependencies.
- Never make FoundryKit depend on FoundryCliKit.
