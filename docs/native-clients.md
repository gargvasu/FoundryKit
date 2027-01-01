# Native BYOB Client Integration Guide

FoundryKit provides backend-agnostic HTTP, authentication, authorization, and compatibility contracts so native clients (iOS, macOS, desktop CLIs, local MCP servers, and scheduled automation) can connect cleanly without embedding secrets or inventing competing identity models.

## Client Types

`ClientMetadata.client_type` supports generic descriptive classifications (never used for authorization decisions):

- `interactive_cli` — terminal CLI used interactively by the owner
- `automation` — unattended scheduled job or script
- `local_mcp` — local stdio MCP server acting on the owner's behalf
- `native_ios` — native iOS application
- `native_macos` — native macOS application
- `web_pwa` — installed progressive web app
- `other` — any other client

All client-reported metadata is untrusted descriptive information. `auth_method` (`"pkce"` or `"device_flow"`) is strictly determined by the server.

## Authentication Flows for Native Public Clients

Native iOS/macOS applications are public clients and must **never** embed confidential client secrets.

1. **Browser-mediated PKCE S256 (recommended for interactive iOS/macOS):**
   - Generate a high-entropy `code_verifier` and compute `code_challenge = BASE64URL(SHA256(code_verifier))`.
   - Call `POST /api/v1/auth/pkce/start` with `code_challenge`, `device_label`, requested `scopes`, and optional `metadata` (random persistent `installation_id`, nicknames, app/version, `platform`, `arch`, `client_type`).
   - Open the owner-authenticated approval UI in `ASWebAuthenticationSession` (iOS/macOS) or the system browser (never an embedded WebView with shared host cookies).
   - After explicit owner approval (`POST /api/v1/auth/pkce/approve`), exchange the single-use `code` and `code_verifier` via `POST /api/v1/auth/pkce/exchange`.
   - Metadata and scopes are locked before owner approval and persisted atomically with credential issuance; they cannot be altered during token exchange.
   - Store the resulting `fc_*` Bearer token in the OS Keychain / Secure Enclave-backed keychain item.

2. **RFC 8628 Device Authorization (for headless/TV/CLI clients):**
   - Call `POST /api/v1/auth/device/start` with optional `metadata`.
   - Poll `POST /api/v1/auth/device/poll` respecting `interval_secs` (`429 slow_down` if polled faster while pending).
   - Owner inspects metadata via `GET /api/v1/auth/device/lookup?user_code=...` and approves/denies explicitly.

## Redirect URI & Origin Safety

- Do not weaken redirect URI validation to accept arbitrary callback URLs.
- Native clients must pin the server's exact HTTPS origin and verify TLS normally.
- Credentials (`fc_*` Bearer tokens) must never be forwarded across redirects to a different origin or backend.
- Non-cookie Bearer requests do not require an `Origin` header. Sending both a session cookie and a Bearer token is rejected with `400 ambiguous_auth` across all protected HTTP methods.

## Compatibility Discovery

Query `GET /api/compatibility` (version-independent) or `GET /api/v1/compatibility` (versioned) before prompting for login or invoking versioned endpoints.

- `cli` remains stable for existing CLI consumers.
- `clients` is an optional additive map keyed by client family (e.g., `"native_ios"`, `"native_macos"`) carrying `minimum_version` and `recommended_version` without breaking older consumers.
- Compatibility discovery is strictly advisory (no automatic updates, binary downloads, or background polling).
