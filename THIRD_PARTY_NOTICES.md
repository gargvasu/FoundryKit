# Third-Party Notices

FoundryKit's first-party code is source-available under the **PolyForm Noncommercial License 1.0.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

Third-party dependencies remain licensed under their respective upstream licenses and are **not** relicensed under PolyForm Noncommercial 1.0.0.

## Reference Code Attribution

Selected modules are extracted and generalized from **DayPlan** (`https://github.com/gargvasu/DayPlan`, commit `94deebbcaaaf79d67d512f35be256eb49cdb6151`), Copyright (c) 2027 Vasu Garg, also licensed under PolyForm Noncommercial 1.0.0:
- `crates/foundry-storage` ← `crates/byos-storage`
- `crates/foundry-auth/src/{apple,random,setup}.rs`, `tests/apple_flow.rs` ← `crates/dayplan-auth`
- `crates/foundry-server/src/{lib,config,error,healthcheck,security,auth_routes}.rs` ← `crates/dayplan-server`
- `web-template/` UI primitives, Safari 15.8 CSS tokens, PWA lifecycle, WebAuthn helpers ← `web/`
- `deploy/Dockerfile`, `deploy/compose.production.yml`, `scripts/secrets-check.sh` ← root / `deploy/` / `scripts/`

## Notable Copyleft / Special-Notice Dependencies

### MPL-2.0 (weak file-level copyleft — unmodified upstream source)
- `webauthn-rs`, `webauthn-rs-core`, `webauthn-rs-proto`, `webauthn-authenticator-rs`, `webauthn-attestation-ca` (`0.6.3`) — https://github.com/kanidm/webauthn-rs
- `crypto-glue` (`0.2.3`) — https://github.com/kanidm/crypto-glue
- `lightningcss` (build-time tool via Tailwind v4) — https://github.com/parcel-bundler/lightningcss

### Additions Beyond DayPlan
- `rusqlite` / `libsqlite3-sys` (`MIT` / SQLite public domain) — bundled SQLite + Online Backup API
- `utoipa` / `utoipa-swagger-ui` (`MIT OR Apache-2.0`) — OpenAPI generation and optional vendored Swagger UI
- `flate2` / `zip` / `zlib-rs` (transitive build/asset deps of `utoipa-swagger-ui`, `MIT OR Apache-2.0` / `Zlib`)

### Public-Domain / Dataset / Font Notices (Frontend build/transitive)
- `caniuse-lite` (`CC-BY-4.0`) — browserslist dataset
- `@fontsource-variable/geist` (`OFL-1.1`) — transitive unused font package (FoundryKit uses system fonts)

No GPL, AGPL, LGPL, SSPL, or unlicensed runtime dependencies are intentionally included. Re-audit with `cargo-deny` or `cargo-license` before any public release tag (M10).

## Vendored Swagger UI Assets

- **Package:** `swagger-ui-dist@5.36.0` (Apache-2.0, see `crates/foundry-server/assets/swagger-ui/LICENSE`)
- **Embedded via:** `rust-embed` in `crates/foundry-server/src/openapi.rs` (zero runtime CDN dependencies, zero `zip` build dependency)
- **SHA-256 Checksums:**
  - `swagger-ui.css`: `7eb9f5a125e4bc9b3f0b71869b66d1a3d7c501f972f53d44ef91c2ae6c5bda5e`
  - `swagger-ui-bundle.js`: `b164c5a22535e40dae08c00271674a67e437ec195098c55fcedf8ffac7ac3c88`
  - `swagger-ui-standalone-preset.js`: `5243d492e14505e0cab87ac8b0195d0e615943e651743b2b698450a46eb470be`
  - `LICENSE`: `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`
