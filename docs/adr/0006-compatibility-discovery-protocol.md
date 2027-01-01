# ADR 0006 — Server & CLI Compatibility Discovery Protocol

- **Status:** Accepted
- **Date:** 2027-01-01

## Context

FoundryCliKit-based CLIs need a standardized way to detect whether they are compatible, outdated, partially compatible, or incompatible with a FoundryKit server — without automatic updates, binary downloads, or GitHub release polling.

## Decision

1. Expose a single read-only JSON handler at **both** `GET /api/compatibility` (version-independent) and `GET /api/v1/compatibility`.
2. Return `schema_version: 1`, `application`, `server_version`, `supported_api_versions`, `preferred_api_version`, `cli` (`minimum_version`, `recommended_version`), optional additive `clients` map (keyed by client family such as `"native_ios"` or `"native_macos"`), `capabilities`, `foundrykit_version`, canonical `openapi_sha256`, and optional `release_url` / `upgrade_instructions`.
3. `openapi_sha256` is the lowercase hex SHA-256 of the deterministic JSON serialization (`serde_json::to_vec`) of the composed OpenAPI 3.1 document. A differing hash signals potential drift, **not** automatic incompatibility.
4. Compatibility metadata is intentionally unauthenticated and exposes **no** secrets, hostnames, paths, database details, or owner identity.
5. Client-reported versions are untrusted and never substitute for server-side authorization.

## Consequences

- Future CLIs can discover supported API major versions even after an older major version is removed.
- Zero automatic update infrastructure or background release polling.
