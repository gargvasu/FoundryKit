# ADR-0005: License & DayPlan Reuse Attribution

- **Status:** Accepted (Confirmed)
- **Date:** 2027-01-01

## Context

FoundryKit is a **public, source-available** repository from its first commit. DayPlan (`94deebbcaaaf79d67d512f35be256eb49cdb6151`) is authored by Vasu Garg and distributed under `PolyForm-Noncommercial-1.0.0` (`LICENSE`, `NOTICE`: `Required Notice: Copyright (c) 2027 Vasu Garg`). Its dependency graph has zero GPL/AGPL/LGPL/SSPL/unlicensed packages and includes unmodified `MPL-2.0` Rust crates (`webauthn-rs*`, `crypto-glue`) plus two build-time `MPL-2.0` tools (`lightningcss*`).

## Decision

1. License FoundryKit under **`PolyForm-Noncommercial-1.0.0`** (`Copyright (c) 2027 Vasu Garg`), with the complete unmodified `LICENSE` file present from the initial commit.
2. Describe FoundryKit as **source-available software** (not OSI-approved open-source software).
3. Preserve DayPlan commit SHA (`94deebbcaaaf79d67d512f35be256eb49cdb6151`), source-path attribution, and third-party notices (`THIRD_PARTY_NOTICES.md`) for all extracted modules. Keep `MPL-2.0` dependencies unmodified.

## Consequences

- First-party licensing aligns cleanly with DayPlan and permits personal/non-commercial use while reserving commercial rights.
- Third-party dependencies retain their own respective licenses.
