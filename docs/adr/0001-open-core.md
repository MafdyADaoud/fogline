# ADR 0001: Open-core boundary and licence

- **Status:** Partly accepted. The web dashboard living in a separate private repository was accepted by the maintainer on 2026-12-23 (#5), as was the Apache-2.0 licence earlier. The rest of point 3 (`fogline-api`, `fogline-worker`, `fogline-game`, the Postgres side of `fogline-store`) and the placement of billing and enterprise SSO are still proposed.
- **Date:** 2026-12-15

## Context

Fogline needs developers to trust it. Developers trust tools they can read, run locally and verify, especially tools that measure people. At the same time, a hosted team platform needs a sustainable business.

## Decision

1. This public repository is licensed under **Apache-2.0**, which includes an explicit patent grant that enterprise legal teams accept easily.
2. It holds everything a developer or a single team needs to run Fogline on their own infrastructure: `fogline-core`, `fogline-git`, `fogline-parse`, `fogline-llm`, `fogline-platforms`, `fogline-store` (local mode), `fogline-mcp`, `fogline-cli`, `fogline-wasm`, the CI integrations and the VS Code extension.
3. The hosted team platform (`fogline-api`, `fogline-worker`, `fogline-game`, the Postgres side of `fogline-store` and the web dashboard) lives in a separate private repository.
4. The scoring model is always open. A score that decides anything about a person must be inspectable.

## Consequences

- Anyone can audit how scores are computed and what data is stored.
- Contributors work only on Apache-2.0 code, so no CLA is needed; the DCO sign-off is enough.
- Features must be placed carefully: privacy controls and the scoring model stay open; multi-team dashboards, billing and enterprise SSO are platform features.

## Alternatives considered

- **MIT OR Apache-2.0 dual licence** (common in Rust): simpler for some users, but weaker patent protection.
- **Fully open (everything Apache-2.0):** maximum trust, harder to fund.
- **Source-available (BSL or FSL):** protects the business, but reduces developer trust for a tool that measures people.
