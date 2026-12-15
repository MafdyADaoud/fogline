# Decisions log

One dated line per technical choice that [`PLAN.md`](PLAN.md) does not specify. Larger decisions get an ADR in [`adr/`](adr/).

| Date | Decision | Reason |
| --- | --- | --- |
| 2026-12-15 | Product name: Fogline | Short, available on crates.io and npm, matches the fog-of-war map |
| 2026-12-15 | Licence: Apache-2.0 | Patent grant, enterprise-friendly; see ADR 0001 |
| 2026-12-15 | Workspace lints: `unsafe_code = forbid`, clippy `pedantic` as warnings, CI fails on any warning | Keep the codebase strict from day one |
| 2026-12-15 | `fogline-core` has no dependencies yet | Keeps the WASM build trivial; serde arrives with the policy file parser (P1-02) |
| 2026-12-15 | Fixture repos stored as `git fast-import` streams (`history.fi`) plus `expected.json` | Avoids nested `.git` directories in the repo while staying deterministic, diffable, and preserving `refs/notes/ai` git notes |
| 2026-12-15 | `fogline-git` pins `gix` 0.87.1 with minimal features (`revision`, `blob-diff`, `sha1`) and skips NUL-containing binary blobs | `gix` 0.87.1 matches the workspace MSRV (`1.85`) without pulling network/UI extras, and NUL-byte sniffing matches Git's binary heuristic |
