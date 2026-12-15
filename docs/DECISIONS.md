# Decisions log

One dated line per technical choice that [`PLAN.md`](PLAN.md) does not specify. Larger decisions get an ADR in [`adr/`](adr/).

| Date | Decision | Reason |
| --- | --- | --- |
| 2026-12-15 | Product name: Fogline | Short, available on crates.io and npm, matches the fog-of-war map |
| 2026-12-15 | Licence: Apache-2.0 | Patent grant, enterprise-friendly; see ADR 0001 |
| 2026-12-15 | Workspace lints: `unsafe_code = forbid`, clippy `pedantic` as warnings, CI fails on any warning | Keep the codebase strict from day one |
| 2026-12-15 | `fogline-core` has no dependencies yet | Keeps the WASM build trivial; serde arrives with the policy file parser (P1-02) |
| 2026-12-15 | `fogline-core::policy` uses `schemars` 0.8 (`schemas/fogline-policy.schema.json`), `BTreeMap`, and default criticality weights `0.4 / 0.4 / 0.2` | `schemars` 0.8 + `BTreeMap` preserve deterministic JSON Schema and WASM ordering; criticality weights default evenly across churn and incidents (`0.4`) with `0.2` on fan-in until tuned per team |
| 2026-12-15 | Fixture repos stored as `git fast-import` streams (`history.fi`) plus `expected.json` | Avoids nested `.git` directories in the repo while staying deterministic, diffable, and preserving `refs/notes/ai` git notes |
| 2026-12-15 | `fogline-git` pins `gix` 0.87.1 with minimal features (`revision`, `blob-diff`, `sha1`) and skips NUL-containing binary blobs | `gix` 0.87.1 matches the workspace MSRV (`1.85`) without pulling network/UI extras, and NUL-byte sniffing matches Git's binary heuristic |
| 2026-12-15 | `fogline-store` uses `sqlx` 0.8 with embedded SQLite migrations and `INSERT OR IGNORE` on `signals.source_ref` | Keeps MSRV 1.85 compatibility (`sqlx` 0.9 requires 1.94) and makes re-running scans idempotent by `root_path`, `email`, `(repo_id, sha)`, and `source_ref` |
| 2026-12-15 | `fogline-core` uses `proptest` (dev-only) and committed JSON golden snapshots (`tests/golden/fixtures_scores.json`) for P1-05 | Keeps `proptest` out of WASM production dependencies while verifying all six scoring formulas deterministically across fixtures |
| 2026-12-15 | AI `Co-authored-by` trailers match on agent email domains or whole-word agent names, never substrings; merge commits contribute no file stats | Substrings misattribute people ("Claude Martin", "Haider" contains "aider"); a merge diff re-counts the merged branch and credits it to whoever merged |
| 2026-12-15 | `fogline-store` uses `sqlx` 0.9.1 with `libsqlite3-sys` ≥ 0.39.1 (SQLite 3.54); workspace `rust-version` raised from 1.85 to 1.94 | `sqlx` 0.8 bundles SQLite affected by RUSTSEC-2026-0459; 0.9.1 is the first `sqlx` that accepts the patched SQLite and needs Rust 1.94. Supersedes the 1.85 MSRV note for `gix` |
| 2026-12-15 | `visible_scores` always requires each member's consent, whatever `visibility.require_consent` says; leads see only their own team; scans never overwrite consent or role | Consent is personal and cannot be forced by a team policy (privacy promise); a lead's view is their team; re-scans silently reset opt-ins and admin role changes |
| 2026-12-15 | `fogline-parse` omits symbol-less Rust `src/lib.rs`/`src/main.rs` glue files when `src/<submod>/` directories exist, and attaches manifest files (`Cargo.toml`, `go.mod`, `package.json`, `*.csproj`) to matching module roots | Matches `single-expert-critical` and `multi-language` module boundaries without creating duplicate root modules |
| 2026-12-15 | AI `Co-authored-by` trailers match on agent email domains or whole-word agent names, never substrings; merge commits contribute no file stats | Substrings misattribute people ("Claude Martin", "Haider" contains "aider"); a merge diff re-counts the merged branch and credits it to whoever merged |
| 2026-12-15 | `fogline-parse` walks ASTs iteratively, decodes files lossily, never follows symlinks and skips `obj`, `vendor`, `coverage` | Recursion overflowed the stack on deeply nested code; one non-UTF-8 file aborted the whole scan; symlink loops recursed forever; .NET `obj/` holds generated code |
| 2026-12-15 | Golden snapshot tests compare floats with an absolute tolerance of 1e-9, not exact strings | `exp`/`exp2` come from each platform's maths library and differ in the last bit across Linux, macOS, Windows and WASM; exact-string snapshots failed CI on every OS |
