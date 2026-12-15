# Changelog

All notable changes to Fogline are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org).

## [Unreleased]

### Added

- Cargo workspace with nine crates: `fogline-core`, `fogline-git`, `fogline-parse`, `fogline-llm`, `fogline-platforms`, `fogline-store`, `fogline-mcp`, `fogline-cli`, `fogline-wasm`.
- `fogline-core`: signal kinds with default weights, the Balanced scoring policy, time and change decay, saturating score, Understanding Coverage and comprehension debt, with property tests.
- `fogline` CLI skeleton with `demo` (working) and planned `scan`, `map`, `brief`, `check`, `policy`, `mcp` and `hook` commands.
- Project plan (`docs/PLAN.md`), agent rules (`AGENTS.md`), CI, issue forms and dev container.
- `fixtures/`: four deterministic `git fast-import` sample repositories with `expected.json` known answers (`git-ai-notes`, `ai-trailers`, `single-expert-critical`, `multi-language`).
- `fogline-git`: `gix` history walk, per-commit file line diffs, `refs/notes/ai` Git AI `authorship/3.0.0` note reader + pluggable `NoteAdapter`, and `Co-authored-by` AI trailer parser.
