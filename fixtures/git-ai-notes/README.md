# `git-ai-notes` fixture

A 3-commit Rust repository exercising [Git AI](https://github.com/acunniffe/git-ai) `authorship/3.0.0` notes stored under `refs/notes/ai`:

1. **Commit 1 (Alice):** No `refs/notes/ai` note and no AI trailer (`attribution_source: "none"`). All 10 lines of `src/lib.rs` remain `unknown`.
2. **Commit 2 (Bob):** Mixed commit with `refs/notes/ai` mapping lines `1-8` of `src/calc.rs` to an AI session (`claude-code`) and lines `9-12` to human author Bob.
3. **Commit 3 (Carol):** Agent-authored commit with `refs/notes/ai` mapping all 8 lines of `src/fmt.rs` to an AI session (`cursor`).

See `expected.json` for exact per-commit and total expected counts.
