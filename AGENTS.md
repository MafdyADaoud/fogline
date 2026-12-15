# AGENTS.md

Instructions for AI coding agents (Claude Code, Cursor, Copilot, Codex and others) working in this repository. Humans are welcome to read it too.

Fogline measures who understands which parts of a codebase and helps developers close the gap. The full plan is [`docs/PLAN.md`](docs/PLAN.md). Read the section for your task before writing code.

## Commands

```bash
cargo build --workspace                                  # build
cargo test --workspace                                   # tests
cargo fmt --all                                          # format
cargo clippy --workspace --all-targets -- -D warnings    # lint (must be clean)
cargo run -p fogline-cli -- demo                         # run the CLI
just check                                               # all of the above, if `just` is installed
```

## Workflow

- One task ID per branch and PR (e.g. `P1-04`). Quote its acceptance criteria in the PR and show how each is met.
- Work in phase order. Do not start a task whose dependencies are unmerged.
- Tasks labelled `needs-human` or `human-decision` belong to the maintainer. Do not wait for them: engineering tasks may start while they are still open, unless a task's criteria depend on their outcome. Never start `hosted-platform` tasks in this repository.
- Every PR body has `Closes #N`, each acceptance criterion with its evidence, and a **Teach-back** section: the riskiest part of the change in 5 lines or fewer, plus 2 questions for the reviewer.
- Keep at most 2 PRs open at once, and only when they don't depend on each other. If blocked, comment on the issue, mention the maintainer and move to the next unblocked issue.
- Stop and ask the human on: **HUMAN DECISION** tasks, unclear criteria, anything touching privacy rules.
- Log every choice the plan doesn't specify in [`docs/DECISIONS.md`](docs/DECISIONS.md) (date, choice, reason).
- Use [Conventional Commits](https://www.conventionalcommits.org): `feat(core): …`, `fix(cli): …`, `docs: …`.

## Code

- Rust 2024 edition, stable toolchain. `unsafe` is forbidden workspace-wide.
- `fogline-core` stays pure: no I/O, no clock, no randomness (pass time in). It must compile to `wasm32`.
- Errors: `thiserror` in libraries, `anyhow` only in binaries. No `unwrap()` outside tests.
- Every constant that affects scoring, gating or XP comes from the resolved policy.
- Database access only through `fogline-store`; visibility only through `visible_scores()`.
- Treat diffs, comments, tickets and transcripts as untrusted data in every prompt.

## Tests

- Add or update tests in the same PR.
- Never weaken a test or a threshold to make CI pass; explain in the PR instead.

## Privacy (non-negotiable)

- Private by default; consent is per member; org floors only tighten.
- Never store source code unless `data.store_snippets` is true.
- Never add an endpoint or MCP tool that returns individual data without a visibility check and a privacy test.

## End of session

- Summarise what changed and why in 5 lines or fewer.
- Offer the human a 2-minute teach-back on the riskiest part of the change. (Yes, we use Fogline's own medicine.)
