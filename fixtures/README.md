# Fixtures

Small deterministic sample repositories with known answers, used by integration and golden tests (task **P0-05**):

| Fixture | Purpose |
| --- | --- |
| [`git-ai-notes/`](git-ai-notes/) | Git AI `authorship/3.0.0` notes under `refs/notes/ai` plus an unannotated commit (`unknown`) |
| [`ai-trailers/`](ai-trailers/) | `Co-authored-by` AI trailers (Claude, GitHub Copilot) plus a baseline commit (`unknown`) |
| [`single-expert-critical/`](single-expert-critical/) | Critical `src/payments` module with 1 expert vs covered `src/auth` (2 experts) |
| [`multi-language/`](multi-language/) | Six modules across Rust, TypeScript, Python, Go, Java and C# |

## Format

Each fixture contains:

- `history.fi`: a deterministic `git fast-import` stream preserving commits, authors, timestamps, trailers and `refs/notes/ai` notes.
- `expected.json`: machine-readable known answers for tests.
- `README.md`: summary of the scenario.

## Materialising a fixture locally

```bash
git init -b main /tmp/fogline-fixture
git -C /tmp/fogline-fixture fast-import --quiet < fixtures/git-ai-notes/history.fi
git -C /tmp/fogline-fixture checkout -f main
```

Adding a fixture is a great first contribution.
