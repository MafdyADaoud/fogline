# Agent hooks

Reference hook configurations for AI coding agents. Run `fogline hook install <agent> [PATH]` to
merge the matching configuration into a target repository idempotently (existing hooks and settings
are preserved).

| Agent | Installed path | Template |
| --- | --- | --- |
| Claude Code | `.claude/settings.json` | [`claude-code.settings.json`](claude-code.settings.json) |
| Cursor | `.cursor/hooks.json` | [`cursor.hooks.json`](cursor.hooks.json) |
| GitHub Copilot | `.github/hooks/fogline.json` | [`copilot.fogline.json`](copilot.fogline.json) |
| OpenAI Codex | `.codex/hooks.json` | [`codex.hooks.json`](codex.hooks.json) |

## Usage

```bash
fogline hook install claude-code
fogline hook install cursor
fogline hook install copilot
fogline hook install codex
```

Each adapter runs the same CLI contract:

- `fogline hook <agent> --event post-edit`: records only the edited file path, changed line count,
  timestamp, and agent name into git-ignored `.fogline/hooks/sessions/<session_id>.jsonl` (mode
  `0600` on Unix). Source code is never stored. Automatically skips recording when `git-ai` is
  installed (override with `FOGLINE_GIT_AI_INSTALLED=1` or `0` for testing). Always fails open and
  exits `0`.
- `fogline hook <agent> --event stop`: sums the session's changed lines and checks whether total
  lines `>= hooks.teach_back_min_lines` (default `150` in `.fogline.yml`) or any edited file belongs
  to a critical module (via `scoring.critical_paths` or `.fogline/fogline.db`). Stays silent below
  threshold; above threshold, offers a non-blocking 2-minute teach-back (`fogline check` or the MCP `teach_back` tool) once per
  session. Claude Code and Codex get it as a `systemMessage` notice (Codex requires JSON from
  `Stop`); Cursor and Copilot get plain text. Skipping is always allowed and costs nothing. Always
  exits `0`.
