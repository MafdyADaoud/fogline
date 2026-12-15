# `ai-trailers` fixture

A 3-commit repository exercising `Co-authored-by` AI trailer detection:

1. **Commit 1 (Alice):** No AI trailer and no Git AI note (`attribution_source: "none"`). The 4 lines of `src/config.rs` remain `unknown`.
2. **Commit 2 (Bob):** Includes `Co-authored-by: Claude <noreply@anthropic.com>`. Whole commit is marked AI-assisted (`attribution_source: "trailer"`, 8 AI lines).
3. **Commit 3 (Carol):** Includes `Co-authored-by: GitHub Copilot <copilot@github.com>`. Whole commit is marked AI-assisted (`attribution_source: "trailer"`, 7 AI lines).

See `expected.json` for exact expected counts.
