# Changelog

All notable changes to Fogline are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org).

## [Unreleased]

### Added

- `fogline-git`: resolve commit author names and emails through `.mailmap` (`gix`'s `mailmap` feature), merging aliases so one developer's multiple emails share identity and don't fade their own earlier evidence (#83).
- `fogline-platforms`: object-safe `CodePlatform` trait, `HttpTransport` abstraction (`ReqwestTransport`), `GitHubAppAdapter` (App mode), `GitHubActionAdapter` (Action mode with `ActionEgressGuard` and local git/file reads so no code leaves the runner), `verify_webhook_signature`, and `/fogline bypass` command parser (#16).
- `fogline-llm`: `LlmProvider` trait, `AnthropicProvider` and `OpenAiCompatibleProvider` (OpenAI, Ollama, vLLM), monthly `BudgetGuard` with small-tier fallback, `(feature, content_hash, policy+prompt_hash, model)` cache, 7 embedded prompt templates (`prompts/*.md`) with `<untrusted_data>` delimiter escaping, JSON schema validation, and 3×30 eval suites with a 5-point CI regression gate (#17).
- `fogline-core`, `fogline`: `briefing` policy section (`enabled`, `min_changed_lines`: 100/50/20 across Startup/Balanced/Regulated) and `fogline brief` workflow generating PR comprehension briefings with a single `<!-- fogline:briefing -->` comment updated in place on every push, skipping PRs below the size threshold without calling the LLM (#18).
- `fogline-git`, `fogline-parse`: `list_tracked_files` reading Git's index so `scan_modules_from_files` ignores untracked and ignored files (keeping `scan_modules` walk fallback), plus exact import resolution against `go.mod`, Java `package`, C# `namespace` (including alias `using`), and TS/JS relative paths and `package.json` names with no substring matching (#56).
- `fogline-store`, `fogline`: self-check flow (`fogline check`) with AES-256-GCM encrypted `self_checks` columns (`0002_self_checks.sql`), domain-separated HMAC-SHA256 signed one-time links requiring no Fogline account, loopback HTML question page with strict no-cache/CSP/referrer headers and Arabic RTL support, atomic link burn on submission, `explain_back` signal recording + incremental score recompute, and owner-only private results inaccessible to leads or admins even under `public` score consent (#19).
- `LLM evals` workflow: runs the briefing, questions and grading suites against `claude-haiku-5-5` on PRs that change `crates/fogline-llm`, and fails on a drop of more than 5 points against `evals/baseline_live.json`; an answer that isn't valid JSON now scores 0 for that case instead of aborting the suite (#93, #17).
- `fogline-core`, `fogline`: team-level weekly Slack digest (`fogline digest`) with `notify.quiet_hours` (`start_hour: 18`, `end_hour: 9`, `utc_offset_minutes: 0` defaults, range-checked and `#[serde(default)]` for backwards compatibility), pure `evaluate_digest_schedule` respecting `working_week` and quiet hours using integer UTC math, Slack Block Kit payload containing aggregate metrics only (no names, emails, individual scores or snippets), and webhook origin validation (#22).
- `fogline-core`, `fogline-store`, `fogline`: merge gates (`fogline gate`) publishing check runs for `off`, `advisory`, `soft_block`, and `hard_block` modes, `/fogline bypass <reason>` handling with trusted role verification and append-only `audit_log` persistence (`gate_bypass` / `gate_bypass_rejected`), and `fogline policy simulate --days 30` evaluating history with the same pure `evaluate_gate` engine (#20).
- `fogline-core`, `fogline-wasm`, `fogline-store`, `fogline`: XP and levels (`fogline-core::xp`, `xpReport` in WASM) with a new `game.xp` policy section, and `fogline profile [--html]`, a private page with your own XP, level and the modules where you're at or above θ, for the repository's git identity only (#23).
- `fogline-core`: extended `OrgFloor` with `min_tau`, `max_weights` (per `SignalKind`), `max_critical_threshold`, and `required_critical_paths`, rejected non-finite values/bounds in float floor checks, upgraded `schemars` 0.8 → 1.x (JSON Schema Draft 2020-12), and published `org_floor_json_schema()` / `schemas/fogline-org-floor.schema.json` verified by `schema_sync` (#76).
- `fogline-core`, `fogline`, `integrations/agent-hooks`: agent hooks (`fogline hook install <agent>` and `fogline hook <agent> --event <post-edit|stop>`) for Claude Code, Cursor, GitHub Copilot, and OpenAI Codex with policy-driven `hooks.teach_back_min_lines` (default `150`, `>= 1`), idempotent config merging preserving existing user hooks, Git AI skip detection, code-free git-ignored session logs (`0600` on Unix) with path-traversal-safe session IDs, and fail-open non-blocking teach-back prompts above threshold or on critical modules (#34).
- `fogline-mcp`, `fogline-store`, `fogline`: MCP v2 (`P4-02`, #35) adding `team_health` (leads and admins only; refused for `MemberRole::Member` even with spoofed args/`_meta`; aggregate-only coverage trend, modules that lost experts, modules below `min_experts`, and top comprehension debt), `record_decision` (encrypted `decision` entry defaulting to `private` and capped by policy, idempotent `recorded_decision` signal + score recompute, immediately searchable via `search_knowledge`), and `teach_back` (untrusted `<untrusted_data>` framing with optional `LlmProvider` and deterministic offline fallback, interactive MCP form elicitation on protocol revisions prior to `2026-07-28`, inline `answers` fallback, private `teach_back` signal + score recompute), `mcp:write` OAuth scope enforcement for write tools over Streamable HTTP, and grounded `review-with-fogline` and `onboard-me` prompts.

### Changed

- `fogline-mcp`: the MCP server now runs on `rmcp` 3.16 instead of hand-rolled JSON-RPC. It speaks every MCP revision up to `2026-07-28` (stateless requests with per-request `_meta`, no handshake); clients that `initialize` get `2025-11-25` or the older revision they ask for. Streamable HTTP keeps OAuth bearer JWTs, RFC 9728 metadata and the `401`/`403` challenges, adds `Host` validation, binds each session to the token subject that opened it, and serves resource templates on `resources/templates/list`. `DELETE /mcp` now answers `202` instead of `204`.

### Fixed

- `fogline scan` no longer overwrites self-check scores: it reads back graded signals that git history can't rebuild and scores them with the same time and change decay, and the self-check recompute now applies change decay from a new `module_churn` table (`0003_module_churn.sql`) instead of ignoring it, so both compute the same score for the same evidence.
- `fogline-platforms`: GitLab (`GitLabAppAdapter`, `GitLabActionAdapter`, `verify_gitlab_webhook_token`) and Azure DevOps (`AzureDevOpsAppAdapter`, `AzureDevOpsActionAdapter`, `verify_azure_devops_webhook_secret`) adapters supporting both cloud (`gitlab.com`, `dev.azure.com`) and self-managed/on-prem servers, sharing `ActionEgressGuard` and local git/HTTP security helpers with GitHub, plus a shared cross-platform parity test suite (#29).
- `fogline-mcp`, `fogline-store`, `fogline`: MCP `2025-03-26` server v1 (`fogline mcp`) over line-delimited stdio (Claude Code) and Streamable HTTP with `HS256` OAuth bearer JWT authentication and RFC 9728 protected-resource metadata, exposing `who_understands`, `module_brief`, `coverage_risk`, `my_learning_path`, and `search_knowledge`, resources (`fogline://module/{id}`, `fogline://policy/resolved?path=...`), prompts (`review-with-fogline`, `onboard-me`), and encrypted `knowledge` storage (`0004_knowledge.sql`) with visibility intersection checks (#30).
- `fogline-git`: map Git AI note ranges onto diff hunks' added new-file line ranges instead of clamping whole-file note counts to `lines_added`, adding `NoteAdapter::parse_ranges` with AI precedence on overlapping ranges so small human edits to large AI-annotated files are no longer credited to AI (#53).

## [0.1.0] - 2026-12-16

First public pre-release: the local CLI (`fogline scan`, `fogline map`, `fogline policy`), prebuilt signed binaries on GitHub Releases, and the crates on crates.io.

### Added

- Cargo workspace with nine crates: `fogline-core`, `fogline-git`, `fogline-parse`, `fogline-llm`, `fogline-platforms`, `fogline-store`, `fogline-mcp`, `fogline` (the CLI, in `crates/fogline-cli`), `fogline-wasm`.
- `fogline-core`: signal kinds with default weights, the Balanced scoring policy, time and change decay, saturating score, Understanding Coverage and comprehension debt, with property tests.
- `fogline-core::score`: completed formulas 1–6 (`is_expert`, `count_experts`, `criticality`, `is_critical`, `member_score`, `evaluate_module`, `evaluate_repo`), `proptest` property suite, and golden fixture snapshot tests.
- `fogline-core::policy`: typed policy model (`Policy`, `PolicyLayer`), `startup`/`balanced`/`regulated` presets, cascade resolver (`preset -> org -> team -> repo -> path`), `_add` list append and map key-by-key merge semantics, `OrgFloor` enforcement, per-key provenance, and committed `schemas/fogline-policy.schema.json`.
- `fogline` CLI skeleton with `demo` and placeholders for the planned `brief`, `check`, `mcp` and `hook` commands.
- Project plan (`docs/PLAN.md`), agent rules (`AGENTS.md`), CI, issue forms and dev container.
- `fixtures/`: four deterministic `git fast-import` sample repositories with `expected.json` known answers (`git-ai-notes`, `ai-trailers`, `single-expert-critical`, `multi-language`).
- `fogline-git`: `gix` history walk, per-commit file line diffs, `refs/notes/ai` Git AI `authorship/3.0.0` note reader + pluggable `NoteAdapter`, and `Co-authored-by` AI trailer parser.
- `fogline-store`: local SQLite schema and embedded migrations (`sqlx`), idempotent scan upserts (`signals.source_ref` deduplication), and privacy-enforced `visible_scores()` query layer.
- CI and Release workflows: added `rustsec/audit-check` (`cargo audit`) to PR CI and `.github/workflows/release.yml` building keyless Cosign-signed binaries for Linux, macOS (`aarch64` & `x86_64`), and Windows.
- `fogline-wasm`: `wasm-bindgen` `cdylib`/`rlib` wrapper over `fogline-core` (`evaluateRepo`, `evaluateModule`, `memberScore`, `resolvePolicy`, `balancedScoringConfig`) with native-vs-WASM parity tests across all four fixtures.
- `fogline-parse`: `tree-sitter` parsers for Rust, TypeScript, JavaScript, Python, C#, Go and Java, logical module boundary detection, and cross-module import fan-in.
- `fogline` CLI (`crates/fogline-cli`): working `fogline scan` (git history walk + tree-sitter modules + scoring + idempotent local SQLite store at `.fogline/fogline.db`), `fogline map --html` (self-contained fog-of-war HTML report), and `fogline policy validate|explain`.
- Release workflow: third-party actions pinned to commit SHAs (#61), static musl Linux binaries for x86_64 and Arm64, a CycloneDX SBOM per release, and 0.x tags published as pre-releases.
- `authored_unknown` signal (weight 0.5): lines with no attribution data now earn credit, so repositories without Git AI notes or AI trailers no longer score every member 0 (#65).
- `fogline scan` writes each scan in one transaction, so an interrupted scan keeps the previous results, and two repositories with the same folder name no longer collide in one database (#66).
- `visibility.require_consent` now means "ask new members for consent during onboarding". It never widens visibility: each member's own consent is always required (#57).
- `scoring.critical_threshold` policy setting (default 0.5) replaces the hard-coded critical cutoff, and modules listed in `scoring.critical_paths` now carry debt like other critical modules instead of ranking near the bottom (#60).
- Version 0.1.0. `fogline-core`, `fogline-git`, `fogline-parse`, `fogline-store` and the CLI crate `fogline` are publishable to crates.io, so `cargo install fogline` works once 0.1.0 is out; a `vX.Y.Z` tag publishes them after the GitHub release, once the maintainer approves it in the `crates-io` environment (`docs/RELEASING.md`). CI now checks crate packaging and the minimum Rust version (1.94).
- Policy value ranges: `fogline policy validate` and the resolver reject out-of-range values such as `expert_threshold: 1.5`, `critical_threshold: 0` or `tau: 0`, naming the key and the layer that set it, and the JSON Schema publishes the same ranges (#51).
- Visibility is now a strict ladder, `private < lead < team < public`. `lead` shows a member's scores to their own team lead(s) and org admins; `team` adds their teammates; org admins can now see `team`-level scores. Members who consented only to `lead` are no longer shown under a `team` policy (#51).
- `fogline scan` and `fogline map` show each module's best score against the expert threshold (for example `0.39 / 0.60`), without names, and say plainly when there are no verified experts yet (#75).
- The CLI crate is named `fogline` (folder `crates/fogline-cli`, binary `fogline`), so it installs with `cargo install fogline` (#80).
- The release workflow tests install-to-report on clean Ubuntu, Arm64 Linux, macOS and Windows runners from the release files before anything is published, and fails if it takes 2 minutes or more (P1-09). After a tag publishes to crates.io, it checks that `cargo install fogline` works (#15).
- `fogline --help` lists only the commands that work today (`scan`, `map`, `policy`, `demo`); planned commands are hidden but still explain which roadmap task brings them. `fogline scan` ends with a hint to run `fogline map`, and `fogline policy explain` notes that `visibility.require_consent` has no effect until onboarding ships (P3-04).

### Fixed

- Change decay no longer counts a member's own later commits against their earlier evidence, so steady contributors aren't scored below one-commit authors (#75).

[Unreleased]: https://github.com/MafdyADaoud/fogline/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/MafdyADaoud/fogline/releases/tag/v0.1.0
