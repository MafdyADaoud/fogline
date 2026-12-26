# Changelog

All notable changes to Fogline are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org).

## [Unreleased]

### Added

- `fogline-platforms`: GitHub App login. `create_installation_token` signs in as the app and gets a one-hour token limited to one repository and the permissions Fogline needs. Debug output of tokens and keys hides the secret (#21).
- `fogline-flows`: `fetch_target_policy` reads `.fogline.yml` from a pull request's target branch through the platform API, without a checkout (#21).
- `fogline-store`: the `Store` trait, the visibility rule as public functions, and a privacy test suite (feature `privacy-suite`) that any database behind Fogline must pass (#21).
- `fogline-store`: `team_health_rows` computes team figures from plain records, so every database counts the same way (#21).
- `fogline-platforms`: `redeliver_failed_webhooks` asks GitHub to send a GitHub App's failed webhooks again, which GitHub never does by itself (#21).

- `fogline-git`: `walk_range` lists the commits a pull request adds, without reading older files (#21).
- `fogline-flows`: a server can run the merge gate for a repository it knows by name instead of by local path, link the check run to a page, and learn when the AI share could not be computed (`pr_ai_share`) (#21).

### Changed

- New crate `fogline-flows` holds the pull request briefing, merge gate, gate simulation and self-check logic that lived inside the `fogline` command line, so a server can run the same code. Commands and their output are unchanged (#21).
- `fogline-flows`: the gate and self-check functions accept any `Store`, not only `SqliteStore` (#21).

## [0.2.1] - 2026-12-26

Fogline moved to the `fogline-dev` organization on GitHub. This release repairs the GitHub Action, which v0.2.0 can no longer install.

### Added

- `site/`: a static landing page with a waitlist form, deployed from `main` to GitHub Pages once `WAITLIST_FORM_ACTION` is set (#3).

### Changed

- The repository moved to `fogline-dev/fogline`. Workflows that use the GitHub Action should change `MafdyADaoud/fogline/integrations/github-action@v0.2.0` to `fogline-dev/fogline/integrations/github-action@v0.2.1`. The signatures of v0.1.0 and v0.2.0 still name the old address; the README shows how to check them.

### Fixed

- GitHub Action: v0.2.0 can no longer check its own build attestation, because GitHub does not find attestations through a repository that has moved. The installer now looks them up under the old owner for v0.1.0 and v0.2.0.

## [0.2.0] - 2026-12-24

Fogline now covers pull requests, AI agents and self-hosting: briefings, private self-checks and merge gates, an MCP server, agent hooks, editor and Backstage plugins, and adapters for GitLab, Azure DevOps and Bitbucket.

**Before you upgrade:**

- Shared views count only members who consented to `lead` visibility or wider, and consent is `private` by default. Expert counts in `team_health`, the compliance report, the digest, the incident brief and the OpenTelemetry export start at zero until members run `fogline consent --set lead` or wider.
- A digest sent from CI needs `--db <scan database>` to read consent. Without it, nobody is counted.
- Building from source needs Rust 1.95 or later.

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
- `fogline-platforms`, `fogline`: Bitbucket Cloud (REST API 2.0) and Data Center / Server (REST API 1.0) adapters (`BitbucketAppAdapter`, `BitbucketActionAdapter` with `ActionEgressGuard`, `BitbucketAuth`, `BitbucketFlavor`, `BitbucketAppPermissions::least_privilege()`, and branchless constant-time HMAC-SHA256 `verify_bitbucket_webhook_signature`) added to the shared cross-platform parity suite, plus Microsoft Teams (Adaptive Card v1.4) and Discord (Webhook Embeds) support in `fogline digest` with `--channel`, channel-default webhook env vars (`FOGLINE_SLACK_WEBHOOK_URL`, `FOGLINE_TEAMS_WEBHOOK_URL`, `FOGLINE_DISCORD_WEBHOOK_URL`), strict HTTPS origin/path allowlists, aggregate-only privacy, and quiet-hours/working-week gating (#38).
- `fogline`, `apps/vscode`: offline VS Code extension on `fogline-wasm` (`P4-03`, #36) with `fogline scan --ide-snapshot` writing git-ignored `.fogline/ide-snapshot.json` (mode `0600` on Unix) containing aggregate module metadata and only the local `git config user.email`'s own signals (empty when unset, never teammates' emails, names, signals, scores, or source snippets), local `wasm-bindgen --target nodejs` engine bridge, SVG gutter fog indicators (`clear`/`misty`/`fog`), hover markdown, status bar summary, session-throttled/mutable "2-minute brief?" prompts, and strict-CSP HTML-escaped offline Webview briefs.
- `fogline-llm`, `fogline`: optional Jira and Linear ticket context in PR briefings and self-check questions (`P4-07`, #40) with typed `TicketContext` on `PrBriefingInput` and `SelfCheckQuestionsInput` (`#[serde(default, skip_serializing_if = "Option::is_none")]`), `<untrusted_data label="ticket">` delimiter escaping matching diffs/comments, cache invalidation on ticket changes, Jira Cloud (ADF + Basic auth) and Server/DC (plain text + Bearer PAT) REST fetchers, Linear GraphQL issue lookup with variables, strict HTTPS validation, 512 KiB response bounds, credential redaction, PR/branch/commit key auto-extraction, and `--ticket <KEY>` override on `fogline brief` and `fogline check` without persisting raw ticket text.
- `fogline`, `deploy/helm`, `deploy/docker`, `docs`: Kubernetes Helm chart (`deploy/helm/fogline/` with `values.yaml` and `values-airgapped.yaml`), multi-stage non-root `Dockerfile`, `internal: true` air-gapped Docker Compose stack with local Ollama, `<30`-minute `docs/SELF_HOSTED.md` guide, and `FOGLINE_AIRGAPPED` egress enforcement in `fogline-cli` refusing non-local LLM endpoints before any network connection while allowing local Ollama/vLLM servers without cloud API keys (`P5-01`, #41).
- `fogline-store`, `fogline`: audit and compliance report export (`fogline report --format <csv|pdf> --out <FILE>`) with period filtering (`--days`, `--since`, `--until`), repo-scoped audit logs, aggregate-only metrics (omitting member names, emails, individual scores, `best_score`, self-check answers, and code snippets), domain-separated SHA-256 actor pseudonymization, RFC 4180 CSV with spreadsheet formula-injection neutralization, and a zero-dependency pure-Rust multi-page PDF 1.4 generator (`P5-03`, #43).
- `fogline-store`, `fogline`: PagerDuty REST API v2 and Opsgenie Alert API v2 (US/EU) incident integrations (`fogline incident sync`, `fogline incident webhook-verify`) with HTTPS validation, 512 KiB response cap, credential redaction, `FOGLINE_AIRGAPPED` refusal, constant-time HMAC-SHA256 webhook verification (including multi-signature PagerDuty rotation), normalized `CriticalityInputs.incidents` updates from every incident in the window (`0005_module_incidents.sql`), idempotent `incident_fix` signals credited only to the member the provider records as resolving the incident, without storing raw descriptions, and the strictly aggregate-only on-call readiness brief (`fogline incident brief` in `text`, `markdown`, and `json`) with visibility-gated team knowledge context (`P5-05`, #45).
- `fogline`, `apps/backstage`, `apps/jetbrains`: OpenTelemetry OTLP/HTTP JSON team metrics exporter (`fogline otel`) reusing `HttpTransport` with strict URL/TLS/`FOGLINE_AIRGAPPED` validation, 512 KiB response cap, header secret redaction, and strictly aggregate-only gauges (zero PII, `best_score`, answers, snippets, or audit logs); zero-runtime-dependency Backstage plugin (`@fogline/backstage-plugin`) supporting `.fogline/ide-snapshot.json` (stripping `my_signals`) and OTLP JSON payloads with segment-boundary module filtering and HTML-escaped card rendering; and offline JetBrains IntelliJ Platform 2.x plugin (`apps/jetbrains/`) with pure Kotlin Formulas 1–6 parity driven strictly by `snapshot.scoring_config`, SVG gutter markers, session-throttled/mutable 2-minute briefs, and argv-safe `GeneralCommandLine` scan execution (`P5-06`, #46).
- `fogline`, `fogline-store`: `fogline consent` shows who may see your scores, and `--set private|lead|team|public` changes your own choice. It works only for the repository's `git config user.email`, keeps the choice across re-scans, and writes each change to `audit_log` (#82, #28).
- `fogline-platforms`: GitLab (`GitLabAppAdapter`, `GitLabActionAdapter`, `verify_gitlab_webhook_token`) and Azure DevOps (`AzureDevOpsAppAdapter`, `AzureDevOpsActionAdapter`, `verify_azure_devops_webhook_secret`) adapters supporting both cloud (`gitlab.com`, `dev.azure.com`) and self-managed/on-prem servers, sharing `ActionEgressGuard` and local git/HTTP security helpers with GitHub, plus a shared cross-platform parity test suite (#29).
- `fogline-mcp`, `fogline-store`, `fogline`: MCP `2025-03-26` server v1 (`fogline mcp`) over line-delimited stdio (Claude Code) and Streamable HTTP with `HS256` OAuth bearer JWT authentication and RFC 9728 protected-resource metadata, exposing `who_understands`, `module_brief`, `coverage_risk`, `my_learning_path`, and `search_knowledge`, resources (`fogline://module/{id}`, `fogline://policy/resolved?path=...`), prompts (`review-with-fogline`, `onboard-me`), and encrypted `knowledge` storage (`0004_knowledge.sql`) with visibility intersection checks (#30).
- `integrations/github-action`: a GitHub Action that installs a verified release and runs `fogline gate` and `fogline brief` on pull requests and on `/fogline bypass` comments. It takes the policy from the target branch, and pull requests from forks get a job summary only. Fogline's own repository now runs it.

### Changed

- `fogline-store`, `fogline-mcp`: a member whose consent is narrower than the team policy is now shown to the audience they chose instead of to nobody (for example `lead` consent under a `team` policy: their lead and org admins). This applies to scores, names in `who_understands`, and knowledge entries (#82).
- `fogline-store`, `fogline-mcp`: `team_health` counts only members who consented to `lead` visibility or wider, and its output says so in `counted_members`. Consent is `private` by default, so counts start at zero until members opt in with `fogline consent` (#82).
- `fogline`, `fogline-store`: the compliance report, weekly digest, incident brief and OpenTelemetry export also count only members who consented to `lead` visibility or wider, and say so. Coverage and comprehension debt in them follow from those counts, so expect lower coverage until members opt in. `fogline digest --db` names the database holding consent; without one, nobody is counted. `fogline scan` on your own machine still counts everyone (#82).
- `fogline-git`, workspace: upgraded `gix` from `0.87.1` to `0.91.0` (unifying `gix-actor` at `v0.45.0` and replacing #109) and raised workspace MSRV from Rust `1.94` to `1.95`.
- `fogline-mcp`: the MCP server now runs on `rmcp` 3.16 instead of hand-rolled JSON-RPC. It speaks every MCP revision up to `2026-07-28` (stateless requests with per-request `_meta`, no handshake); clients that `initialize` get `2025-11-25` or the older revision they ask for. Streamable HTTP keeps OAuth bearer JWTs, RFC 9728 metadata and the `401`/`403` challenges, adds `Host` validation, binds each session to the token subject that opened it, and serves resource templates on `resources/templates/list`. `DELETE /mcp` now answers `202` instead of `204`.
- `fogline scan` points to `fogline check` when a repository has no verified experts yet.
- CI now tests the VS Code, JetBrains and Backstage plugins and lints the Helm chart.

### Fixed

- `fogline incident sync` credited every resolved incident to whoever ran it. It now credits only the member PagerDuty or Opsgenie records as the resolver, and nobody for automatic resolutions or people who aren't members. Uncredited incidents still count towards criticality and the on-call brief. `--member` is gone (never released) (#45).
- `fogline scan` no longer resets the incident part of a module's criticality to zero, and an incident sync no longer drops the floor of a module that is listed as critical through one of its files (#45).
- `FOGLINE_AIRGAPPED` now also refuses Jira and Linear ticket lookups outside the local network and all chat digests (#41, #40, #38).
- `fogline-platforms`: the Bitbucket Data Center adapter reads pull request diffs from the `.diff` endpoint with `src://`/`dst://` paths, and accepts the empty reply to a build status (#38).
- `fogline-llm`: a reply that isn't valid JSON or breaks the schema is asked for once more instead of failing the command straight away, and replies that can't be parsed now count towards the monthly budget (#17).
- `fogline-platforms`: in CI (Action mode on every platform), `fogline gate` and `fogline brief` now compare a pull request with the point where it branched off, not with the current tip of the target branch. Changes that others had merged since then were counted as part of the pull request, so a docs-only change could be blocked by someone else's work. A checkout without a common ancestor (a shallow clone) now fails with a clear message.
- `fogline scan` no longer overwrites self-check scores: it reads back graded signals that git history can't rebuild and scores them with the same time and change decay, and the self-check recompute now applies change decay from a new `module_churn` table (`0003_module_churn.sql`) instead of ignoring it, so both compute the same score for the same evidence.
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

[Unreleased]: https://github.com/fogline-dev/fogline/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/fogline-dev/fogline/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/fogline-dev/fogline/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/fogline-dev/fogline/releases/tag/v0.1.0
