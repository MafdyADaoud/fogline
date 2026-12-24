# Roadmap

Fogline is built in public, one task at a time. Each task has acceptance criteria; full details, data model and formulas are in [docs/PLAN.md](docs/PLAN.md).

**Done so far:** Phase 1 complete (`P1-01` to `P1-09`): the workspace and CI, the policy model, git history and attribution, tree-sitter modules, the scoring engine, the local SQLite store, the `fogline scan`, `map` and `policy` commands, the WebAssembly build, and the `v0.1.0` public release. `v0.2.0` adds the PR loop (`P2-01` to `P2-05`, `P2-07`, `P2-08`: briefings, self-checks, merge gates, digests and XP), the GitLab, Azure DevOps and Bitbucket adapters, the MCP server, agent hooks, the editor and Backstage plugins, the Helm chart, and compliance, incident and OpenTelemetry exports.

Want to pick up a task? Comment on its issue or open a [discussion](https://github.com/MafdyADaoud/fogline/discussions) first so work is not duplicated.


Forty-five tasks across six phases; each has acceptance criteria the agent must meet and show in its PR. Weeks assume about 12 hours a week.

## Phase 0 · Validate (weeks 1–3, mostly human)

- [ ] **P0-01** Run 15 interviews with tech leads and CTOs (HUMAN)
  - Notes saved in `docs/research/`; top 5 pains ranked; pricing reactions recorded
- [ ] **P0-02** Landing page with waitlist
  - Static site, one headline, one demo image, email capture; deploys from `main`
- [ ] **P0-03** Draft the launch essay "Your bus factor is lying to you"
  - Under 1,500 words, every claim linked to a source
- [x] **P0-04** HUMAN DECISION: product name ✅ Fogline, licence ✅ Apache-2.0, open-core boundary ✅ (ADR 0001)
  - Recorded in `docs/adr/0001-open-core.md`
- [x] **P0-05** Build `fixtures/`: 4 small repos with known answers
  - Includes a repo with Git AI notes, one with AI `Co-authored-by` trailers, one with a single-expert critical module, one multi-language

## Phase 1 · Core engine and CLI (weeks 4–8)

- [x] **P1-01** Workspace scaffold and CI
  - `cargo fmt --check`, `clippy -D warnings`, tests, `cargo audit`, `cargo deny` all run on every PR
  - Release workflow builds signed binaries for Linux, macOS and Windows
- [x] **P1-02** Policy model in `fogline-core`: types, presets, cascade resolver, floors, provenance
  - JSON Schema generated with `schemars` and committed; resolver has unit tests for every rule in "Configuration system"
- [x] **P1-03** `fogline-git`: history walk with `gix`, per-commit file stats, Git AI notes reader, trailer parser
  - Correct attribution on all fixtures; unknown lines stay `unknown`
- [x] **P1-04** `fogline-parse`: tree-sitter for Rust, TypeScript/JavaScript, Python, C#, Go, Java; module detection; fan-in from imports
  - Module boundaries match the fixtures' expected lists
- [x] **P1-05** Scoring engine (formulas 1–6)
  - Property tests from "Scoring engine" pass; golden tests on fixtures
- [x] **P1-06** `fogline-store` SQLite schema and migrations for local mode
  - Re-running a scan is idempotent
- [x] **P1-07** CLI: `fogline scan`, `fogline map --html`, `fogline policy validate|explain`
  - 20,000-commit, 5,000-file repo scans in under 60 seconds on a typical laptop (target)
  - Terminal report shows AI share, critical modules, experts per module, coverage
- [x] **P1-08** `fogline-wasm` build
  - Same scores in native and WASM on all fixtures
- [x] **P1-09** Public release: README with a 60-second quickstart, demo GIF, `cargo install`, prebuilt binaries (a Homebrew tap follows after the first release)
  - A fresh machine goes from install to report in under 2 minutes

## Phase 2 · PR loop with design partners (weeks 9–14)

- [x] **P2-01** `fogline-platforms` trait and GitHub adapter (App mode and Action mode)
  - Same features in both modes; Action mode sends no code off the runner
- [x] **P2-02** `fogline-llm`: Anthropic and OpenAI-compatible providers, budget guard, cache, prompt files, eval sets
  - Eval sets of at least 30 examples for briefing, questions and grading; CI fails on a drop of more than 5 points
- [x] **P2-03** PR briefing comment, updated in place on each push
  - One comment per PR, never duplicated; skips PRs below the size threshold
- [x] **P2-04** Self-check flow: question page, grading, signal, private result
  - Works without a Fogline account via a signed one-time link; answer never shown to anyone else
- [x] **P2-05** Merge gates via check runs: off, advisory, soft block, hard block; `/fogline bypass <reason>` command
  - Every bypass written to `audit_log`; gate decisions match `fogline policy simulate`
- [ ] **P2-06** SaaS backbone: Postgres store, Axum API skeleton, worker on a Postgres queue
  - Webhook to briefing posted in under 60 seconds at p95
- [x] **P2-07** Weekly Slack digest
  - Team-level only; respects quiet hours and working week
- [x] **P2-08** XP and a private profile page
  - Shows the member's own XP, level, modules above θ; no other member's data
- [ ] **P2-09** Design-partner rollout and code-free usage telemetry (opt-in)
  - Retention dashboard for the founder: active developers per week, briefing keep-on rate

## Phase 3 · Platform, map and paid launch (weeks 15–22)

- [ ] **P3-01** Web dashboard shell: React and Vite, sign-in (GitHub OAuth, email link), orgs, teams, members
  - Role checks enforced by the API, not only the UI
- [ ] **P3-02** Fog-of-war map: team view and personal view, drill-down to module
  - Renders 2,000 modules at 60 fps on a mid-range laptop; personal view shows only the viewer's own scores
- [ ] **P3-03** Policy UI: presets, every setting from the brief plan's configuration table, provenance on hover, simulate, audit view
  - UI and `.fogline.yml` produce identical resolved policies (round-trip test)
- [ ] **P3-04** Visibility and consent UI
  - A member sees exactly who can see what about them; consent changes take effect within one minute
- [x] **P3-05** GitLab and Azure DevOps adapters (cloud and server)
  - Full parity tests against the GitHub adapter's suite
- [x] **P3-06** MCP server v1 (read tools): `who_understands`, `module_brief`, `coverage_risk`, `my_learning_path`, `search_knowledge`
  - Works over stdio with Claude Code and over Streamable HTTP with OAuth; visibility rules enforced
- [ ] **P3-07** Quests and badges engine v1 with the starter set
  - Reversing a signal reverses its XP and any badge it unlocked
- [ ] **P3-08** Billing: plans, active-developer seat count, trials (HUMAN DECISION: merchant-of-record provider)
  - Seats = developers with a signal in the last 30 days
- [ ] **P3-09** Arabic: right-to-left UI and Arabic questions and feedback
  - All dashboard screens pass an RTL visual check

## Phase 4 · Agents and IDE (months 6–8)

- [x] **P4-01** Agent hooks: Claude Code first, then Cursor, Copilot, Codex
  - Hooks never block or slow the agent; teach-back offered only above the threshold
- [x] **P4-02** MCP v2: `teach_back`, `record_decision`, `team_health`, resources and prompts
  - `team_health` refused for non-leads
- [x] **P4-03** VS Code extension on the WASM engine: fog in the gutter, "2-minute brief?" on unfamiliar modules
  - Works offline with a local scan
- [ ] **P4-04** Bounties, seasons, opt-in leaderboards, streaks with working-week rules
  - Leaderboards exclude non-consenting members
- [x] **P4-05** Bitbucket adapter; Microsoft Teams and Discord notifications
  - Platform parity suite passes
- [ ] **P4-06** Knowledge base search in the UI (pgvector)
  - Results respect each entry's visibility
- [x] **P4-07** Jira and Linear context in briefings and questions
  - Ticket text treated as untrusted input like diffs

## Phase 5 · Enterprise (months 9–12+)

- [x] **P5-01** Helm chart, self-hosted guide, air-gapped mode with local models
  - Fresh install on a clean cluster in under 30 minutes, no outbound network needed in air-gapped mode
- [ ] **P5-02** SSO (SAML, OIDC) and SCIM provisioning
- [x] **P5-03** Audit and compliance reports: evidence of human review and understanding of AI-written code
  - Export as PDF and CSV, per repo and period
- [ ] **P5-04** Data residency regions (HUMAN DECISION: which regions)
- [x] **P5-05** Incident integrations (PagerDuty, Opsgenie) and the on-call readiness brief
- [x] **P5-06** JetBrains plugin, Backstage plugin, OpenTelemetry export of team metrics

