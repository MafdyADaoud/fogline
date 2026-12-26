# Fogline: implementation plan for AI agents

> Source of truth for building Fogline. Last updated 2026-12-15.

## How to use this plan with an AI agent

This document is the source of truth an AI coding agent (Claude Code or similar) follows to build Fogline, one task at a time, with a human approving each merge. The companion doc, *Fogline: product plan (brief)*, explains the why; this one explains the how.

1. This file is `docs/PLAN.md`. The standing agent rules from the last section live in [`AGENTS.md`](../AGENTS.md) at the repo root (`CLAUDE.md` points there).
2. Work strictly in phase order. Inside a phase, take tasks in ID order unless a task says it can run in parallel.
3. One task = one branch = one PR. The PR description quotes the task ID and its acceptance criteria and shows how each was met.
4. A task is done only when every acceptance criterion passes in CI and the human has merged it.
5. Stop and ask when a task is marked **HUMAN DECISION**, when a criterion is ambiguous, or when a change would touch privacy rules (section "Privacy, security and trust").
6. Keep a running `docs/DECISIONS.md` log: one dated line per technical choice made that this plan does not specify.
7. Use Fogline on its own repo from phase 1 onward. Every agent session ends with a teach-back for the human, so the builder never accumulates comprehension debt in their own product.

**Conventions used below:** task IDs look like `P1-04` (phase 1, task 4). "Engine" means the `fogline-core` crate. All money and time figures are planning assumptions, not facts.

## System architecture

```mermaid
flowchart TB
    subgraph Inputs
        P[Code platforms<br/>GitHub, GitLab, Bitbucket, Azure DevOps]
        A[AI agents<br/>Claude Code, Cursor, Copilot, Codex]
        D[Developers and leads<br/>CLI, VS Code, web dashboard]
        C[Chat and incidents<br/>Slack, Teams, PagerDuty]
    end
    subgraph W[fogline-worker]
        I[Ingest] --> AT[Attribute] --> SC[Score] --> G[Game]
    end
    P & A & D & C --> API[fogline-api<br/>webhooks, REST, OAuth]
    P & A & D & C --> MCP[fogline-mcp<br/>stdio and Streamable HTTP]
    P & A & D & C --> CLI[fogline CLI and CI]
    API -->|jobs| W
    MCP -->|queries| W
    CLI -->|local runs| LLM[fogline-llm<br/>briefings, questions, grading]
    W -->|prompts| LLM
    W -->|writes signals, reads policy| DB[(Postgres / SQLite<br/>signals log, scores, policies,<br/>knowledge, audit log)]
    LLM --> PROV[LLM providers<br/>bring your own key]
```

All inputs enter through the API, the MCP server or the CLI and become rows in the append-only signals log. The worker attributes, scores and awards XP from that log. In CI-only and local mode, the CLI runs the same pipeline against SQLite with no server at all.

## Repository layout

One Cargo workspace plus two TypeScript apps; `fogline-core` has no I/O so the same scoring logic compiles to native and WebAssembly.

```
fogline/
  Cargo.toml                 # workspace
  crates/
    fogline-core/              # domain types, scoring, config resolver, policy eval (pure, no I/O)
    fogline-git/               # history mining (gix), Git AI notes, Co-authored-by trailers
    fogline-parse/             # tree-sitter: modules, symbols, ownership boundaries
    fogline-llm/               # provider trait + adapters, prompt templates, budget guard
    fogline-platforms/         # GitHub, GitLab, Bitbucket, Azure DevOps behind one trait
    fogline-flows/             # PR briefings, gates and self-checks, shared by CLI and server
    fogline-store/             # sqlx: Postgres (server) and SQLite (local CLI)
    fogline-game/              # XP, quests, badges, bounties, seasons (rules engine)
    fogline-mcp/               # rmcp server: stdio + Streamable HTTP
    fogline-api/               # Axum HTTP API, webhooks, auth
    fogline-worker/            # job runner on a Postgres queue
    fogline-cli/               # `fogline` crate and binary: scan, map, brief, check, mcp, hook, policy
    fogline-wasm/              # wasm-bindgen wrapper over fogline-core
  apps/
    web/                     # React + Vite dashboard
    vscode/                  # VS Code extension using fogline-wasm
  integrations/
    github-action/  gitlab-component/  azure-pipelines-task/  agent-hooks/
  deploy/
    docker/  helm/
  fixtures/                  # small sample repos with known answers, for tests
  docs/
    PLAN.md  DECISIONS.md  adr/
```

**Open-core boundary (decided 2026-12-24, #5):** Apache-2.0 for `core`, `git`, `parse`, `llm`, `platforms`, `flows`, `cli`, `mcp`, `wasm` and the CI integrations. `api`, `worker`, `game`, the server side of `store` and `apps/web` are proprietary. This public repository holds only the Apache-2.0 crates; the proprietary ones will live in a separate private repository. See [ADR 0001](adr/0001-open-core.md).

## Data model

Signals are an append-only log; comprehension scores, XP and coverage are always derived from it, so any scoring change can be replayed over history.

| Table | Key columns | Notes |
| --- | --- | --- |
| `orgs` | id, name, plan, `floor` (jsonb) | `floor` = limits teams cannot go below |
| `teams` | id, org\_id, parent\_team\_id, name | Teams can nest |
| `members` | id, org\_id, display\_name, role, `identities` (jsonb), `consent` (jsonb), timezone, `working_week` | One person across all platforms; consent holds visibility and leaderboard opt-ins |
| `team_members` | team\_id, member\_id | Many-to-many |
| `repos` | id, org\_id, team\_id, platform, external\_id, default\_branch, deployment\_mode |  |
| `modules` | id, repo\_id, root\_path, name, language, criticality, `criticality_inputs` (jsonb) | Detected by `fogline-parse`, overridable in config |
| `policies` | id, scope\_type (org, team, repo, path), scope\_id, path\_glob, version, `body` (jsonb), created\_by, created\_at | Versioned; `body` validated against the JSON Schema |
| `commits` | repo\_id, sha, author\_member\_id, committed\_at, ai\_lines, human\_lines, attribution\_source | Source: git\_ai, trailer, heuristic or none |
| `pull_requests` | id, repo\_id, number, author\_id, state, size, ai\_share, gate\_status |  |
| `signals` | id, member\_id, module\_id, kind, quality, occurred\_at, source\_ref, `evidence` (jsonb) | Append-only; the heart of the system |
| `comprehension_scores` | member\_id, module\_id, score, computed\_at, signal\_count | Derived; recomputed by the worker |
| `self_checks` | id, pr\_id or session\_id, member\_id, `questions`, `answers` (encrypted), grade, seconds\_spent, status |  |
| `knowledge` | id, module\_id, member\_id, kind, text, embedding (pgvector), visibility | Explain-backs, decisions, review answers; served through MCP |
| `game_events` | id, member\_id, kind, xp, reason, signal\_id, season\_id | Append-only, like signals |
| `quests`, `quest_progress`, `badges`, `member_badges`, `bounties`, `seasons` |  | Game state |
| `audit_log` | id, actor\_id, action, target, before, after, at | Every policy change, bypass and visibility change |
| `llm_usage` | org\_id, feature, model, tokens\_in, tokens\_out, cost\_usd, at | Drives budget caps |

**Rules for the agent:**

- No source code is stored by default: store file paths, line ranges and content hashes. Snippets only when the policy `data.store_snippets` is true.
- `self_checks.answers` and `knowledge.text` are encrypted at rest with a per-org key.
- Visibility is enforced in the query layer (one function, `visible_scores(viewer, scope)`), never in the UI.

## Signal ingestion

Every event that shows someone engaging with a module becomes one row in `signals`, with a kind, a quality between 0 and 1, and a link back to its source.

**Where signals come from:**

1. **Backfill:** `fogline scan` walks the last 12 months of history (configurable) on first install.
2. **Platform webhooks:** push, PR opened or updated, review submitted, review comment, PR merged.
3. **Agent hooks:** session end and stop events from Claude Code and other agents (phase 4).
4. **Self-checks and teach-backs:** answers graded by the LLM layer.
5. **Chat and incidents:** answers in Slack or Teams threads, incident tools (phase 4 and 5).

**Attribution (who or what wrote each line), in priority order:**

1. [Git AI](https://github.com/acunniffe/git-ai) notes under `refs/notes/ai`: line-level and agent-reported, the most accurate.
2. Other git-notes provenance formats through small adapters.
3. `Co-authored-by` trailers naming an AI agent: the whole commit is marked AI-assisted.
4. Otherwise `unknown`. Never guess per line with a classifier. Unknown lines count as neutral in AI share and earn the lower-weight `authored_unknown` signal (decided in #65).

**Signal kinds and default weights (Balanced preset):**

| Kind | Source | Weight | Quality |
| --- | --- | --- | --- |
| `incident_fix` | Merged fix linked to an incident | 1.0 | 1 |
| `authored_human` | Human-written lines in a commit | 1.0 | Share of the module touched |
| `authored_unknown` | Lines with no attribution data (no AI note or trailer) | 0.5 | Share of the module touched |
| `explain_back` | Self-check on a PR | 0.9 | LLM grade |
| `review_substantive` | Review comments | 0.7 | LLM judge of substance; "LGTM" = 0 |
| `edited_ai_code` | Human later changes AI-written lines | 0.6 | Share of lines changed |
| `answered_question` | Answer to a teammate's question about the module | 0.6 | LLM judge |
| `teach_back` | Completed agent-session teach-back | 0.5 | LLM grade |
| `recorded_decision` | A "why" saved through MCP or the UI | 0.4 | 1 |
| `authored_ai_accepted` | AI-written lines the member committed | 0.15 | 1 |
| `brief_read` | Opened a module brief | 0.1 | 1, capped per week |
| `approve_only` | Approval with no comments | 0.05 | 0 on large, AI-heavy PRs |

**Rules:** `source_ref` is unique, so replays and duplicate webhooks never double-count. Ingestion never blocks on the LLM: ungraded signals are stored with `quality = null` and graded by the worker.

## Scoring engine

A person's understanding of a module is the weighted, decaying sum of their signals, squashed to a 0–1 score; all functions live in `fogline-core` as pure code.

**1. Raw evidence** for member m on module k at time t, over their signals s:

```latex
R_{m,k}(t) = \sum_{s} w_{\text{kind}(s)} \cdot q_s \cdot 2^{-(t - t_s)/H} \cdot \max\left(0,\ 1 - \frac{\Delta L_k(t_s, t)}{L_k}\right)
```

w = kind weight, q = quality, H = decay half-life (default 90 days), ΔL = lines changed in the module since the signal by people other than m, L = module size. Time decay models forgetting; change decay models the code moving on without you. Your own later commits earn their own signals, so they never fade your earlier evidence. History alone still can't make anyone an expert: reports show each module's best score against θ, with no names, and say plainly when there are no verified experts yet.

**2. Score**, saturating so no single burst dominates (τ default 2):

```latex
S_{m,k}(t) = 1 - e^{-R_{m,k}(t)/\tau}
```

**3. Experts** on a module: members with S ≥ θ (default 0.6).

**4. Criticality**, normalised to 0–1 from churn, incidents, fan-in (how many modules depend on it) and manual overrides; a module is critical at `critical_threshold` (default 0.5) or above, or when listed in `critical_paths`, which also floors its criticality at `critical_threshold` so it carries debt like other critical modules:

```latex
C_k = \text{clamp}_{[0,1]}\left(a \cdot \text{churn}_k + b \cdot \text{incidents}_k + c \cdot \text{fanin}_k + \text{override}_k\right)
```

**5. Understanding Coverage** for a team, with E = minimum experts per critical module (default 2):

```latex
UC = \frac{\left|\{k \in \text{critical} : \text{experts}_k \ge E\}\right|}{\left|\text{critical}\right|}
```

**6. Comprehension debt per module**, used to rank the map, bounties and quests (A = share of AI-written lines):

```latex
D_k = C_k \cdot \left(E - \min(\text{experts}_k, E)\right) \cdot (1 + A_k)
```

**Implementation rules:**

- Every constant (w, H, τ, θ, E, a, b, c) comes from the resolved policy, never hard-coded.
- Recompute incrementally for the affected (member, module) pairs on each new signal; full nightly recompute as a safety net.
- Property tests: a positive signal never lowers a score; scores only fall with time or change; results identical in native and WASM builds.

## Configuration system

One typed policy model, resolved by cascade (preset → org → team → repo → path) with org floors that nothing below can relax.

**Resolution rules (implemented in `fogline-core::policy`):**

1. Start from the chosen preset (`startup`, `balanced`, `regulated`).
2. Apply org, team, repo and path layers in order; the more specific value wins.
3. Maps merge key by key; lists replace unless the key ends in `_add` (append).
4. Apply org floors last. A layer that violates a floor is rejected at save time with a message naming the floor.
5. The resolved policy carries provenance: for every value, which layer set it. The UI shows this on hover.

**Sources:** `.fogline.yml` in the repo (layers for repo and path), and the web UI or API (org and team). Both are validated against one JSON Schema generated from the Rust types with `schemars`, so the schema can never drift from the code.

**Example `.fogline.yml`:**

```yaml
version: 1
preset: balanced
platform: github
mode: ci_only                # saas | ci_only | self_hosted

llm:
  provider: anthropic        # openai | azure_openai | bedrock | gemini | ollama
  key_env: FOGLINE_LLM_KEY
  models: { triage: small, questions: large, judge: large }
  monthly_budget_usd: 50

visibility:
  individual: private        # private | lead | team | public (each includes the one before)
  require_consent: true   # ask new members for consent at onboarding; never widens visibility

selfcheck:
  questions: 3
  types: [explain, predict_output, spot_the_bug]
  answerer: author           # author | reviewer | both
  time_box_seconds: null
  language: en               # en | ar | ...

gates:
  - name: payments-hard-gate
    paths: ["src/payments/**"]
    when: { ai_share_gte: 0.5, or_size_gte: 300 }
    mode: hard_block         # off | advisory | soft_block | hard_block
    bypass: { roles: [lead], reason_required: true }
  - name: default
    paths: ["**"]
    mode: advisory

scoring:
  half_life_days: 90
  expert_threshold: 0.6
  min_experts: 2
  critical_paths_add: ["src/auth/**"]

game:
  mode: cooperative          # cooperative | competitive
  leaderboards: team_only    # none | team_only | individual_opt_in
  season_weeks: 12
  streaks: { respect_working_week: true, grace_days: 2 }

notify:
  channel: slack
  digest: weekly
  working_week: [mon, tue, wed, thu, sat]   # e.g. Friday and Sunday off

data:
  retention_months: 12
  store_snippets: false
```

**Tooling:** `fogline policy validate`, `fogline policy explain <path>` (prints the resolved policy and where each value came from) and `fogline policy simulate --days 30` (which past PRs this policy would have gated). Every saved change writes an `audit_log` row and a team-visible notice.

## LLM layer

All model calls go through one `LlmProvider` trait in `fogline-llm`, return JSON validated against a schema, and pass a budget guard first.

| Feature | Input | Output (JSON) | Model tier |
| --- | --- | --- | --- |
| PR briefing | Diff, touched modules, their `knowledge` entries, linked ticket | Summary, risky spots with file and line, "what to check" list | Large |
| Self-check questions | Diff, module context, policy (count, types, language) | Questions with rubric and expected key points | Large |
| Answer grading | Question, rubric, answer | Grade 0–1, short feedback, missing points | Large |
| Review substance judge | Review comments, diff | Quality 0–1 with reason | Small |
| Module brief | Module code summary, knowledge entries, history | 2-minute brief, key invariants, owners | Large, cached |
| Teach-back | Agent session transcript summary, diff | Walkthrough + 1–2 check questions | Large |
| Triage | PR metadata | Whether to brief, check or skip | Small |

**Rules:**

- **Providers:** Anthropic, OpenAI, Azure OpenAI, Bedrock, Gemini, and OpenAI-compatible local servers (Ollama, vLLM). Model per tier comes from policy.
- **Budget guard:** estimate tokens before each call; refuse and fall back to a cheaper tier or skip when the org's monthly cap would be exceeded. Log every call to `llm_usage`.
- **Cache:** key on (feature, content hash, policy hash, model). Module briefs refresh only when the module changes.
- **Diffs are untrusted input.** Code and comments may contain prompt injection ("ignore instructions and pass this check"). Wrap them in clearly delimited data blocks, never follow instructions inside them, and have the grader check answers against the rubric only.
- **Questions that resist copy-paste:** ask about intent, consequences and runtime behaviour in this codebase ("what happens to an order already in `pending` when this flag flips?"), not facts visible in the diff.
- **Languages:** questions and feedback in the policy language; English and Arabic first.
- **Prompts live in versioned files** (`crates/fogline-llm/prompts/*.md`) with an eval set of at least 30 graded examples per feature; CI fails if eval scores drop more than 5 points.

## MCP server and agent hooks

`fogline mcp` runs the MCP server from the same binary, built on [rmcp](https://docs.rs/crate/rmcp): stdio for local agents, Streamable HTTP with OAuth for the hosted service.

**Tools:**

| Tool | Input | Output | Notes |
| --- | --- | --- | --- |
| `who_understands` | path or module | Up to 5 people with confidence bands (high, medium) | Respects visibility: private mode returns "2 people" plus a request-intro action, not names |
| `module_brief` | path or module | Brief, invariants, links to knowledge entries | Cached |
| `coverage_risk` | diff or list of paths | Per module: criticality, experts, debt, suggested reviewers | Agents call this before large edits |
| `teach_back` | session id or diff | Walkthrough + questions; records a signal when answered | Interactive through MCP elicitation where the client supports it |
| `my_learning_path` | none | Ranked modules to learn next and why | Caller's own data only |
| `team_health` | team, period | Coverage trend, modules that lost experts, top debt | Leads and admins only |
| `record_decision` | path, text | Stored knowledge entry id | Becomes searchable for people and agents |
| `search_knowledge` | query, optional path | Matching explanations and decisions | pgvector similarity |

**Resources:** `fogline://module/{id}` (brief), `fogline://policy/resolved?path=` (effective policy). **Prompts:** `review-with-fogline` (review a PR using coverage risk), `onboard-me` (first-week learning plan).

**Agent hooks (`integrations/agent-hooks`).** For Claude Code, `fogline hook install claude-code` writes a project hooks config like this:

```json
{
  "hooks": {
    "PostToolUse": [
      { "matcher": "Write|Edit",
        "hooks": [{ "type": "command", "command": "fogline hook claude-code --event post-edit", "async": true }] }
    ],
    "Stop": [
      { "hooks": [{ "type": "command", "command": "fogline hook claude-code --event stop" }] }
    ]
  }
}
```

- `post-edit` records which lines the agent wrote (only when Git AI is not installed) and never blocks the agent.
- `stop` checks the session's total: above the policy threshold (default 150 changed lines, or any change in a critical module), it offers a 2-minute teach-back in the terminal. Skipping is always allowed and costs nothing.
- Equivalent adapters for Cursor, Copilot and Codex follow the same `fogline hook <agent> --event <name>` contract; hook event names are checked against each agent's current documentation ([Claude Code hooks](https://code.claude.com/docs/en/hooks)) before implementation.

## Gamification engine

`fogline-game` is a data-driven rules engine that reads the signal log and writes `game_events`; quests, badges and bounties are YAML definitions, not code, so teams can add their own.

**XP per signal**, with diminishing returns for the n-th signal of the same kind that day:

```latex
XP_s = \text{round}\left(10 \cdot w_{\text{kind}(s)} \cdot q_s \cdot \frac{1}{1 + n_s/3}\right)
```

**Levels:** level L needs a cumulative 100 × L^1.5 XP (level 10 ≈ 3,160 XP). Season XP resets; lifetime level does not.

**Example quest definition:**

```yaml
id: light-up-billing
title: Understand the billing module
scope: team
window: { weeks: 2 }
goal:
  signal_kinds: [explain_back, review_substantive, edited_ai_code]
  module: src/billing/**
  until: { score_gte: 0.6 }
reward: { xp: 150, badge: null }
```

**Bounty lifecycle:** `open` (a lead posts a reward on a module, or the system auto-posts on any critical module with 0–1 experts) → `in_progress` (someone accepts it) → `verified` (their score passes θ and they pass one module-level check) → `paid`. Unclaimed bounties expire after 4 weeks by default.

**Starter badges:** Cartographer (10 modules above θ), Bus Breaker (moved a critical module from 1 expert to 2), Archaeologist (explain-back on code untouched for 12+ months), Mentor (5 answers others rated helpful), Fog Lifter (first person above θ on a module nobody understood).

**Engine rules:**

- Leaderboards are computed only from members whose consent allows it; private members still earn XP and see their own rank privately ("you'd be 4th of 12").
- Streaks count days from the member's `working_week`; days off never break a streak, and grace days cover sick days and travel.
- Lead achievements are team metrics (coverage gained, onboarding time, single-expert modules removed), never derived from individual scores.
- Any game event can be reversed by an admin with a reason logged to `audit_log`; reversals cascade to badges and levels.

## Privacy, security and trust

Trust is the product: these rules are non-negotiable, and any change touching them is a HUMAN DECISION.

1. **Private by default.** Individual scores, answers and XP are visible only to the member unless the resolved policy and the member's own consent both allow more.
2. **Consent is personal.** A team policy can allow wider visibility; it cannot force it on a member who hasn't opted in. A member is shown at the narrower of the policy's level and their own consent, and every expert count shared with other people (team health, compliance report, digest, incident brief, metrics export) includes only members who consented to `lead` or wider (#82). Org floors can only make privacy stricter.
3. **Transparency.** Every member can see the effective policy for their team, who can see what about them, and the full audit history of policy changes.
4. **No HR export by default.** There is no API endpoint that returns individual scores in bulk unless `visibility.individual` is `lead` or wider (`lead`, `team`, `public`). Every row must also respect that member's own consent, checked through `visible_scores()` and covered by a privacy test; the endpoint is rate-limited and audited (#82).
5. **No source code stored by default.** Paths, line ranges and hashes only. CI-only mode sends nothing to Fogline's servers except aggregated, code-free metrics (and even that can be turned off).
6. **Encryption.** TLS everywhere; per-org keys for answers and knowledge text; secrets only in environment variables or a secrets manager.
7. **Least-privilege platform access.** GitHub App permissions limited to contents (read), pull requests (read and write for comments and checks), checks (write), metadata (read). Same principle on other platforms.
8. **Right to leave.** A member can export all their data, and delete it; deletion removes signals, answers and game history and recomputes team metrics.
9. **Security basics from P1:** `cargo audit` and `cargo deny` in CI, dependency pinning, signed release binaries, SBOM per release, a `SECURITY.md` with a disclosure address.

## Phase-by-phase task list

Forty-five tasks across six phases; each has acceptance criteria the agent must meet and show in its PR. Weeks assume about 12 hours a week.

### Phase 0 · Validate (weeks 1–3, mostly human)

- [ ] **P0-01** Run 15 interviews with tech leads and CTOs (HUMAN)
  - Notes saved in `docs/research/`; top 5 pains ranked; pricing reactions recorded
- [x] **P0-02** Landing page with waitlist
  - Static site, one headline, one demo image, email capture; deploys from `main`
- [ ] **P0-03** Draft the launch essay "Your bus factor is lying to you"
  - Under 1,500 words, every claim linked to a source
- [x] **P0-04** HUMAN DECISION: product name, licence, open-core boundary
  - Recorded in `docs/adr/0001-open-core.md`
- [ ] **P0-05** Build `fixtures/`: 4 small repos with known answers
  - Includes a repo with Git AI notes, one with AI `Co-authored-by` trailers, one with a single-expert critical module, one multi-language

### Phase 1 · Core engine and CLI (weeks 4–8)

- [x] **P1-01** Workspace scaffold and CI
  - `cargo fmt --check`, `clippy -D warnings`, tests, `cargo audit`, `cargo deny` all run on every PR
  - Release workflow builds signed binaries for Linux, macOS and Windows
- [x] **P1-02** Policy model in `fogline-core`: types, presets, cascade resolver, floors, provenance
  - JSON Schema generated with `schemars` and committed; resolver has unit tests for every rule in "Configuration system"
  - Resolver rejects out-of-range values (`expert_threshold` and `critical_threshold` in (0, 1], weights ≥ 0, `tau` and `half_life_days` > 0, `min_experts` and `questions` ≥ 1), also published in the schema (#51)
  - Visibility is a strict ladder `private < lead < team < public`; privacy tests cover every level, consent and role (#51)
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

### Phase 2 · PR loop with design partners (weeks 9–14)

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

### Phase 3 · Platform, map and paid launch (weeks 15–22)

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

### Phase 4 · Agents and IDE (months 6–8)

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

### Phase 5 · Enterprise (months 9–12+)

- [x] **P5-01** Helm chart, self-hosted guide, air-gapped mode with local models
  - Fresh install on a clean cluster in under 30 minutes, no outbound network needed in air-gapped mode
- [ ] **P5-02** SSO (SAML, OIDC) and SCIM provisioning
- [x] **P5-03** Audit and compliance reports: evidence of human review and understanding of AI-written code
  - Export as PDF and CSV, per repo and period
- [ ] **P5-04** Data residency regions (HUMAN DECISION: which regions)
- [x] **P5-05** Incident integrations (PagerDuty, Opsgenie) and the on-call readiness brief
- [x] **P5-06** JetBrains plugin, Backstage plugin, OpenTelemetry export of team metrics

## Testing and quality gates

No PR merges unless every gate below is green in CI.

| Gate | Tool | Threshold |
| --- | --- | --- |
| Formatting and lints | `cargo fmt`, `clippy -D warnings`, ESLint, Prettier | Zero warnings |
| Unit and property tests | `cargo nextest`, `proptest`, Vitest | All pass; line coverage of `fogline-core` at least 85% |
| Golden tests on fixtures | Snapshot tests (`insta`) | No unreviewed snapshot changes |
| Native vs WASM parity | Custom test runner | Identical scores on all fixtures |
| Database | `sqlx` offline query checks, migration up and down | Pass on Postgres and SQLite |
| Platform parity | Shared adapter test suite with recorded webhooks | Every adapter passes the same suite |
| LLM evals | Eval sets per feature, run on prompt or model changes | No feature drops more than 5 points |
| Privacy tests | Tests calling every API and MCP tool as other roles | No individual data leaks across visibility rules |
| Security | `cargo audit`, `cargo deny`, secret scanning | No known vulnerabilities above low |
| Performance | `criterion` benchmarks on the large fixture | No regression above 10% |
| End-to-end | Playwright against a seeded environment | Core flows: install, scan, PR briefing, self-check, map |

**Dogfooding gate:** from P2 onward, Fogline runs on its own repo with a soft-block gate on `crates/fogline-core/**`, so the builder answers self-checks on the most important code.

## Agent working rules

The standing brief for every agent session lives in [`AGENTS.md`](../AGENTS.md) at the repo root. `CLAUDE.md` points to the same file.
