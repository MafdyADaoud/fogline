<p align="center">
  <img src="docs/assets/banner.svg" alt="Fogline: who on your team understands your code?" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <a href="https://github.com/fogline-dev/fogline/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/fogline-dev/fogline/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Status: pre-alpha" src="https://img.shields.io/badge/status-pre--alpha-orange">
  <img alt="Rust 2024" src="https://img.shields.io/badge/rust-2024_edition-dea584?logo=rust">
  <img alt="MCP native" src="https://img.shields.io/badge/MCP-native-7c3aed">
  <a href="CONTRIBUTING.md"><img alt="PRs welcome" src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg"></a>
  <a href="https://github.com/fogline-dev/fogline/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/fogline-dev/fogline?style=social"></a>
</p>

<p align="center">
  <b><a href="#-try-it-in-60-seconds">Try it</a></b> ·
  <b><a href="#-how-it-works">How it works</a></b> ·
  <b><a href="#-built-for-the-whole-team">Who it's for</a></b> ·
  <b><a href="#-ai-agents--mcp">AI agents & MCP</a></b> ·
  <b><a href="#%EF%B8%8F-configure-everything">Configure</a></b> ·
  <b><a href="#%EF%B8%8F-roadmap">Roadmap</a></b> ·
  <b><a href="#-become-a-design-partner">Design partners</a></b>
</p>

---

**AI writes code faster than your team can understand it.** Your bus factor still counts who *typed* each line, but agents typed most of them. Fogline measures who actually **understands** each part of your codebase, shows where the fog is spreading, and helps developers push it back as part of their normal work.

> [!IMPORTANT]
> Fogline is **pre-alpha and built in public.** Scans, the map, PR briefings, self-checks, merge gates and the MCP server work today. Code reviews don't count towards scores yet. ⭐ **Star** and 👀 **Watch** the repo to follow along, or [become a design partner](#-become-a-design-partner).

## 💡 Why Fogline

| The old assumption | What changed | What Fogline measures instead |
| --- | --- | --- |
| Whoever wrote the code understands it | Agents now write a large share of many codebases | **Engagement**: substantive reviews, explain-backs, edits, incident fixes |
| `git blame` shows the experts | Blame shows who *accepted* the agent's output | **Understanding Coverage**: critical modules that ≥ 2 people understand |
| Review is where knowledge spreads | Rubber-stamp approvals on 600-line AI PRs | **Comprehension debt** per module, ranked by risk |
| Docs explain the "why" | Nobody writes them | **Explanations captured** during work, served back to people and agents |

Read more: [Comprehension debt, the hidden cost of AI-generated code](https://addyosmani.com/blog/comprehension-debt/).

## 🧭 What it does

| | Pillar | What you get |
| --- | --- | --- |
| 🔦 | **Understand** | A briefing on every PR (what changed, what's risky, what to check), optional private 3-question self-checks, teach-backs after agent sessions |
| 🗺️ | **Map** | A fog-of-war map of your codebase: lit where people understand it, foggy where nobody does, with decay over time |
| 🌱 | **Grow** | XP, quests, bounties on orphaned modules, badges and a private skill passport. Rewards learning, never output |
| 🔌 | **Connect** | MCP server, AI-agent hooks, VS Code, GitHub, GitLab, Azure DevOps and Bitbucket, Slack and Teams |

## 🚀 Try it in 60 seconds

Install Fogline, then scan any git repository you have checked out.

<p align="center">
  <img src="docs/assets/quickstart.gif" alt="Fogline 0.1.0 demo: fogline scan and fogline map" width="100%">
</p>

**1. Install.** Download the binary for your platform from the [v0.2.0 release](https://github.com/fogline-dev/fogline/releases/tag/v0.2.0) and check it:

```bash
# Linux (static binary; on Arm use aarch64-unknown-linux-musl)
target=x86_64-unknown-linux-musl
# macOS: target=aarch64-apple-darwin (Apple silicon) or x86_64-apple-darwin (Intel)
base=https://github.com/fogline-dev/fogline/releases/download/v0.2.0
curl -fsSLO "$base/fogline-v0.2.0-$target.tar.gz"
curl -fsSLO "$base/SHA256SUMS.txt"
shasum -a 256 --check --ignore-missing SHA256SUMS.txt
tar xzf "fogline-v0.2.0-$target.tar.gz" && sudo mv fogline /usr/local/bin/
```

On Windows, download `fogline-v0.2.0-x86_64-pc-windows-msvc.zip` from the same page, unzip it and put `fogline.exe` on your `PATH`.

Or build it with Cargo (Rust 1.95 or newer; compiling takes a few minutes):

```bash
cargo install fogline
```

**2. Scan and map.**

```bash
cd your-repo
fogline scan        # AI share, critical modules and experts per module
fogline map         # writes fogline-map.html, the fog-of-war map
```

Here is Fogline scanning its own full history (`fogline scan --months 0`; without `--months` it reads the last 12 months):

```text
Fogline scan report: fogline
Commits scanned: 29 | Lines added: 18603 (AI: 11007, Human: 0, Unknown: 7596)
AI share: 59.2%
Understanding coverage: 0.0% (0/3 critical modules covered) | Critical modules: 3 | Total debt: 8.53

Module                           Lang         Crit  Experts   Best score  AI share    Debt
crates/fogline-store             rust        0.50*      0/2  0.36 / 0.60     98.5%    1.99
crates/fogline-core              rust        0.50*      0/2  0.38 / 0.60     67.0%    1.67
crates/fogline-cli               rust        0.33       0/2  0.46 / 0.60     91.9%    1.28
crates/fogline-core/src/policy   rust        0.50*      0/2  0.35 / 0.60     20.4%    1.20
crates/fogline-git               rust        0.26       0/2  0.23 / 0.60     85.3%    0.96
crates/fogline-parse             rust        0.24       0/2  0.21 / 0.60     97.6%    0.95
...

* = critical module (criticality >= 0.50 or listed in critical_paths)
Best score = the highest understanding score anyone has on the module, against the expert threshold.

No verified experts yet. History can't prove understanding on its own; run `fogline check` to show it.

Next: run `fogline map . --months 0` to see this as a fog-of-war map.
```

The "No verified experts yet" line is expected on a first scan. Commits alone are weak evidence of understanding, so **Best score** shows how close each module is to having an expert (0.60), without naming anyone. Explain-backs (`fogline check`), agent-session teach-backs, recorded decisions and incident fixes are what turn the fog into clear ground. Reviews will too, but Fogline doesn't collect them yet. Scan results stay on your machine in `.fogline/fogline.db`, which Fogline keeps out of git.

<details>
<summary><b>Check the signature</b></summary>

<br>

Every release file is signed with keyless [Cosign](https://docs.sigstore.dev/) and has a GitHub build attestation. A CycloneDX SBOM (`fogline-v0.2.0-sbom.cdx.json`) ships with each release.

```bash
cosign verify-blob SHA256SUMS.txt \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/MafdyADaoud/fogline/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify "fogline-v0.2.0-$target.tar.gz" --owner MafdyADaoud \
  --signer-workflow MafdyADaoud/fogline/.github/workflows/release.yml
```

v0.1.0 and v0.2.0 were signed before the repository moved from `MafdyADaoud/fogline` to `fogline-dev/fogline`, so their signatures name the old address and GitHub lists their attestations under the old owner. From the next release on, use `fogline-dev/fogline` in the first command and `--repo fogline-dev/fogline` in the second.

</details>

<details>
<summary><b>See the scoring model on its own</b></summary>

<br>

`fogline demo` shows how Fogline tells authorship from understanding:

```text
Fogline scoring demo (Balanced preset, expert threshold 0.60)

Example                                             score  understands?
Approved 10 AI-written PRs, no comments              0.21  no
Accepted 5 agent sessions into the module            0.30  no
2 substantive reviews + 1 explain-back               0.65  yes
Wrote it by hand a year ago; 70% rewritten since     0.03  no

Authorship is not understanding. Engagement is.
```

The demo runs on example signals. Reviews are part of the model, but a real scan doesn't include them yet.

</details>

## 🔬 How it works

```mermaid
flowchart LR
    subgraph Inputs
        A[Git history<br/>+ Git AI notes]
        B[Incident fixes]
        C[AI agent sessions<br/>via hooks]
        D[Self-checks &<br/>explain-backs]
    end
    A & B & C & D --> S[(Append-only<br/>signal log)]
    S --> E{{Scoring engine<br/>fogline-core}}
    E --> M[🗺️ Fog-of-war map]
    E --> G[🚦 Merge gates]
    E --> X[🌱 XP, quests, bounties]
    E --> P[🔌 MCP server<br/>for AI agents]
```

Every time someone engages with a module, Fogline records a **signal**. Signals fade with time (forgetting) and with change to the module (the code moved on without you). Their weighted sum becomes a 0–1 understanding score.

<details>
<summary><b>📐 The scoring model</b></summary>

<br>

Raw evidence for person *m* on module *k*, with weight *w*, quality *q*, half-life *H*, lines changed since the signal *ΔL* and module size *L*:

$$R_{m,k} = \sum_{s} w_s \, q_s \, 2^{-\Delta t_s / H} \, \max\left(0, 1 - \frac{\Delta L_{k,s}}{L_k}\right)$$

Score, saturating so no single burst dominates:

$$S_{m,k} = 1 - e^{-R_{m,k}/\tau}$$

A team's **Understanding Coverage** is the share of critical modules with at least *E* people scoring above the threshold *θ*. Defaults (Balanced preset): *H* = 90 days, *τ* = 2, *θ* = 0.6, *E* = 2. Every constant is configurable. See [`crates/fogline-core/src/score.rs`](crates/fogline-core/src/score.rs).

| Signal | Default weight |
| --- | --- |
| Incident fix, hand-written code | 1.0 |
| Explain-back self-check | 0.9 |
| Substantive review | 0.7 |
| Editing AI-written code, answering a teammate | 0.6 |
| Agent-session teach-back | 0.5 |
| Recorded decision ("why") | 0.4 |
| Accepting AI-written code | 0.15 |
| Approval with no comments | 0.05 |

Fogline doesn't collect every signal yet. Reviews, approvals, edits to AI-written code and answers to teammates have a weight in the model, but nothing records them so far.

</details>

## 👥 Built for the whole team

<details>
<summary><b>👩‍💻 Developers: "a coach, not a camera"</b></summary>

- **Faster reviews.** Every PR arrives with a briefing: what changed, what's risky, what to check.
- **Private by default.** Your scores are yours. Leads see team totals, never a ranking of people, unless *you* opt in.
- **Proof of skill.** A private, exportable skill passport of the modules you've mastered.
- **Fewer interruptions.** "Who understands this?" goes to the right person, not always the same senior.
- **No grind.** Streaks respect your team's days off. Skipping a self-check costs nothing.

</details>

<details>
<summary><b>🧑‍✈️ Tech leads: "see the fog before it becomes an incident"</b></summary>

- A map of **single-expert and zero-expert modules**, updated every day.
- **Bounties** on orphaned critical code that developers actually want to claim.
- **Merge gates you control**: off, advisory, soft block or hard block, per path, PR size or AI share.
- A weekly digest: *"2 modules lost their last expert this month."*

</details>

<details>
<summary><b>🏢 CTOs & engineering leaders: "AI speed without the hidden debt"</b></summary>

- **Understanding Coverage** as a board-level metric next to velocity and DORA.
- Lower **key-person risk** and faster onboarding, measured rather than guessed.
- **Evidence of human oversight** of AI-written code for audits and regulated industries.
- Self-hosted and air-gapped options, bring your own LLM key, no source code stored by default.

</details>

<details>
<summary><b>🛡️ Security & compliance</b></summary>

- CI-only mode: your code never leaves your CI runner, except for the diff sent to your own LLM provider if you turn on briefings. See the [GitHub Action](integrations/github-action/README.md).
- No code stored by default (paths, line ranges and hashes only).
- Full audit log of policy changes and gate bypasses.
- See [SECURITY.md](SECURITY.md) and the [privacy promise](#-privacy-promise).

</details>

## 🤖 AI agents & MCP

Fogline speaks the [Model Context Protocol](https://modelcontextprotocol.io), so your coding agent can ask *before* it rewrites something nobody understands.

```bash
# Claude Code, run inside the repository after `fogline scan`
claude mcp add fogline -- fogline mcp
```

| MCP tool | What the agent gets |
| --- | --- |
| `who_understands(path)` | The people who understand a module: who to ask, who should review |
| `coverage_risk(diff)` | A warning before an agent edits a critical module with 0–1 experts |
| `module_brief(path)` | A 2-minute explanation built from the team's own explain-backs |
| `teach_back(session)` | A short walkthrough of what the agent just wrote, with 1–2 check questions |
| `record_decision(path, text)` | Saves the "why" so it becomes living documentation |
| `team_health()` | For leads: which modules lost their last expert this quarter |

**Agent hooks** (Claude Code first, then Cursor, Copilot and Codex) offer a 2-minute teach-back right after a large agent session, so understanding forms *before* the PR exists.

## ⚙️ Configure everything

Every team runs Fogline its own way. Policies cascade **org → team → repo → path**, start from a preset (`startup`, `balanced`, `regulated`) and live in `.fogline.yml` or the UI.

<details>
<summary><b>Example <code>.fogline.yml</code></b></summary>

```yaml
version: 1
preset: balanced
platform: github            # github | gitlab | bitbucket | azure_devops
mode: ci_only               # saas | ci_only | self_hosted

llm:
  provider: anthropic       # openai | azure_openai | bedrock | gemini | ollama
  key_env: FOGLINE_LLM_KEY
  monthly_budget_usd: 50

visibility:
  individual: private       # private | lead | team | public (each includes the one before)
  require_consent: true   # ask new members for consent at onboarding; never widens visibility

gates:
  - name: payments-hard-gate
    paths: ["src/payments/**"]
    when: { ai_share_gte: 0.5, or_size_gte: 300 }
    mode: hard_block        # off | advisory | soft_block | hard_block
    bypass: { roles: [lead], reason_required: true }
  - name: default
    paths: ["**"]
    mode: advisory

game:
  mode: cooperative         # cooperative | competitive
  leaderboards: team_only   # none | team_only | individual_opt_in

notify:
  channel: slack
  working_week: [mon, tue, wed, thu, sat]
```

</details>

| You choose | Options |
| --- | --- |
| Code platform | GitHub · GitLab · Bitbucket · Azure DevOps (cloud and server) |
| Where it runs | SaaS · CI-only · self-hosted · air-gapped with a local model |
| Score visibility | private · team · lead · public (individual opt-in always required) |
| When to block a merge | never · advisory · soft block · hard block, by path, size, AI share, coverage |
| Self-checks | count, question types, time box, who answers, language (English, Arabic, more) |
| Game | cooperative or competitive, leaderboards, seasons, streak rules |

## 🌱 Gamification that rewards understanding

| Badge | Earned by |
| --- | --- |
| 🗺️ **Cartographer** | Lighting up 10 modules |
| 🚌 **Bus Breaker** | Taking a critical module from 1 expert to 2 |
| 🏺 **Archaeologist** | Explaining code untouched for 12+ months |
| 🧑‍🏫 **Mentor** | Answers that teammates found helpful |
| 🌫️ **Fog Lifter** | First person to understand a module nobody understood |

Points come only from verified quality signals, with diminishing returns, so the cheapest way to score is to actually learn the code.

## 🔒 Privacy promise

1. **Private by default.** Individual data is visible to the individual only.
2. **Consent is personal.** A team can allow wider visibility; it cannot force it on you.
   Visibility is a ladder, and each step includes the one before: `private` (only you), `lead` (your team lead and org admins), `team` (your whole team, its leads and admins), `public` (everyone in the organisation). You're shown at the narrower of the team's level and your own: if the team allows `team` and you choose `lead`, only your lead and admins see you. See or change your choice with `fogline consent --set lead`, and take it back with `--set private`.
3. **Transparent.** Everyone can see the policy, who can see what about them, and its full history.
4. **No source code stored by default.**
5. **Never an HR tool by default.** No bulk export of individual scores without visibility rules and consent.
6. **Right to leave.** Export or delete all your data at any time.

## 🗺️ Roadmap

```mermaid
timeline
    title Fogline roadmap
    Weeks 1-3   : Validate : Interviews and design partners
    Weeks 4-8   : Core engine and CLI : fogline scan, map, policy
    Weeks 9-14  : PR loop : Briefings, self-checks, gates, Slack
    Weeks 15-22 : Platform : Map UI, GitLab, Azure DevOps, MCP v1
    Months 6-8  : Agents and IDE : Agent hooks, VS Code, bounties, seasons
    Months 9-12 : Enterprise : Self-hosted, SSO, audit reports
```

- [x] Scoring model with property tests (`fogline-core`)
- [x] `fogline scan` with Git AI notes and trailer attribution
- [x] Fog-of-war map (`fogline map`, static HTML)
- [x] Team policy in `.fogline.yml` (`fogline policy validate|explain`)
- [x] Prebuilt, signed binaries (since v0.1.0)
- [x] PR briefings, private self-checks and merge gates (`fogline brief`, `check`, `gate`)
- [x] MCP server (`fogline mcp`)
- [ ] Interactive map UI

See [ROADMAP.md](ROADMAP.md) for every task and its acceptance criteria.

## 🏗️ Architecture

```mermaid
graph TD
    CLI[fogline<br/>the CLI] --> CORE[fogline-core<br/>pure scoring, no I/O]
    MCP[fogline-mcp] --> CORE
    WASM[fogline-wasm] --> CORE
    CLI --> FLOWS[fogline-flows<br/>briefings, gates, self-checks]
    CLI --> GIT[fogline-git] & PARSE[fogline-parse] & STORE[fogline-store] & LLM[fogline-llm] & PLAT[fogline-platforms]
    MCP --> STORE
```

<details>
<summary><b>Repository layout</b></summary>

```text
fogline/
├── crates/
│   ├── fogline-core/        # scoring model and domain types (pure, compiles to WASM)
│   ├── fogline-git/         # git history, Git AI notes, Co-authored-by trailers
│   ├── fogline-parse/       # tree-sitter: modules, symbols, fan-in
│   ├── fogline-llm/         # provider-agnostic LLM layer with budget guard
│   ├── fogline-platforms/   # GitHub, GitLab, Bitbucket, Azure DevOps
│   ├── fogline-flows/       # PR briefings, merge gates and self-checks
│   ├── fogline-store/       # SQLite (local) and Postgres (hosted)
│   ├── fogline-mcp/         # Model Context Protocol server
│   ├── fogline-cli/         # the `fogline` crate and binary
│   └── fogline-wasm/        # WebAssembly build for VS Code and the browser
├── apps/vscode/             # VS Code extension
├── integrations/            # GitHub Action, GitLab component, Azure Pipelines task, agent hooks
├── deploy/                  # Docker and Helm
├── fixtures/                # sample repos with known answers for tests
└── docs/                    # architecture, decisions (ADRs), assets
```

</details>

## 🆚 How Fogline compares

| | Authorship-based knowledge maps | PR quiz gates | AI code-review bots | **Fogline** |
| --- | :---: | :---: | :---: | :---: |
| Knows which lines AI wrote | ❌ | ❌ | ➖ | ✅ |
| Measures understanding, not authorship | ❌ | ➖ | ❌ | ✅ |
| Team map with decay over time | ➖ | ❌ | ❌ | ✅ |
| Private by default for developers | ➖ | ✅ | ✅ | ✅ |
| Configurable gates per path | ❌ | ➖ | ➖ | ✅ |
| MCP server for AI agents | ❌ | ❌ | ➖ | ✅ |
| Open source core | ➖ | ✅ | ➖ | ✅ |

*✅ yes · ➖ partly or varies by product · ❌ no*

## 🤝 Become a design partner

Running a team of 5 to 200 engineers that ships a lot of AI-written code? Help shape Fogline and get early access, free.

**[→ Apply as a design partner](https://github.com/fogline-dev/fogline/issues/new?template=design_partner.yml)**

## ❓ FAQ

<details>
<summary><b>Isn't this surveillance?</b></summary>

It's designed to be the opposite. Individual scores are private by default, wider visibility needs each developer's own consent, and leads see team totals. If a tool like this feels like a camera, developers route around it and it fails, so privacy is the product, not a setting.

</details>

<details>
<summary><b>Does my code leave my machine?</b></summary>

Not in CI-only or self-hosted mode. LLM calls use your own key and provider, and you can point Fogline at a local model.

</details>

<details>
<summary><b>Can't developers just paste the self-check into ChatGPT?</b></summary>

They can. Questions target intent and runtime behaviour in *your* codebase, and self-checks are private and low-stakes, so there's little reason to cheat.

</details>

<details>
<summary><b>Which languages are supported?</b></summary>

Planned first: Rust, TypeScript/JavaScript, Python, C#, Go and Java, via tree-sitter. Language support is a great first contribution.

</details>

<details>
<summary><b>Is it free?</b></summary>

The engine, CLI, MCP server and integrations in this repository are open source under Apache-2.0. A hosted team platform is planned for teams that want the dashboard without running it themselves.

</details>

## 🛠️ Contributing

Fogline is early, which makes it the best time to shape it. Start with [CONTRIBUTING.md](CONTRIBUTING.md), look for [`good first issue`](https://github.com/fogline-dev/fogline/labels/good%20first%20issue), or open a [discussion](https://github.com/fogline-dev/fogline/discussions). AI coding agents are welcome too: see [AGENTS.md](AGENTS.md).

```bash
git clone https://github.com/fogline-dev/fogline && cd fogline
cargo test --workspace     # or: just check
```

## ⭐ Star history

<a href="https://star-history.com/#fogline-dev/fogline&Date">
  <img src="https://api.star-history.com/svg?repos=fogline-dev/fogline&type=Date" alt="Star history chart" width="600">
</a>

## 📄 License

[Apache-2.0](LICENSE). Copyright 2026 The Fogline Authors.
