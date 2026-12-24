# Fogline GitHub Action

Runs Fogline on your pull requests, inside your own GitHub Actions runner:

- **Merge gate:** a check run that follows the `gates` in your `.fogline.yml` (advisory, soft block or hard block).
- **Briefing:** one comment per pull request with what changed, what is risky and what to check. Optional, needs your own LLM key.

Fogline has no server in this setup. Your code stays on the runner, with one exception: if you turn on briefings, the diff goes to the LLM provider you chose.

## Set it up

Save this as `.github/workflows/fogline.yml`:

```yaml
name: Fogline

on:
  pull_request:
  issue_comment:
    types: [created]

permissions:
  contents: read
  pull-requests: write
  checks: write

concurrency:
  group: fogline-${{ github.event.pull_request.number || github.event.issue.number }}

jobs:
  fogline:
    # Comments only matter when they bypass a gate.
    if: github.event_name == 'pull_request' || (github.event.issue.pull_request && contains(github.event.comment.body, '/fogline bypass'))
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: MafdyADaoud/fogline/integrations/github-action@v0.2.0
        with:
          llm-api-key: ${{ secrets.FOGLINE_LLM_KEY }} # leave out for the gate only
          bypass-roles: alice=lead,bob=lead
```

Start with `mode: advisory` gates. To make a blocking gate stop a merge, add **Fogline comprehension gate** to the required status checks of your branch.

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `gate` | `true` | Evaluates the gates and publishes the check run |
| `brief` | `auto` | Posts the briefing. `auto` does it when `llm-api-key` is set |
| `llm-api-key` | | Passed on as `FOGLINE_LLM_KEY`. If your policy sets another `llm.key_env`, set that variable on the job and use `brief: true` |
| `llm-base-url` | | LLM endpoint, for a local model, Azure OpenAI, Bedrock or Gemini |
| `bypass-roles` | | Who may bypass a gate, as `login=role` pairs |
| `db` | new for each run | Fogline database on the runner |
| `path` | `.` | Where the repository is checked out |
| `dry-run` | `false` | Writes to the job summary only |
| `version` | this release | Fogline release to install |
| `binary` | | Your own `fogline` binary instead of a release |
| `github-token` | the job's token | Reads and posts comments, publishes the check run |

`fogline` stays on `PATH` for later steps in the job.

## Good to know

- **A blocking gate can only be opened with a bypass for now.** Self-check results stay in the database of the person who ran `fogline check`, so the runner can't see them. Until they can be shared, soft and hard blocks in CI mean "a lead has to approve this", with `/fogline bypass <reason>` as a comment.
- **The policy comes from the target branch**, so a pull request can't loosen the gate that judges it. Changes to `.fogline.yml` count once merged.
- **Bypasses are recorded in the database**, which is new for each run by default. The reason stays visible in the pull request comment. To keep the audit log, set `db` to a file that outlives the job.
- **Pull requests from forks** get a read-only token and no secrets from GitHub. The result goes to the job summary, without a check run or a briefing.
- **Someone with write access can edit the workflow in their pull request.** If the gate must hold against that too, require the check and protect `.github/workflows` with code owners.
- **A digest from CI** (`fogline digest`) needs `--db` with the database that holds your members' consent. Without it, it counts no experts.

The install step checks the release's SHA-256 checksum and, on github.com, its build attestation. It supports Linux and macOS on x64 and Arm64, and Windows on x64. Self-hosted runners need `bash`, `git`, `curl` and `jq`.
