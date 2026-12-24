#!/usr/bin/env bash
# Runs `fogline gate` and `fogline brief` on the pull request that triggered the workflow.
#
# Nothing from the pull request is executed, and the policy comes from the target branch, so a
# pull request cannot loosen the gate that judges it.
set -euo pipefail

fail() { echo "::error title=Fogline::$1"; exit 1; }
notice() { echo "::notice title=Fogline::$1"; }

for flag in INPUT_GATE INPUT_DRY_RUN; do
  case "${!flag}" in true | false) ;; *) fail "\`$flag\` must be true or false, not \`${!flag}\`." ;; esac
done
case "$INPUT_BRIEF" in auto | true | false) ;; *) fail "\`brief\` must be auto, true or false." ;; esac
command -v jq > /dev/null || fail "Fogline's action needs \`jq\` on the runner."

unix_path() { if command -v cygpath > /dev/null; then cygpath -u "$1"; else printf '%s' "$1"; fi; }
work=$(mktemp -d "$(unix_path "$RUNNER_TEMP")/fogline-run.XXXXXX")

cd "$GITHUB_WORKSPACE/$INPUT_PATH"
git rev-parse --git-dir > /dev/null 2>&1 ||
  fail "No git repository in \`$INPUT_PATH\`. Run actions/checkout with \`fetch-depth: 0\` first."

field() { jq -r "$1 // empty" "$event"; }

event=$GITHUB_EVENT_PATH
brief=$INPUT_BRIEF
dry_run=$INPUT_DRY_RUN

if [ -z "$(field .pull_request.number)" ]; then
  number=$(field 'select(.issue.pull_request != null) | .issue.number')
  if [ -z "$number" ]; then
    notice "This \`$GITHUB_EVENT_NAME\` event is not about a pull request, so there is nothing to do."
    exit 0
  fi
  # A comment event names the pull request but leaves out its commits.
  curl -fsSL --retry 3 -o "$work/pr.json" \
    -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/vnd.github+json" \
    "$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/pulls/$number" ||
    fail "Could not read pull request #$number. The job needs \`pull-requests: write\`."
  jq --slurpfile pr "$work/pr.json" '{repository, pull_request: $pr[0]}' "$event" > "$work/event.json"
  event=$work/event.json
  # A comment can change the gate (a bypass), not the diff. Don't pay for a new briefing.
  brief=false
elif [ "$GITHUB_EVENT_NAME" = pull_request ] &&
  [ "$(field .pull_request.head.repo.full_name)" != "$GITHUB_REPOSITORY" ]; then
  # GitHub gives these runs a read-only token and no secrets.
  notice "Pull requests from forks get a read-only token, so the result is in the job summary only."
  dry_run=true
  brief=false
fi

number=$(field .pull_request.number)
base=$(field .pull_request.base.sha)
head=$(field .pull_request.head.sha)
for sha in "$base" "$head"; do
  [[ "$sha" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || fail "The event has no valid base and head commits."
done

have_commits() { git cat-file -e "$base^{commit}" 2> /dev/null && git cat-file -e "$head^{commit}" 2> /dev/null; }
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  git fetch --quiet --no-tags --unshallow origin ||
    fail "The checkout is shallow. Set \`fetch-depth: 0\` on actions/checkout."
fi
if ! have_commits; then
  git fetch --quiet --no-tags origin "$base" "refs/pull/$number/head" || true
  have_commits || fail "The commits of pull request #$number are not in the checkout and could not be fetched."
fi
# Git AI records which lines an agent wrote here. Most repositories don't have it.
git fetch --quiet --no-tags origin "+refs/notes/ai:refs/notes/ai" 2> /dev/null || true

policy=$work/fogline.yml
if git cat-file -e "$base:.fogline.yml" 2> /dev/null; then
  git show "$base:.fogline.yml" > "$policy"
else
  notice "The target branch has no .fogline.yml, so Fogline uses its default policy (advisory gates)."
  echo "version: 1" > "$policy"
fi

export GITHUB_EVENT_PATH=$event
export FOGLINE_BYPASS_ROLES=$INPUT_BYPASS_ROLES
if [ -n "$INPUT_LLM_API_KEY" ]; then export FOGLINE_LLM_KEY=$INPUT_LLM_API_KEY; fi
if [ -n "$INPUT_LLM_BASE_URL" ]; then export FOGLINE_LLM_BASE_URL=$INPUT_LLM_BASE_URL; fi
if [ "$brief" = auto ]; then
  if [ -n "$INPUT_LLM_API_KEY" ]; then brief=true; else brief=false; fi
fi

args=(. --policy "$policy")
if [ "$dry_run" = true ]; then args+=(--dry-run); fi

# Both always run: a failed briefing must not hide the gate, or the other way round.
status=0
if [ "$INPUT_GATE" = true ]; then
  if fogline gate "${args[@]}" --db "${INPUT_DB:-$work/fogline.db}" > "$work/gate.txt"; then
    cat "$work/gate.txt"
    { echo '### Fogline gate'; echo '```text'; cat "$work/gate.txt"; echo '```'; } >> "$GITHUB_STEP_SUMMARY"
  else
    echo "::error title=Fogline::The gate could not be evaluated. See the log."
    status=1
  fi
fi
if [ "$brief" = true ]; then
  if fogline brief "${args[@]}" > "$work/brief.txt"; then
    if [ "$dry_run" = true ]; then cat "$work/brief.txt" >> "$GITHUB_STEP_SUMMARY"; else cat "$work/brief.txt"; fi
  else
    echo "::error title=Fogline::The briefing could not be written. See the log."
    status=1
  fi
fi
exit "$status"
