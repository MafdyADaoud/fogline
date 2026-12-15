-- Initial local SQLite schema for Fogline (aligned with docs/PLAN.md Data model).
-- Never stores source code snippets; `signals.source_ref` is unique for idempotent replay.

CREATE TABLE IF NOT EXISTS repos (
    id TEXT PRIMARY KEY NOT NULL,
    root_path TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    default_branch TEXT NOT NULL,
    deployment_mode TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS members (
    id TEXT PRIMARY KEY NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    identities_json TEXT NOT NULL,
    consent_json TEXT NOT NULL,
    timezone TEXT NOT NULL,
    working_week_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS modules (
    id TEXT PRIMARY KEY NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    root_path TEXT NOT NULL,
    name TEXT NOT NULL,
    language TEXT NOT NULL,
    criticality REAL NOT NULL,
    criticality_inputs_json TEXT NOT NULL,
    line_count INTEGER NOT NULL,
    fan_in INTEGER NOT NULL,
    UNIQUE(repo_id, root_path)
);

CREATE INDEX IF NOT EXISTS idx_modules_repo ON modules(repo_id);

CREATE TABLE IF NOT EXISTS commits (
    repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    sha TEXT NOT NULL,
    author_member_id TEXT REFERENCES members(id) ON DELETE SET NULL,
    committed_at INTEGER NOT NULL,
    ai_lines INTEGER NOT NULL,
    human_lines INTEGER NOT NULL,
    unknown_lines INTEGER NOT NULL,
    attribution_source TEXT NOT NULL,
    PRIMARY KEY (repo_id, sha)
);

CREATE INDEX IF NOT EXISTS idx_commits_repo_time ON commits(repo_id, committed_at);

CREATE TABLE IF NOT EXISTS signals (
    id TEXT PRIMARY KEY NOT NULL,
    member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    quality REAL,
    occurred_at INTEGER NOT NULL,
    source_ref TEXT NOT NULL UNIQUE,
    evidence_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_signals_member_module ON signals(member_id, module_id);

CREATE TABLE IF NOT EXISTS comprehension_scores (
    member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    score REAL NOT NULL,
    computed_at INTEGER NOT NULL,
    signal_count INTEGER NOT NULL,
    PRIMARY KEY (member_id, module_id)
);

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY NOT NULL,
    scope_type TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    path_glob TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL,
    body_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(scope_type, scope_id, path_glob, version)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    before_json TEXT,
    after_json TEXT,
    at INTEGER NOT NULL
);
