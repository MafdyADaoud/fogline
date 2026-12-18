-- Self-check sessions for P2-04 (aligned with docs/PLAN.md Data model).
-- `answers_encrypted` and `feedback_encrypted` hold AES-256-GCM ciphertext; never stores source code.

CREATE TABLE IF NOT EXISTS self_checks (
    id TEXT PRIMARY KEY NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    pr_or_session_ref TEXT NOT NULL,
    member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    module_ids_json TEXT NOT NULL,
    questions_json TEXT NOT NULL,
    answers_encrypted TEXT,
    feedback_encrypted TEXT,
    grade REAL,
    seconds_spent INTEGER,
    status TEXT NOT NULL,
    token_nonce_hash TEXT NOT NULL,
    token_expires_at INTEGER NOT NULL,
    token_consumed_at INTEGER,
    created_at INTEGER NOT NULL,
    completed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_self_checks_member ON self_checks(member_id);
CREATE INDEX IF NOT EXISTS idx_self_checks_ref ON self_checks(repo_id, pr_or_session_ref);
