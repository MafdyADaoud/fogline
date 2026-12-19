-- Lines changed per commit per module, written by `fogline scan`.
-- Lets a recompute outside a scan (for example after a self-check) apply change decay the same
-- way the scan does. Counts only; never stores source code.

CREATE TABLE IF NOT EXISTS module_churn (
    module_id TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    sha TEXT NOT NULL,
    author_member_id TEXT REFERENCES members(id) ON DELETE SET NULL,
    committed_at INTEGER NOT NULL,
    churn INTEGER NOT NULL,
    PRIMARY KEY (module_id, sha)
);

CREATE INDEX IF NOT EXISTS idx_module_churn_module_time ON module_churn(module_id, committed_at);
