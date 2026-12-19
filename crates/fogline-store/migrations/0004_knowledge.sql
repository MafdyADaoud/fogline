-- Knowledge entries (explain-backs, recorded decisions, review answers) for P3-06.
-- `text_encrypted` holds AES-256-GCM ciphertext bound to `knowledge:<id>:<member_id>`;
-- never stores source code unless policy `data.store_snippets` is true.

CREATE TABLE IF NOT EXISTS knowledge (
    id TEXT PRIMARY KEY NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    text_encrypted TEXT NOT NULL,
    visibility TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_knowledge_repo_module ON knowledge(repo_id, module_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_member ON knowledge(member_id);
