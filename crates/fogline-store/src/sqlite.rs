//! Local `SQLite` store backed by `sqlx` with embedded migrations and idempotent upserts.

use std::path::Path;

use fogline_core::VisibilityLevel;
use sqlx::sqlite::{
    Sqlite, SqliteConnectOptions, SqliteExecutor, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteSynchronous,
};
use sqlx::{Row, Transaction};

use crate::error::StoreError;
use crate::models::{
    AuditLogRecord, CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord,
    MemberRole, ModuleRecord, RepoRecord, ScoreScope, SignalRecord, ViewerContext, VisibleScore,
};
use crate::visibility::can_view_member_score;

/// Local `SQLite` persistence handle for Fogline CLI and CI-only scans.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    /// Open or create a `SQLite` database from a connection URL (for example `"sqlite://fogline.db"`
    /// or `"sqlite::memory:"`) and run embedded migrations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if connecting or running migrations fails.
    pub async fn open(database_url: &str) -> Result<Self, StoreError> {
        let opts: SqliteConnectOptions = database_url.parse()?;
        let opts = opts.create_if_missing(true).foreign_keys(true);
        let pool = SqlitePoolOptions::new().max_connections(5).connect_with(opts).await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    /// Open an isolated in-memory `SQLite` database with migrations applied (useful for tests).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if opening or migrating fails.
    pub async fn open_in_memory() -> Result<Self, StoreError> {
        let pool = SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await?;
        sqlx::query("PRAGMA foreign_keys = ON;").execute(&pool).await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    /// Open or create a file-backed `SQLite` database at `path` and run embedded migrations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if opening or migrating fails.
    pub async fn open_path(path: &Path) -> Result<Self, StoreError> {
        // WAL + `synchronous = NORMAL` keeps the database consistent after a crash but skips a
        // disk sync on every statement, so a 20,000-commit scan doesn't spend most of its time
        // waiting on fsync (slow on Windows and laptop SSDs).
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal);
        let pool = SqlitePoolOptions::new().max_connections(5).connect_with(opts).await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    /// Start a [`ScanWriter`]: every write made through it lands in one transaction.
    ///
    /// Nothing is visible to readers until [`ScanWriter::commit`]; dropping the writer (for
    /// example after an error or an interrupted scan) rolls everything back, so the database
    /// keeps the previous complete scan.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the transaction cannot be started.
    pub async fn begin_scan(&self) -> Result<ScanWriter, StoreError> {
        Ok(ScanWriter { tx: self.pool.begin().await? })
    }

    /// Insert or update a repository by `root_path`, returning its canonical stored ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    pub async fn upsert_repo(&self, repo: &RepoRecord) -> Result<String, StoreError> {
        upsert_repo_on(&self.pool, repo).await
    }

    /// Insert or update a member by `email`, returning their canonical stored ID.
    ///
    /// `consent` and `role` are written only when the member is first created. Re-scans must never
    /// reset a member's opt-ins or an admin's role assignment; change those with
    /// [`Self::set_member_consent`] and [`Self::set_member_role`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if serialization or the `SQLite` query fails.
    pub async fn upsert_member(&self, member: &MemberRecord) -> Result<String, StoreError> {
        upsert_member_on(&self.pool, member).await
    }

    /// Insert or update a module by `(repo_id, root_path)`, returning its canonical stored ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if integer conversion or the `SQLite` query fails.
    pub async fn upsert_module(&self, module: &ModuleRecord) -> Result<String, StoreError> {
        upsert_module_on(&self.pool, module).await
    }

    /// Insert or update a commit summary by `(repo_id, sha)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    pub async fn upsert_commit(&self, commit: &CommitRecord) -> Result<(), StoreError> {
        upsert_commit_on(&self.pool, commit).await
    }

    /// Append a signal idempotently by unique `source_ref`.
    ///
    /// Returns `true` if a new signal row was inserted, or `false` if a signal with the same
    /// `source_ref` already existed (replay is a no-op).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    pub async fn record_signal(&self, signal: &SignalRecord) -> Result<bool, StoreError> {
        record_signal_on(&self.pool, signal).await
    }

    /// Insert or update a derived comprehension score for `(member_id, module_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    pub async fn upsert_score(&self, score: &ComprehensionScoreRecord) -> Result<(), StoreError> {
        upsert_score_on(&self.pool, score).await
    }

    /// Load a member by ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or stored values cannot be parsed.
    pub async fn get_member(&self, member_id: &str) -> Result<Option<MemberRecord>, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT id, display_name, role, email, identities_json, consent_json, timezone,
                    working_week_json
             FROM members WHERE id = ?",
        )
        .bind(member_id)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        let role_str: String = row.try_get("role")?;
        let role = MemberRole::parse(&role_str)
            .ok_or(StoreError::InvalidValue { field: "role", value: role_str })?;
        let consent_json: String = row.try_get("consent_json")?;
        Ok(Some(MemberRecord {
            id: row.try_get("id")?,
            display_name: row.try_get("display_name")?,
            role,
            email: row.try_get("email")?,
            identities_json: row.try_get("identities_json")?,
            consent: serde_json::from_str(&consent_json)?,
            timezone: row.try_get("timezone")?,
            working_week_json: row.try_get("working_week_json")?,
        }))
    }

    /// Overwrite a member's stored consent without an audit entry (seeding and tests).
    ///
    /// Member-facing code uses [`Self::change_own_visibility_consent`], which records the change.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if serialization or the `SQLite` query fails, or the member is unknown.
    pub async fn set_member_consent(
        &self,
        member_id: &str,
        consent: MemberConsent,
    ) -> Result<(), StoreError> {
        let consent_json = serde_json::to_string(&consent)?;
        let result = sqlx::query("UPDATE members SET consent_json = ? WHERE id = ?")
            .bind(consent_json)
            .bind(member_id)
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::InvalidValue {
                field: "member_id",
                value: member_id.to_string(),
            });
        }
        Ok(())
    }

    /// Set a member's role (an admin action).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the `SQLite` query fails or the member is unknown.
    pub async fn set_member_role(
        &self,
        member_id: &str,
        role: MemberRole,
    ) -> Result<(), StoreError> {
        let result = sqlx::query("UPDATE members SET role = ? WHERE id = ?")
            .bind(role.as_str())
            .bind(member_id)
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::InvalidValue {
                field: "member_id",
                value: member_id.to_string(),
            });
        }
        Ok(())
    }

    /// Return comprehension scores in `scope` that `viewer` is permitted to see under the
    /// policy's `visibility` level. Each member's own consent is always required on top of the
    /// policy; there is no way to bypass it.
    ///
    /// This is the single query-layer gate for individual score visibility (`AGENTS.md` /
    /// `docs/PLAN.md`): under default [`VisibilityLevel::Private`], only `viewer.member_id`'s
    /// own scores are returned.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or parsing stored consent JSON fails.
    pub async fn visible_scores(
        &self,
        viewer: &ViewerContext,
        scope: &ScoreScope,
        visibility: VisibilityLevel,
    ) -> Result<Vec<VisibleScore>, StoreError> {
        let rows = match scope {
            ScoreScope::Repo(repo_id) => {
                sqlx::query(
                    "SELECT cs.member_id, cs.module_id, cs.score, cs.computed_at, cs.signal_count, m.consent_json
                     FROM comprehension_scores cs
                     INNER JOIN modules mo ON mo.id = cs.module_id
                     INNER JOIN members m ON m.id = cs.member_id
                     WHERE mo.repo_id = ?
                     ORDER BY cs.module_id, cs.member_id",
                )
                .bind(repo_id)
                .fetch_all(&self.pool)
                .await?
            }
            ScoreScope::Module { repo_id, module_id } => {
                sqlx::query(
                    "SELECT cs.member_id, cs.module_id, cs.score, cs.computed_at, cs.signal_count, m.consent_json
                     FROM comprehension_scores cs
                     INNER JOIN modules mo ON mo.id = cs.module_id
                     INNER JOIN members m ON m.id = cs.member_id
                     WHERE mo.repo_id = ? AND cs.module_id = ?
                     ORDER BY cs.member_id",
                )
                .bind(repo_id)
                .bind(module_id)
                .fetch_all(&self.pool)
                .await?
            }
        };

        let mut visible = Vec::new();
        for row in rows {
            let member_id: String = row.try_get("member_id")?;
            let consent_json: String = row.try_get("consent_json")?;
            let consent: MemberConsent = serde_json::from_str(&consent_json)?;

            if !can_view_member_score(viewer, &member_id, consent, visibility) {
                continue;
            }

            let raw_count: i64 = row.try_get("signal_count")?;
            let signal_count = u32::try_from(raw_count).map_err(|_| StoreError::InvalidValue {
                field: "signal_count",
                value: raw_count.to_string(),
            })?;

            visible.push(VisibleScore {
                member_id,
                module_id: row.try_get("module_id")?,
                score: row.try_get("score")?,
                computed_at: row.try_get("computed_at")?,
                signal_count,
            });
        }

        Ok(visible)
    }

    /// Append an [`AuditLogRecord`] idempotently by `entry.id`.
    ///
    /// Existing audit rows are never overwritten or deleted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the insert fails.
    pub async fn record_audit_log(&self, entry: &AuditLogRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT OR IGNORE INTO audit_log
                (id, actor_id, action, target, before_json, after_json, at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&entry.id)
        .bind(&entry.actor_id)
        .bind(&entry.action)
        .bind(&entry.target)
        .bind(&entry.before_json)
        .bind(&entry.after_json)
        .bind(entry.at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// List audit log entries in chronological order, optionally filtered by exact `target`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    pub async fn list_audit_logs(
        &self,
        target: Option<&str>,
    ) -> Result<Vec<AuditLogRecord>, StoreError> {
        let rows = match target {
            Some(t) => {
                sqlx::query(
                    "SELECT id, actor_id, action, target, before_json, after_json, at
                     FROM audit_log
                     WHERE target = ?
                     ORDER BY at ASC, id ASC",
                )
                .bind(t)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT id, actor_id, action, target, before_json, after_json, at
                     FROM audit_log
                     ORDER BY at ASC, id ASC",
                )
                .fetch_all(&self.pool)
                .await?
            }
        };

        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            entries.push(AuditLogRecord {
                id: row.try_get("id")?,
                actor_id: row.try_get("actor_id")?,
                action: row.try_get("action")?,
                target: row.try_get("target")?,
                before_json: row.try_get("before_json")?,
                after_json: row.try_get("after_json")?,
                at: row.try_get("at")?,
            });
        }
        Ok(entries)
    }

    /// Access the underlying `SQLite` pool for sibling store modules.
    pub(crate) const fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Count rows in a core table (`repos`, `members`, `modules`, `commits`, `signals`,
    /// `comprehension_scores`, `self_checks`, `knowledge`, `audit_log`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table name is unknown or the query fails.
    pub async fn count_rows(&self, table: &str) -> Result<u64, StoreError> {
        let sql = match table {
            "repos" => "SELECT COUNT(*) AS cnt FROM repos",
            "members" => "SELECT COUNT(*) AS cnt FROM members",
            "modules" => "SELECT COUNT(*) AS cnt FROM modules",
            "commits" => "SELECT COUNT(*) AS cnt FROM commits",
            "signals" => "SELECT COUNT(*) AS cnt FROM signals",
            "comprehension_scores" => "SELECT COUNT(*) AS cnt FROM comprehension_scores",
            "self_checks" => "SELECT COUNT(*) AS cnt FROM self_checks",
            "knowledge" => "SELECT COUNT(*) AS cnt FROM knowledge",
            "audit_log" => "SELECT COUNT(*) AS cnt FROM audit_log",
            other => {
                return Err(StoreError::InvalidValue { field: "table", value: other.to_string() });
            }
        };
        let row = sqlx::query(sql).fetch_one(&self.pool).await?;
        let count: i64 = row.try_get("cnt")?;
        u64::try_from(count)
            .map_err(|_| StoreError::InvalidValue { field: "count", value: count.to_string() })
    }
}

/// A batch of scan writes in one `SQLite` transaction, from [`SqliteStore::begin_scan`].
///
/// Call [`Self::commit`] once the whole scan is written. Dropping the writer without
/// committing rolls back every write made through it.
#[derive(Debug)]
pub struct ScanWriter {
    pub(crate) tx: Transaction<'static, Sqlite>,
}

impl ScanWriter {
    /// Make every write in this batch visible at once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the commit fails; nothing is written then.
    pub async fn commit(self) -> Result<(), StoreError> {
        self.tx.commit().await?;
        Ok(())
    }

    /// Same as [`SqliteStore::upsert_repo`], inside this batch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails.
    pub async fn upsert_repo(&mut self, repo: &RepoRecord) -> Result<String, StoreError> {
        upsert_repo_on(&mut *self.tx, repo).await
    }

    /// Same as [`SqliteStore::upsert_member`], inside this batch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails.
    pub async fn upsert_member(&mut self, member: &MemberRecord) -> Result<String, StoreError> {
        upsert_member_on(&mut *self.tx, member).await
    }

    /// Same as [`SqliteStore::upsert_module`], inside this batch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails.
    pub async fn upsert_module(&mut self, module: &ModuleRecord) -> Result<String, StoreError> {
        upsert_module_on(&mut *self.tx, module).await
    }

    /// Same as [`SqliteStore::upsert_commit`], inside this batch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails.
    pub async fn upsert_commit(&mut self, commit: &CommitRecord) -> Result<(), StoreError> {
        upsert_commit_on(&mut *self.tx, commit).await
    }

    /// Same as [`SqliteStore::record_signal`], inside this batch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails.
    pub async fn record_signal(&mut self, signal: &SignalRecord) -> Result<bool, StoreError> {
        record_signal_on(&mut *self.tx, signal).await
    }

    /// Same as [`SqliteStore::upsert_score`], inside this batch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails.
    pub async fn upsert_score(
        &mut self,
        score: &ComprehensionScoreRecord,
    ) -> Result<(), StoreError> {
        upsert_score_on(&mut *self.tx, score).await
    }
}

async fn upsert_repo_on<'e, E: SqliteExecutor<'e>>(
    exec: E,
    repo: &RepoRecord,
) -> Result<String, StoreError> {
    let row = sqlx::query(
        "INSERT INTO repos (id, root_path, name, default_branch, deployment_mode)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(root_path) DO UPDATE SET
             name = excluded.name,
             default_branch = excluded.default_branch,
             deployment_mode = excluded.deployment_mode
         RETURNING id",
    )
    .bind(&repo.id)
    .bind(&repo.root_path)
    .bind(&repo.name)
    .bind(&repo.default_branch)
    .bind(&repo.deployment_mode)
    .fetch_one(exec)
    .await?;
    Ok(row.try_get("id")?)
}

async fn upsert_member_on<'e, E: SqliteExecutor<'e>>(
    exec: E,
    member: &MemberRecord,
) -> Result<String, StoreError> {
    let consent_json = serde_json::to_string(&member.consent)?;
    let row = sqlx::query(
        "INSERT INTO members
            (id, display_name, role, email, identities_json, consent_json, timezone, working_week_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(email) DO UPDATE SET
             display_name = excluded.display_name,
             identities_json = excluded.identities_json,
             timezone = excluded.timezone,
             working_week_json = excluded.working_week_json
         RETURNING id",
    )
    .bind(&member.id)
    .bind(&member.display_name)
    .bind(member.role.as_str())
    .bind(&member.email)
    .bind(&member.identities_json)
    .bind(consent_json)
    .bind(&member.timezone)
    .bind(&member.working_week_json)
    .fetch_one(exec)
    .await?;
    Ok(row.try_get("id")?)
}

async fn upsert_module_on<'e, E: SqliteExecutor<'e>>(
    exec: E,
    module: &ModuleRecord,
) -> Result<String, StoreError> {
    let line_count = i64::try_from(module.line_count).unwrap_or(i64::MAX);
    let fan_in = i64::from(module.fan_in);
    let row = sqlx::query(
        "INSERT INTO modules
            (id, repo_id, root_path, name, language, criticality, criticality_inputs_json, line_count, fan_in)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(repo_id, root_path) DO UPDATE SET
             name = excluded.name,
             language = excluded.language,
             criticality = excluded.criticality,
             criticality_inputs_json = excluded.criticality_inputs_json,
             line_count = excluded.line_count,
             fan_in = excluded.fan_in
         RETURNING id",
    )
    .bind(&module.id)
    .bind(&module.repo_id)
    .bind(&module.root_path)
    .bind(&module.name)
    .bind(&module.language)
    .bind(module.criticality)
    .bind(&module.criticality_inputs_json)
    .bind(line_count)
    .bind(fan_in)
    .fetch_one(exec)
    .await?;
    Ok(row.try_get("id")?)
}

async fn upsert_commit_on<'e, E: SqliteExecutor<'e>>(
    exec: E,
    commit: &CommitRecord,
) -> Result<(), StoreError> {
    let ai_lines = i64::try_from(commit.ai_lines).unwrap_or(i64::MAX);
    let human_lines = i64::try_from(commit.human_lines).unwrap_or(i64::MAX);
    let unknown_lines = i64::try_from(commit.unknown_lines).unwrap_or(i64::MAX);
    sqlx::query(
        "INSERT INTO commits
            (repo_id, sha, author_member_id, committed_at, ai_lines, human_lines, unknown_lines, attribution_source)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(repo_id, sha) DO UPDATE SET
             author_member_id = excluded.author_member_id,
             committed_at = excluded.committed_at,
             ai_lines = excluded.ai_lines,
             human_lines = excluded.human_lines,
             unknown_lines = excluded.unknown_lines,
             attribution_source = excluded.attribution_source",
    )
    .bind(&commit.repo_id)
    .bind(&commit.sha)
    .bind(&commit.author_member_id)
    .bind(commit.committed_at)
    .bind(ai_lines)
    .bind(human_lines)
    .bind(unknown_lines)
    .bind(&commit.attribution_source)
    .execute(exec)
    .await?;
    Ok(())
}

async fn record_signal_on<'e, E: SqliteExecutor<'e>>(
    exec: E,
    signal: &SignalRecord,
) -> Result<bool, StoreError> {
    let res = sqlx::query(
        "INSERT OR IGNORE INTO signals
            (id, member_id, module_id, kind, quality, occurred_at, source_ref, evidence_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&signal.id)
    .bind(&signal.member_id)
    .bind(&signal.module_id)
    .bind(signal.kind.as_str())
    .bind(signal.quality)
    .bind(signal.occurred_at)
    .bind(&signal.source_ref)
    .bind(&signal.evidence_json)
    .execute(exec)
    .await?;
    Ok(res.rows_affected() > 0)
}

async fn upsert_score_on<'e, E: SqliteExecutor<'e>>(
    exec: E,
    score: &ComprehensionScoreRecord,
) -> Result<(), StoreError> {
    let signal_count = i64::from(score.signal_count);
    sqlx::query(
        "INSERT INTO comprehension_scores (member_id, module_id, score, computed_at, signal_count)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(member_id, module_id) DO UPDATE SET
             score = excluded.score,
             computed_at = excluded.computed_at,
             signal_count = excluded.signal_count",
    )
    .bind(&score.member_id)
    .bind(&score.module_id)
    .bind(score.score)
    .bind(score.computed_at)
    .bind(signal_count)
    .execute(exec)
    .await?;
    Ok(())
}
