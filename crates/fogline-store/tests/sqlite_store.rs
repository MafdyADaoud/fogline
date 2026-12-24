//! Integration tests for `fogline-store` `SQLite` migrations, scan idempotency, and privacy rules.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use fogline_core::{SignalKind, VisibilityLevel};
use fogline_store::{
    CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole,
    ModuleChurnRecord, ModuleRecord, RepoRecord, ScoreScope, SignalRecord, SqliteStore,
    ViewerContext,
};

struct TempDbPath {
    path: PathBuf,
}

impl TempDbPath {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir()
            .join(format!("fogline-store-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp db dir");
        Self { path: dir.join("fogline.db") }
    }
}

impl Drop for TempDbPath {
    fn drop(&mut self) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }
}

fn sample_member(id: &str, email: &str, role: MemberRole, consent: MemberConsent) -> MemberRecord {
    MemberRecord {
        id: id.to_string(),
        display_name: id.to_string(),
        role,
        email: email.to_string(),
        identities_json: "{}".to_string(),
        consent,
        timezone: "UTC".to_string(),
        working_week_json: "[\"mon\",\"tue\",\"wed\",\"thu\",\"fri\"]".to_string(),
    }
}

async fn seed_scan(store: &SqliteStore, pass: usize) -> (String, String, String, String) {
    let repo_id = store
        .upsert_repo(&RepoRecord {
            id: format!("repo-{pass}"),
            root_path: "/repos/acme".to_string(),
            name: "acme".to_string(),
            default_branch: "main".to_string(),
            deployment_mode: "ci_only".to_string(),
        })
        .await
        .expect("upsert repo");

    let alice_id = store
        .upsert_member(&sample_member(
            &format!("alice-{pass}"),
            "alice@example.com",
            MemberRole::Lead,
            MemberConsent::default(),
        ))
        .await
        .expect("upsert alice");

    let bob_id = store
        .upsert_member(&sample_member(
            &format!("bob-{pass}"),
            "bob@example.com",
            MemberRole::Member,
            MemberConsent { max_visibility: VisibilityLevel::Lead, leaderboards_opt_in: false },
        ))
        .await
        .expect("upsert bob");

    let mod_id = store
        .upsert_module(&ModuleRecord {
            id: format!("mod-{pass}"),
            repo_id: repo_id.clone(),
            root_path: "src/payments".to_string(),
            name: "payments".to_string(),
            language: "rust".to_string(),
            criticality: 0.85,
            criticality_inputs_json: "{\"churn\":0.8,\"incidents\":0.5,\"fanin\":1}".to_string(),
            line_count: 120,
            fan_in: 1,
        })
        .await
        .expect("upsert module");

    store
        .upsert_commit(&CommitRecord {
            repo_id: repo_id.clone(),
            sha: "abc1234".to_string(),
            author_member_id: Some(alice_id.clone()),
            committed_at: 1_765_000_000,
            ai_lines: 0,
            human_lines: 20,
            unknown_lines: 0,
            attribution_source: "git_ai".to_string(),
        })
        .await
        .expect("upsert commit");

    let inserted = store
        .record_signal(&SignalRecord {
            id: format!("sig-{pass}"),
            member_id: alice_id.clone(),
            module_id: mod_id.clone(),
            kind: SignalKind::AuthoredHuman,
            quality: Some(1.0),
            occurred_at: 1_765_000_000,
            source_ref: "git:acme:abc1234:src/payments".to_string(),
            evidence_json: "{\"lines\":20}".to_string(),
        })
        .await
        .expect("record signal");

    if pass == 1 {
        assert!(inserted, "first scan should insert signal");
    } else {
        assert!(!inserted, "re-running scan must ignore duplicate source_ref");
    }

    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: alice_id.clone(),
            module_id: mod_id.clone(),
            score: 0.72,
            computed_at: 1_765_000_100,
            signal_count: 1,
        })
        .await
        .expect("upsert alice score");

    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: bob_id.clone(),
            module_id: mod_id.clone(),
            score: 0.65,
            computed_at: 1_765_000_100,
            signal_count: 1,
        })
        .await
        .expect("upsert bob score");

    (repo_id, alice_id, bob_id, mod_id)
}

#[tokio::test]
async fn rerunning_scan_is_idempotent_across_reopens() {
    let temp_db = TempDbPath::new("idempotent");
    let store1 = SqliteStore::open_path(&temp_db.path).await.expect("open db pass 1");
    let (repo1, alice1, bob1, mod1) = seed_scan(&store1, 1).await;
    drop(store1);

    let store2 = SqliteStore::open_path(&temp_db.path).await.expect("open db pass 2");
    let (repo2, alice2, bob2, mod2) = seed_scan(&store2, 2).await;

    assert_eq!(repo1, repo2);
    assert_eq!(alice1, alice2);
    assert_eq!(bob1, bob2);
    assert_eq!(mod1, mod2);

    assert_eq!(store2.count_rows("repos").await.expect("count repos"), 1);
    assert_eq!(store2.count_rows("members").await.expect("count members"), 2);
    assert_eq!(store2.count_rows("modules").await.expect("count modules"), 1);
    assert_eq!(store2.count_rows("commits").await.expect("count commits"), 1);
    assert_eq!(store2.count_rows("signals").await.expect("count signals"), 1);
    assert_eq!(store2.count_rows("comprehension_scores").await.expect("count scores"), 2);
}

#[tokio::test]
async fn visible_scores_enforces_private_by_default_and_consent() {
    let store = SqliteStore::open_in_memory().await.expect("open in-memory db");
    let (repo_id, alice_id, bob_id, mod_id) = seed_scan(&store, 1).await;

    let carol_id = store
        .upsert_member(&sample_member(
            "carol",
            "carol@example.com",
            MemberRole::Member,
            MemberConsent::default(),
        ))
        .await
        .expect("upsert carol");

    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: carol_id.clone(),
            module_id: mod_id.clone(),
            score: 0.40,
            computed_at: 1_765_000_100,
            signal_count: 1,
        })
        .await
        .expect("upsert carol score");

    let scope = ScoreScope::Module { repo_id, module_id: mod_id };

    let alice_lead = ViewerContext {
        member_id: alice_id.clone(),
        role: MemberRole::Lead,
        team_member_ids: BTreeSet::from([alice_id.clone(), bob_id.clone(), carol_id.clone()]),
    };

    // 1. Private mode: even a Lead only sees their own score, despite Bob's consent.
    let private_scores = store
        .visible_scores(&alice_lead, &scope, VisibilityLevel::Private)
        .await
        .expect("private query");
    assert_eq!(private_scores.len(), 1);
    assert_eq!(private_scores[0].member_id, alice_id);

    // 2. Team mode (consent always required): Bob consented only to `lead`, which is narrower
    //    than `team` on the ladder, so his lead Alice still sees him. Carol never consented.
    let team_scores =
        store.visible_scores(&alice_lead, &scope, VisibilityLevel::Team).await.expect("team query");
    let team_members: Vec<&str> = team_scores.iter().map(|s| s.member_id.as_str()).collect();
    assert_eq!(team_members, vec![alice_id.as_str(), bob_id.as_str()]);

    // 3. Lead mode: ordinary member Carol sees ONLY self even though Bob consented for leads.
    let carol_member = ViewerContext {
        member_id: carol_id.clone(),
        role: MemberRole::Member,
        team_member_ids: BTreeSet::from([alice_id.clone(), bob_id.clone(), carol_id.clone()]),
    };
    let carol_in_lead_mode = store
        .visible_scores(&carol_member, &scope, VisibilityLevel::Lead)
        .await
        .expect("lead mode as member");
    assert_eq!(carol_in_lead_mode.len(), 1);
    assert_eq!(carol_in_lead_mode[0].member_id, carol_id);

    // 4. Lead mode as Lead Alice: sees self + Bob (consented), NOT Carol (no consent).
    let lead_scores = store
        .visible_scores(&alice_lead, &scope, VisibilityLevel::Lead)
        .await
        .expect("lead query as lead");
    let lead_members: Vec<&str> = lead_scores.iter().map(|s| s.member_id.as_str()).collect();
    assert_eq!(lead_members, vec![alice_id.as_str(), bob_id.as_str()]);

    // 5. Public mode: Bob stopped at `lead`, so an ordinary teammate like Carol sees only herself.
    let public_scores = store
        .visible_scores(&carol_member, &scope, VisibilityLevel::Public)
        .await
        .expect("public query with consent");
    assert_eq!(public_scores.len(), 1);
    assert_eq!(public_scores[0].member_id, carol_id);
}

#[tokio::test]
async fn leads_only_see_their_own_team_and_admins_still_need_consent() {
    let store = SqliteStore::open_in_memory().await.expect("open in-memory db");
    let (repo_id, alice_id, bob_id, mod_id) = seed_scan(&store, 1).await;
    let scope = ScoreScope::Module { repo_id, module_id: mod_id };

    // Dave leads a different team: Bob consented to leads, but Bob is not in Dave's team.
    let dave_other_team_lead = ViewerContext {
        member_id: "dave".to_string(),
        role: MemberRole::Lead,
        team_member_ids: BTreeSet::from(["dave".to_string()]),
    };
    let seen = store
        .visible_scores(&dave_other_team_lead, &scope, VisibilityLevel::Lead)
        .await
        .expect("lead query");
    assert!(seen.is_empty(), "a lead must not see members of other teams");

    // An admin sees across teams, but only members who consented (Bob yes, Alice no).
    let admin = ViewerContext {
        member_id: "erin".to_string(),
        role: MemberRole::Admin,
        team_member_ids: BTreeSet::new(),
    };
    let seen = store.visible_scores(&admin, &scope, VisibilityLevel::Lead).await.expect("admin");
    let ids: Vec<&str> = seen.iter().map(|s| s.member_id.as_str()).collect();
    assert_eq!(ids, vec![bob_id.as_str()], "admin sees consenting members only");
    assert!(!ids.contains(&alice_id.as_str()));
}

#[tokio::test]
async fn rescans_never_reset_consent_or_role() {
    let store = SqliteStore::open_in_memory().await.expect("open in-memory db");
    let id = store
        .upsert_member(&sample_member(
            "fay",
            "fay@example.com",
            MemberRole::Member,
            MemberConsent::default(),
        ))
        .await
        .expect("create fay");
    store
        .set_member_consent(
            &id,
            MemberConsent { max_visibility: VisibilityLevel::Team, leaderboards_opt_in: true },
        )
        .await
        .expect("fay opts in");
    store.set_member_role(&id, MemberRole::Lead).await.expect("admin promotes fay");

    // A later scan re-discovers Fay from git history with default consent and role.
    let again = store
        .upsert_member(&sample_member(
            "fay",
            "fay@example.com",
            MemberRole::Member,
            MemberConsent::default(),
        ))
        .await
        .expect("rescan fay");
    assert_eq!(again, id);

    let member = store.get_member(&id).await.expect("load fay").expect("fay exists");
    assert_eq!(member.consent.max_visibility, VisibilityLevel::Team, "opt-in survives the rescan");
    assert!(member.consent.leaderboards_opt_in);
    assert_eq!(member.role, MemberRole::Lead, "role survives the rescan");
}

async fn table_counts(store: &SqliteStore) -> Vec<u64> {
    let mut counts = Vec::new();
    for table in ["repos", "members", "modules", "commits", "signals", "comprehension_scores"] {
        counts.push(store.count_rows(table).await.expect("count rows"));
    }
    counts
}

#[tokio::test]
async fn a_failed_scan_leaves_the_previous_scan_intact() {
    let db = TempDbPath::new("atomic");
    let store = SqliteStore::open_path(&db.path).await.expect("open db");
    seed_scan(&store, 1).await;
    let before = table_counts(&store).await;

    {
        let mut writer = store.begin_scan().await.expect("begin scan");
        let repo_id = writer
            .upsert_repo(&RepoRecord {
                id: "repo-other".to_string(),
                root_path: "/repos/other".to_string(),
                name: "other".to_string(),
                default_branch: "main".to_string(),
                deployment_mode: "ci_only".to_string(),
            })
            .await
            .expect("upsert repo in batch");
        writer
            .upsert_commit(&CommitRecord {
                repo_id,
                sha: "def5678".to_string(),
                author_member_id: None,
                committed_at: 1_765_000_500,
                ai_lines: 3,
                human_lines: 0,
                unknown_lines: 0,
                attribution_source: "trailer".to_string(),
            })
            .await
            .expect("upsert commit in batch");
        // Injected failure halfway through: the module does not exist, so the
        // foreign key check rejects this signal.
        let failed = writer
            .record_signal(&SignalRecord {
                id: "sig-broken".to_string(),
                member_id: "alice-1".to_string(),
                module_id: "no-such-module".to_string(),
                kind: SignalKind::AuthoredAiAccepted,
                quality: Some(1.0),
                occurred_at: 1_765_000_500,
                source_ref: "git:def5678:src:ai".to_string(),
                evidence_json: "{}".to_string(),
            })
            .await;
        assert!(failed.is_err(), "the injected failure must surface as an error");
        // The writer is dropped here without `commit`, as after a crash.
    }

    assert_eq!(table_counts(&store).await, before, "a failed scan must not leave partial rows");
}

#[tokio::test]
async fn a_committed_scan_writer_is_visible() {
    let db = TempDbPath::new("commit");
    let store = SqliteStore::open_path(&db.path).await.expect("open db");
    let mut writer = store.begin_scan().await.expect("begin scan");
    writer
        .upsert_repo(&RepoRecord {
            id: "repo-a".to_string(),
            root_path: "/repos/a".to_string(),
            name: "a".to_string(),
            default_branch: "main".to_string(),
            deployment_mode: "ci_only".to_string(),
        })
        .await
        .expect("upsert repo");
    writer.commit().await.expect("commit");
    assert_eq!(store.count_rows("repos").await.expect("count"), 1);
}

#[tokio::test]
async fn module_churn_and_recorded_signals_feed_recomputes() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let (repo_id, alice_id, bob_id, mod_id) = seed_scan(&store, 1).await;

    let mut writer = store.begin_scan().await.expect("begin");
    for (sha, author, at, churn) in [
        ("c1", Some(alice_id.clone()), 100, 10_u64),
        ("c2", Some(bob_id.clone()), 200, 7),
        ("c3", None, 300, 5),
        ("c4", Some(alice_id.clone()), 400, 3),
    ] {
        writer
            .upsert_module_churn(&ModuleChurnRecord {
                module_id: mod_id.clone(),
                sha: sha.to_string(),
                author_member_id: author,
                committed_at: at,
                churn,
            })
            .await
            .expect("churn");
    }
    writer.commit().await.expect("commit");

    // Alice's own later commit (c4) never fades her evidence; Bob's and unknown authors' do.
    assert_eq!(store.others_churn_since(&mod_id, &alice_id, 100).await.expect("q"), 12);
    assert_eq!(store.others_churn_since(&mod_id, &alice_id, 200).await.expect("q"), 5);
    assert_eq!(store.others_churn_since(&mod_id, &bob_id, 0).await.expect("q"), 18);
    assert_eq!(store.others_churn_since(&mod_id, &bob_id, 400).await.expect("q"), 0);

    store
        .record_signal(&SignalRecord {
            id: "sig:selfcheck:sc1".to_string(),
            member_id: bob_id.clone(),
            module_id: mod_id.clone(),
            kind: SignalKind::ExplainBack,
            quality: Some(0.8),
            occurred_at: 500,
            source_ref: "selfcheck:sc1:mod-1".to_string(),
            evidence_json: "{}".to_string(),
        })
        .await
        .expect("self-check signal");
    let recorded = store.list_signals_outside_history(&repo_id).await.expect("list");
    assert_eq!(recorded.len(), 1, "history signals (git:) are rebuilt by scans, not read back");
    assert_eq!(recorded[0].kind, SignalKind::ExplainBack);
    assert_eq!(recorded[0].member_id, bob_id);
    assert_eq!(store.list_signals_outside_history("other-repo").await.expect("list").len(), 0);
}

#[tokio::test]
async fn own_signals_never_return_another_members_rows() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let (repo_id, alice_id, bob_id, mod_id) = seed_scan(&store, 1).await;
    store
        .record_signal(&SignalRecord {
            id: "sig:bob".to_string(),
            member_id: bob_id.clone(),
            module_id: mod_id.clone(),
            kind: SignalKind::ExplainBack,
            quality: Some(1.0),
            occurred_at: 1_765_000_500,
            source_ref: "selfcheck:bob:mod".to_string(),
            evidence_json: "{}".to_string(),
        })
        .await
        .expect("bob signal");

    // Even an admin with public consent everywhere sees only their own signals here.
    let alice = ViewerContext {
        member_id: alice_id.clone(),
        role: MemberRole::Admin,
        team_member_ids: BTreeSet::from([bob_id.clone()]),
    };
    let own = store.own_signals(&alice, &repo_id).await.expect("own signals");
    assert_eq!(own.len(), 1);
    assert!(own.iter().all(|s| s.member_id == alice_id));
    assert_eq!(store.own_signals(&alice, "other-repo").await.expect("other repo").len(), 0);

    assert_eq!(store.member_ids_for_email("ALICE@example.com").await.expect("ids"), vec![alice_id]);
    assert_eq!(store.member_ids_for_email("nobody@example.com").await.expect("ids").len(), 0);
}
