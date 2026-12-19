//! Integration and privacy tests for `self_checks` persistence and AES-256-GCM encryption.

use std::collections::BTreeSet;

use fogline_core::VisibilityLevel;
use fogline_store::{
    MemberConsent, MemberRecord, MemberRole, NewSelfCheck, OrgEncryptionKey, RepoRecord,
    SelfCheckStatus, SelfCheckSubmission, SqliteStore, StoreError, ViewerContext, decrypt_at_rest,
    encrypt_at_rest,
};

async fn seed_store() -> SqliteStore {
    let store = SqliteStore::open_in_memory().await.expect("open in-memory store");
    store
        .upsert_repo(&RepoRecord {
            id: "repo-1".into(),
            root_path: "/tmp/acme".into(),
            name: "acme".into(),
            default_branch: "main".into(),
            deployment_mode: "ci_only".into(),
        })
        .await
        .expect("repo");

    for (id, role, max_vis) in [
        ("alice", MemberRole::Member, VisibilityLevel::Public),
        ("bob", MemberRole::Member, VisibilityLevel::Private),
        ("carol", MemberRole::Lead, VisibilityLevel::Private),
        ("dana", MemberRole::Admin, VisibilityLevel::Private),
    ] {
        store
            .upsert_member(&MemberRecord {
                id: id.into(),
                display_name: id.into(),
                role,
                email: format!("{id}@example.com"),
                identities_json: "{}".into(),
                consent: MemberConsent { max_visibility: max_vis, leaderboards_opt_in: false },
                timezone: "UTC".into(),
                working_week_json: "[]".into(),
            })
            .await
            .expect("member");
    }
    store
}

#[test]
fn encryption_at_rest_rejects_wrong_key_and_tampered_aad() {
    let key = OrgEncryptionKey::from_secret("super-secret-org-key").expect("key");
    let other_key = OrgEncryptionKey::from_secret("different-org-key").expect("other key");
    let secret_answer = "The pending order stays pending until the webhook retries.";
    let ct = encrypt_at_rest(&key, "sc_1:alice", secret_answer).expect("encrypt");

    assert!(ct.starts_with("v1:"));
    assert!(!ct.contains(secret_answer));
    assert!(!format!("{key:?}").contains("super-secret"));

    let pt = decrypt_at_rest(&key, "sc_1:alice", &ct).expect("decrypt");
    assert_eq!(pt, secret_answer);

    assert!(matches!(decrypt_at_rest(&other_key, "sc_1:alice", &ct), Err(StoreError::Crypto(_))));
    assert!(matches!(decrypt_at_rest(&key, "sc_1:bob", &ct), Err(StoreError::Crypto(_))));
    assert!(matches!(decrypt_at_rest(&key, "sc_2:alice", &ct), Err(StoreError::Crypto(_))));
}

#[tokio::test]
async fn self_check_answers_are_owner_only_even_with_public_consent_and_one_time() {
    let store = seed_store().await;
    let key = OrgEncryptionKey::from_secret("test-key-material").expect("key");

    store
        .create_self_check(&NewSelfCheck {
            id: "sc_1".into(),
            repo_id: "repo-1".into(),
            pr_or_session_ref: "pr:42".into(),
            member_id: "alice".into(),
            module_ids: vec!["mod-pay".into()],
            questions_json: r#"[{"prompt":"Why?"}]"#.into(),
            token_nonce_hash: "a".repeat(64),
            token_expires_at: 2_000,
            created_at: 1_000,
        })
        .await
        .expect("create self_check");
    assert_eq!(store.count_rows("self_checks").await.expect("count"), 1);

    // Wrong nonce hash or expired timestamp must return None.
    assert!(
        store
            .load_pending_self_check("sc_1", &"b".repeat(64), 1_500)
            .await
            .expect("load")
            .is_none()
    );
    assert!(
        store
            .load_pending_self_check("sc_1", &"a".repeat(64), 2_001)
            .await
            .expect("load")
            .is_none()
    );
    assert!(
        store
            .load_pending_self_check("sc_1", &"a".repeat(64), 1_500)
            .await
            .expect("load")
            .is_some()
    );

    let sub = SelfCheckSubmission {
        self_check_id: "sc_1".into(),
        expected_nonce_hash: "a".repeat(64),
        answers_json: r#"["Secret private answer from Alice"]"#.into(),
        feedback_json: r#"[{"feedback":"Good reasoning"}]"#.into(),
        grade: 0.85,
        seconds_spent: 95,
        completed_at: 1_600,
    };
    assert!(store.complete_self_check(&sub, &key).await.expect("complete first"));
    // One-time token is now burned; replay fails and pending loader returns None.
    assert!(!store.complete_self_check(&sub, &key).await.expect("complete replay"));
    assert!(
        store
            .load_pending_self_check("sc_1", &"a".repeat(64), 1_700)
            .await
            .expect("load after")
            .is_none()
    );

    // Owner sees decrypted result.
    let alice_viewer = ViewerContext {
        member_id: "alice".into(),
        role: MemberRole::Member,
        team_member_ids: BTreeSet::from(["alice".into(), "bob".into()]),
    };
    let own = store
        .get_self_check_private(&alice_viewer, "sc_1", &key)
        .await
        .expect("alice read")
        .expect("alice owns record");
    assert_eq!(own.status, SelfCheckStatus::Completed);
    assert_eq!(own.answers_json.as_deref(), Some(r#"["Secret private answer from Alice"]"#));
    assert_eq!(own.grade, Some(0.85));

    // Even with Alice's `VisibilityLevel::Public` consent, nobody else can ever read her answers.
    let team = BTreeSet::from(["alice".into(), "bob".into(), "carol".into(), "dana".into()]);
    for (id, role) in
        [("bob", MemberRole::Member), ("carol", MemberRole::Lead), ("dana", MemberRole::Admin)]
    {
        let viewer = ViewerContext { member_id: id.into(), role, team_member_ids: team.clone() };
        let denied =
            store.get_self_check_private(&viewer, "sc_1", &key).await.expect("other read query");
        assert!(denied.is_none(), "{id} ({role:?}) must never read Alice's self-check");
    }

    // Wrong key fails decryption even for the owner.
    let wrong_key = OrgEncryptionKey::from_secret("wrong-key").expect("wrong key");
    assert!(matches!(
        store.get_self_check_private(&alice_viewer, "sc_1", &wrong_key).await,
        Err(StoreError::Crypto(_))
    ));

    // Non-sensitive status contains only id, status, completed_at.
    let status =
        store.get_self_check_status("sc_1").await.expect("status query").expect("status present");
    assert_eq!(status.status, SelfCheckStatus::Completed);
    assert_eq!(status.completed_at, Some(1_600));
}

#[tokio::test]
async fn on_disk_sqlite_file_never_contains_plaintext_answers_or_feedback() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("fogline-enc-check-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("fogline.db");

    let secret_answer = "Secret private answer from Alice";
    let secret_feedback = "Good reasoning";
    let key = OrgEncryptionKey::from_secret("disk-encryption-test-key").expect("key");

    let store = SqliteStore::open_path(&db_path).await.expect("open path");
    store
        .upsert_repo(&RepoRecord {
            id: "repo-1".into(),
            root_path: "/tmp/disk".into(),
            name: "disk".into(),
            default_branch: "main".into(),
            deployment_mode: "ci_only".into(),
        })
        .await
        .expect("repo");
    store
        .upsert_member(&MemberRecord {
            id: "alice".into(),
            display_name: "Alice".into(),
            role: MemberRole::Member,
            email: "alice@example.com".into(),
            identities_json: "{}".into(),
            consent: MemberConsent::default(),
            timezone: "UTC".into(),
            working_week_json: "[]".into(),
        })
        .await
        .expect("member");
    store
        .create_self_check(&NewSelfCheck {
            id: "sc_disk".into(),
            repo_id: "repo-1".into(),
            pr_or_session_ref: "pr:77".into(),
            member_id: "alice".into(),
            module_ids: vec![],
            questions_json: r#"[{"prompt":"Why?"}]"#.into(),
            token_nonce_hash: "c".repeat(64),
            token_expires_at: 2_000,
            created_at: 1_000,
        })
        .await
        .expect("create");
    let ok = store
        .complete_self_check(
            &SelfCheckSubmission {
                self_check_id: "sc_disk".into(),
                expected_nonce_hash: "c".repeat(64),
                answers_json: format!(r#"["{secret_answer}"]"#),
                feedback_json: format!(r#"[{{"feedback":"{secret_feedback}"}}]"#),
                grade: 0.9,
                seconds_spent: 42,
                completed_at: 1_200,
            },
            &key,
        )
        .await
        .expect("complete");
    assert!(ok);
    drop(store);

    let mut raw_bytes = Vec::new();
    for name in ["fogline.db", "fogline.db-wal"] {
        let p = dir.join(name);
        if p.exists() {
            raw_bytes.extend_from_slice(&std::fs::read(&p).expect("read db file"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);

    for needle in [secret_answer, secret_feedback] {
        assert!(
            !raw_bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "plaintext `{needle}` leaked into SQLite file on disk"
        );
    }
}

#[tokio::test]
async fn completed_self_check_only_counts_for_its_own_repository() {
    let store = seed_store().await;
    store
        .upsert_repo(&RepoRecord {
            id: "repo-2".into(),
            root_path: "/tmp/other".into(),
            name: "other".into(),
            default_branch: "main".into(),
            deployment_mode: "ci_only".into(),
        })
        .await
        .expect("second repo");
    let key = OrgEncryptionKey::from_secret("test-key-material").expect("key");
    store
        .create_self_check(&NewSelfCheck {
            id: "sc_9".into(),
            repo_id: "repo-1".into(),
            pr_or_session_ref: "pr:5".into(),
            member_id: "alice".into(),
            module_ids: vec![],
            questions_json: "[]".into(),
            token_nonce_hash: "c".repeat(64),
            token_expires_at: 2_000,
            created_at: 1_000,
        })
        .await
        .expect("create");
    assert!(!store.has_completed_self_check("/tmp/acme", "pr:5").await.expect("pending"));
    let sub = SelfCheckSubmission {
        self_check_id: "sc_9".into(),
        expected_nonce_hash: "c".repeat(64),
        answers_json: "[]".into(),
        feedback_json: "[]".into(),
        grade: 0.9,
        seconds_spent: 10,
        completed_at: 1_100,
    };
    assert!(store.complete_self_check(&sub, &key).await.expect("complete"));

    assert!(store.has_completed_self_check("/tmp/acme", "pr:5").await.expect("same repo"));
    assert!(!store.has_completed_self_check("/tmp/other", "pr:5").await.expect("other repo"));
    assert!(!store.has_completed_self_check("/tmp/acme", "pr:6").await.expect("other PR"));
}
