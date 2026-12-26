//! AES-256-GCM encryption of self-check answers in the `SQLite` file. Who may read them is checked
//! by the privacy suite.

use fogline_store::{
    MemberConsent, MemberRecord, MemberRole, NewSelfCheck, OrgEncryptionKey, RepoRecord,
    SelfCheckSubmission, SqliteStore, StoreError, decrypt_at_rest, encrypt_at_rest,
};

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
    assert_eq!(store.count_rows("self_checks").await.expect("count"), 1);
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
