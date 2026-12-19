//! Integration tests for append-only `audit_log` persistence and target filtering.

use fogline_store::{AuditLogRecord, SqliteStore};

#[tokio::test]
async fn audit_log_round_trips_filters_by_target_and_ignores_duplicates() {
    let store = SqliteStore::open_in_memory().await.expect("open in-memory store");

    let first = AuditLogRecord {
        id: "audit-1".to_string(),
        actor_id: "dana".to_string(),
        action: "gate_bypass".to_string(),
        target: "acme/api#42".to_string(),
        before_json: Some(r#"{"verdict":"hard_block"}"#.to_string()),
        after_json: Some(r#"{"verdict":"bypassed","reason":"hotfix"}"#.to_string()),
        at: 1_700_000_100,
    };
    let second = AuditLogRecord {
        id: "audit-2".to_string(),
        actor_id: "sam".to_string(),
        action: "gate_bypass_rejected".to_string(),
        target: "acme/api#99".to_string(),
        before_json: Some(r#"{"verdict":"soft_block"}"#.to_string()),
        after_json: Some(r#"{"verdict":"soft_block","rejected":"role"}"#.to_string()),
        at: 1_700_000_200,
    };

    store.record_audit_log(&first).await.expect("record first");
    store.record_audit_log(&second).await.expect("record second");

    // Replaying the same ID is a no-op and never overwrites the original immutable entry.
    let mut tampered = first.clone();
    tampered.actor_id = "mallory".to_string();
    store.record_audit_log(&tampered).await.expect("replay ignored");

    assert_eq!(store.count_rows("audit_log").await.expect("count"), 2);

    let all = store.list_audit_logs(None).await.expect("list all");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0], first);
    assert_eq!(all[1], second);

    let pr42 = store.list_audit_logs(Some("acme/api#42")).await.expect("filter target");
    assert_eq!(pr42, vec![first]);

    let missing = store.list_audit_logs(Some("acme/api#404")).await.expect("filter missing");
    assert_eq!(missing, Vec::<AuditLogRecord>::new());
}
