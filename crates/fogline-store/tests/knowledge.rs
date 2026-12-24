//! Encryption at rest and visibility matrix tests for `knowledge` (`P3-06`).

use std::collections::BTreeSet;

use fogline_core::VisibilityLevel;
use fogline_store::{
    CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole, ModuleRecord,
    NewKnowledgeEntry, OrgEncryptionKey, RepoRecord, SqliteStore, ViewerContext, decrypt_at_rest,
};

const LEVELS: [VisibilityLevel; 4] = [
    VisibilityLevel::Private,
    VisibilityLevel::Lead,
    VisibilityLevel::Team,
    VisibilityLevel::Public,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Who {
    Owner,
    Teammate,
    OwnLead,
    OtherLead,
    OtherMember,
    Admin,
}

const EVERYONE: [Who; 6] =
    [Who::Owner, Who::Teammate, Who::OwnLead, Who::OtherLead, Who::OtherMember, Who::Admin];

fn viewer(who: Who) -> ViewerContext {
    let team_a = BTreeSet::from(["tara".to_string(), "tom".to_string(), "lena".to_string()]);
    let team_b = BTreeSet::from(["lars".to_string(), "otto".to_string()]);
    let (id, role, team) = match who {
        Who::Owner => ("tara", MemberRole::Member, team_a),
        Who::Teammate => ("tom", MemberRole::Member, team_a),
        Who::OwnLead => ("lena", MemberRole::Lead, team_a),
        Who::OtherLead => ("lars", MemberRole::Lead, team_b),
        Who::OtherMember => ("otto", MemberRole::Member, team_b),
        Who::Admin => ("ada", MemberRole::Admin, BTreeSet::new()),
    };
    ViewerContext { member_id: id.to_string(), role, team_member_ids: team }
}

fn audience(level: VisibilityLevel) -> BTreeSet<Who> {
    let list: &[Who] = match level {
        VisibilityLevel::Private => &[Who::Owner],
        VisibilityLevel::Lead => &[Who::Owner, Who::OwnLead, Who::Admin],
        VisibilityLevel::Team => &[Who::Owner, Who::Teammate, Who::OwnLead, Who::Admin],
        VisibilityLevel::Public => &EVERYONE,
    };
    list.iter().copied().collect()
}

async fn seed_store(consent: VisibilityLevel) -> (SqliteStore, String, String, OrgEncryptionKey) {
    let store = SqliteStore::open_in_memory().await.expect("open db");
    let key = OrgEncryptionKey::from_secret("knowledge-test-secret-key").expect("key");
    let repo_id = store
        .upsert_repo(&RepoRecord {
            id: "repo:acme".to_string(),
            root_path: "/repos/acme".to_string(),
            name: "acme".to_string(),
            default_branch: "main".to_string(),
            deployment_mode: "ci_only".to_string(),
        })
        .await
        .expect("upsert repo");
    let mod_id = store
        .upsert_module(&ModuleRecord {
            id: "mod:pay".to_string(),
            repo_id: repo_id.clone(),
            root_path: "src/payments".to_string(),
            name: "payments".to_string(),
            language: "rust".to_string(),
            criticality: 0.8,
            criticality_inputs_json: "{}".to_string(),
            line_count: 420,
            fan_in: 3,
        })
        .await
        .expect("upsert module");
    for (id, name, role, c) in [
        ("tara", "Tara Secret", MemberRole::Member, consent),
        ("tom", "Tom", MemberRole::Member, VisibilityLevel::Private),
    ] {
        store
            .upsert_member(&MemberRecord {
                id: id.to_string(),
                display_name: name.to_string(),
                role,
                email: format!("{id}@example.com"),
                identities_json: "{}".to_string(),
                consent: MemberConsent { max_visibility: c, leaderboards_opt_in: false },
                timezone: "UTC".to_string(),
                working_week_json: "[]".to_string(),
            })
            .await
            .expect("upsert member");
    }
    (store, repo_id, mod_id, key)
}

#[tokio::test]
async fn knowledge_is_encrypted_at_rest_and_idempotent() {
    let (store, repo_id, mod_id, key) = seed_store(VisibilityLevel::Team).await;
    let entry = NewKnowledgeEntry {
        id: "k:1".to_string(),
        repo_id: repo_id.clone(),
        module_id: mod_id.clone(),
        member_id: "tara".to_string(),
        kind: "decision".to_string(),
        text: "Refund idempotency keys expire after 72 hours.".to_string(),
        visibility: VisibilityLevel::Team,
        created_at: 1_765_000_000,
    };
    store.record_knowledge(&entry, &key).await.expect("record knowledge");
    store.record_knowledge(&entry, &key).await.expect("idempotent replay");
    assert_eq!(store.count_rows("knowledge").await.expect("count"), 1);

    let wrong_key = OrgEncryptionKey::from_secret("different-secret-key").expect("wrong key");
    let err = store
        .search_visible_knowledge(
            &viewer(Who::Owner),
            &repo_id,
            "",
            None,
            VisibilityLevel::Private,
            &wrong_key,
        )
        .await
        .expect_err("wrong key must fail decryption");
    assert!(err.to_string().contains("encryption"), "unexpected error: {err}");

    let found = store
        .search_visible_knowledge(
            &viewer(Who::Owner),
            &repo_id,
            "idempotency",
            Some("src/payments/refund.rs"),
            VisibilityLevel::Private,
            &key,
        )
        .await
        .expect("owner search");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].text, entry.text);

    // Ensure raw envelope cannot be decrypted under a mismatched AAD.
    let bad =
        decrypt_at_rest(&key, "knowledge:k:1:other", "v1:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA");
    assert!(bad.is_err());
}

#[tokio::test]
async fn knowledge_visibility_intersection_matrix() {
    for consent in LEVELS {
        let (store, repo_id, mod_id, key) = seed_store(consent).await;
        for entry_vis in LEVELS {
            let entry_id = format!("k:{entry_vis:?}");
            store
                .record_knowledge(
                    &NewKnowledgeEntry {
                        id: entry_id.clone(),
                        repo_id: repo_id.clone(),
                        module_id: mod_id.clone(),
                        member_id: "tara".to_string(),
                        kind: "explain_back".to_string(),
                        text: format!("secret-token-{entry_vis:?}"),
                        visibility: entry_vis,
                        created_at: 1_765_000_000,
                    },
                    &key,
                )
                .await
                .expect("record knowledge");

            for policy_vis in LEVELS {
                let mut seen = BTreeSet::new();
                for who in EVERYONE {
                    let hits = store
                        .search_visible_knowledge(
                            &viewer(who),
                            &repo_id,
                            &format!("secret-token-{entry_vis:?}"),
                            None,
                            policy_vis,
                            &key,
                        )
                        .await
                        .expect("search");
                    if hits.iter().any(|h| h.id == entry_id) {
                        seen.insert(who);
                    }
                }

                let expected = if entry_vis == VisibilityLevel::Private
                    || policy_vis == VisibilityLevel::Private
                    || consent == VisibilityLevel::Private
                {
                    audience(VisibilityLevel::Private)
                } else {
                    let entry_aud = audience(entry_vis);
                    let policy_aud = audience(policy_vis);
                    let consent_aud = audience(consent);
                    entry_aud
                        .intersection(&policy_aud)
                        .copied()
                        .filter(|who| consent_aud.contains(who))
                        .collect()
                };

                assert_eq!(
                    seen, expected,
                    "consent={consent:?} entry={entry_vis:?} policy={policy_vis:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn aggregate_stats_and_display_names_respect_privacy() {
    let (store, repo_id, mod_id, _key) = seed_store(VisibilityLevel::Private).await;
    store
        .upsert_commit(&CommitRecord {
            repo_id: repo_id.clone(),
            sha: "a".repeat(40),
            author_member_id: Some("tara".to_string()),
            committed_at: 1_765_000_000,
            ai_lines: 60,
            human_lines: 40,
            unknown_lines: 0,
            attribution_source: "git_ai".to_string(),
        })
        .await
        .expect("upsert commit");
    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: "tara".to_string(),
            module_id: mod_id.clone(),
            score: 0.82,
            computed_at: 1_765_000_000,
            signal_count: 5,
        })
        .await
        .expect("upsert score");

    let modules = store.list_repo_modules(&repo_id).await.expect("list modules");
    assert_eq!(modules.len(), 1);

    let stats = store.list_module_aggregate_stats(&repo_id, 0.6).await.expect("agg stats");
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].expert_count, 1);
    assert!((stats[0].best_score - 0.82).abs() < 1e-9);
    assert!((stats[0].ai_share - 0.6).abs() < 1e-9);

    let ids = vec!["tara".to_string()];
    let admin_names = store
        .visible_member_display_names(&viewer(Who::Admin), &ids, VisibilityLevel::Public)
        .await
        .expect("admin names");
    assert!(admin_names.is_empty(), "private consent hides display name even from admin");

    let self_names = store
        .visible_member_display_names(&viewer(Who::Owner), &ids, VisibilityLevel::Private)
        .await
        .expect("self names");
    assert_eq!(self_names.get("tara").map(String::as_str), Some("Tara Secret"));
}
