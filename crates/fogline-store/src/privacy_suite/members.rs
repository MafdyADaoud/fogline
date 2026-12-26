//! What a member's role and consent allow, and that nothing but the member changes their consent.

use std::collections::BTreeSet;

use fogline_core::{SignalKind, VisibilityLevel};

use crate::{
    CONSENT_AUDIT_TARGET, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole,
    ModuleRecord, RepoRecord, ScoreScope, SignalRecord, Store, ViewerContext,
};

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

async fn seed_scan(store: &impl Store) -> (String, String, String, String) {
    let repo_id = store
        .upsert_repo(&RepoRecord {
            id: "repo-1".to_string(),
            root_path: "/repos/acme".to_string(),
            name: "acme".to_string(),
            default_branch: "main".to_string(),
            deployment_mode: "ci_only".to_string(),
        })
        .await
        .expect("upsert repo");

    let alice_id = store
        .upsert_member(&sample_member(
            "alice-1",
            "alice@example.com",
            MemberRole::Lead,
            MemberConsent::default(),
        ))
        .await
        .expect("upsert alice");

    let bob_id = store
        .upsert_member(&sample_member(
            "bob-1",
            "bob@example.com",
            MemberRole::Member,
            MemberConsent { max_visibility: VisibilityLevel::Lead, leaderboards_opt_in: false },
        ))
        .await
        .expect("upsert bob");

    let mod_id = store
        .upsert_module(&ModuleRecord {
            id: "mod-1".to_string(),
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

    let inserted = store
        .record_signal(&SignalRecord {
            id: "sig-1".to_string(),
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

    assert!(inserted, "a new signal is stored");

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

/// Scores are private by default, and consent decides who else sees them.
pub async fn visible_scores_enforces_private_by_default_and_consent<S: Store>(
    open: impl AsyncFn() -> S,
) {
    let store = open().await;
    let (repo_id, alice_id, bob_id, mod_id) = seed_scan(&store).await;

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

/// A lead never sees another team, and an admin still needs consent.
pub async fn leads_only_see_their_own_team_and_admins_still_need_consent<S: Store>(
    open: impl AsyncFn() -> S,
) {
    let store = open().await;
    let (repo_id, alice_id, bob_id, mod_id) = seed_scan(&store).await;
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

/// Writing a known member again keeps their consent and role.
pub async fn rescans_never_reset_consent_or_role<S: Store>(open: impl AsyncFn() -> S) {
    let store = open().await;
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

/// A member's own signals never include anyone else's.
pub async fn own_signals_never_return_another_members_rows<S: Store>(open: impl AsyncFn() -> S) {
    let store = open().await;
    let (repo_id, alice_id, bob_id, mod_id) = seed_scan(&store).await;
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
}

/// A member's own change applies to the next read, and is recorded once.
pub async fn a_consent_change_applies_at_once_and_is_audited<S: Store>(open: impl AsyncFn() -> S) {
    let store = open().await;
    let (repo_id, _, bob_id, _) = seed_scan(&store).await;
    let admin = ViewerContext {
        member_id: "erin".to_string(),
        role: MemberRole::Admin,
        team_member_ids: BTreeSet::new(),
    };
    let scope = ScoreScope::Repo(repo_id);
    let seen = store.visible_scores(&admin, &scope, VisibilityLevel::Lead).await.expect("before");
    assert!(seen.iter().any(|s| s.member_id == bob_id));

    for _ in 0..2 {
        store
            .change_own_visibility_consent(&bob_id, VisibilityLevel::Private, 1_765_000_600)
            .await
            .expect("bob withdraws");
    }
    let seen = store.visible_scores(&admin, &scope, VisibilityLevel::Lead).await.expect("after");
    assert!(!seen.iter().any(|s| s.member_id == bob_id));

    let log = store.list_audit_logs(Some(CONSENT_AUDIT_TARGET)).await.expect("audit log");
    assert_eq!(log.len(), 1, "setting the same level again changes nothing");
    assert_eq!(log[0].actor_id, bob_id);
}
