//! Team figures (`team_module_health`): only consenting members are counted (#82).

use std::collections::BTreeSet;

use crate::{
    ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole, ModuleRecord, RepoRecord,
    SignalRecord, Store, TeamModuleHealthRow, ViewerContext,
};
use fogline_core::{Preset, SignalKind, VisibilityLevel, resolve_policy};

const NOW: i64 = 1_765_000_000;
const DAY: i64 = 86_400;

/// One module that `tara` understood 35 days ago and still understands now.
async fn store_with_tara<S: Store>(open: &impl AsyncFn() -> S, consent: VisibilityLevel) -> S {
    let store = open().await;
    store
        .upsert_repo(&RepoRecord {
            id: "repo".to_string(),
            root_path: "/repos/acme".to_string(),
            name: "acme".to_string(),
            default_branch: "main".to_string(),
            deployment_mode: "ci_only".to_string(),
        })
        .await
        .expect("repo");
    store
        .upsert_module(&ModuleRecord {
            id: "mod".to_string(),
            repo_id: "repo".to_string(),
            root_path: "src/payments".to_string(),
            name: "payments".to_string(),
            language: "rust".to_string(),
            criticality: 0.9,
            criticality_inputs_json: "{}".to_string(),
            line_count: 500,
            fan_in: 0,
        })
        .await
        .expect("module");
    store
        .upsert_member(&MemberRecord {
            id: "tara".to_string(),
            display_name: "tara".to_string(),
            role: MemberRole::Member,
            email: "tara@example.com".to_string(),
            identities_json: "{}".to_string(),
            consent: MemberConsent { max_visibility: consent, leaderboards_opt_in: false },
            timezone: "UTC".to_string(),
            working_week_json: "[]".to_string(),
        })
        .await
        .expect("tara");
    for i in 0..3 {
        store
            .record_signal(&SignalRecord {
                id: format!("sig:{i}"),
                member_id: "tara".to_string(),
                module_id: "mod".to_string(),
                kind: SignalKind::AuthoredHuman,
                quality: Some(1.0),
                occurred_at: NOW - 35 * DAY + i * 60,
                source_ref: format!("git:repo:{i}:src/payments"),
                evidence_json: "{}".to_string(),
            })
            .await
            .expect("signal");
    }
    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: "tara".to_string(),
            module_id: "mod".to_string(),
            score: 0.9,
            computed_at: NOW,
            signal_count: 3,
        })
        .await
        .expect("score");
    store
}

fn viewer(id: &str, role: MemberRole, team: &[&str]) -> ViewerContext {
    ViewerContext {
        member_id: id.to_string(),
        role,
        team_member_ids: team.iter().map(ToString::to_string).collect::<BTreeSet<_>>(),
    }
}

async fn health(store: &impl Store, viewer: &ViewerContext) -> TeamModuleHealthRow {
    let policy = resolve_policy(Preset::Balanced, &[], None).expect("policy");
    let mut rows = store
        .team_module_health(viewer, "repo", &policy.policy.scoring, NOW - 30 * DAY)
        .await
        .expect("team health");
    assert_eq!(rows.len(), 1);
    rows.remove(0)
}

/// A member counts only with `lead` consent or wider, and only for their own lead and admins.
pub async fn a_member_is_counted_only_from_lead_consent_upwards<S: Store>(
    open: impl AsyncFn() -> S,
) {
    for (consent, counted) in [
        (VisibilityLevel::Private, 0),
        (VisibilityLevel::Lead, 1),
        (VisibilityLevel::Team, 1),
        (VisibilityLevel::Public, 1),
    ] {
        let store = store_with_tara(&open, consent).await;
        for v in [
            viewer("lena", MemberRole::Lead, &["tara", "lena"]),
            viewer("ada", MemberRole::Admin, &[]),
        ] {
            let row = health(&store, &v).await;
            let got = (row.current_experts, row.previous_experts);
            assert_eq!(got, (counted, counted), "{consent:?} seen by {:?}", v.role);
        }
        // Consent never widens a lead's scope to another team.
        let row = health(&store, &viewer("lars", MemberRole::Lead, &["lars"])).await;
        assert_eq!((row.current_experts, row.previous_experts), (0, 0), "{consent:?}");
    }
}

/// The viewer needs consent to be counted too.
pub async fn a_lead_who_has_not_consented_is_not_counted_even_for_themselves<S: Store>(
    open: impl AsyncFn() -> S,
) {
    let store = store_with_tara(&open, VisibilityLevel::Private).await;
    let row = health(&store, &viewer("tara", MemberRole::Lead, &["tara"])).await;
    assert_eq!((row.current_experts, row.previous_experts), (0, 0));
}

/// Withdrawing consent removes a member from past figures as well.
pub async fn withdrawing_consent_does_not_look_like_a_lost_expert<S: Store>(
    open: impl AsyncFn() -> S,
) {
    let store = store_with_tara(&open, VisibilityLevel::Team).await;
    let ada = viewer("ada", MemberRole::Admin, &[]);
    assert_eq!(health(&store, &ada).await.previous_experts, 1);
    store.set_member_consent("tara", MemberConsent::default()).await.expect("withdraw");
    let row = health(&store, &ada).await;
    assert_eq!((row.current_experts, row.previous_experts), (0, 0));
}

/// Ordinary members get an error, not an empty answer.
pub async fn ordinary_members_cannot_read_team_figures<S: Store>(open: impl AsyncFn() -> S) {
    let store = store_with_tara(&open, VisibilityLevel::Public).await;
    let policy = resolve_policy(Preset::Balanced, &[], None).expect("policy");
    let tom = viewer("tom", MemberRole::Member, &["tara", "tom"]);
    let refused =
        store.team_module_health(&tom, "repo", &policy.policy.scoring, NOW - 30 * DAY).await;
    assert!(refused.is_err());
}
