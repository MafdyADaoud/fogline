//! The visibility ladder `private < lead < team < public` (issue #51).
//!
//! Every policy level is checked against every member consent level and every viewer role:
//! the member themselves, a teammate, their own lead, a lead and a member of another team,
//! and an org admin. The expected audiences are written out by hand below rather than derived
//! from the code under test.

use std::collections::BTreeSet;

use crate::{
    ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole, ModuleRecord, RepoRecord,
    ScoreScope, Store, ViewerContext,
};
use fogline_core::VisibilityLevel;

const LEVELS: [VisibilityLevel; 4] = [
    VisibilityLevel::Private,
    VisibilityLevel::Lead,
    VisibilityLevel::Team,
    VisibilityLevel::Public,
];

/// Viewers, by who they are relative to the target member `tara` (team A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Who {
    /// `tara` herself.
    Herself,
    /// `tom`, an ordinary member of team A.
    Teammate,
    /// `lena`, team A's lead.
    OwnLead,
    /// `lars`, team B's lead.
    OtherLead,
    /// `otto`, an ordinary member of team B.
    OtherMember,
    /// `ada`, an org admin who belongs to no team.
    Admin,
}

const EVERYONE: [Who; 6] =
    [Who::Herself, Who::Teammate, Who::OwnLead, Who::OtherLead, Who::OtherMember, Who::Admin];

/// Who may see `tara`'s score when the narrower of policy and consent is `level`.
fn audience(level: VisibilityLevel) -> BTreeSet<Who> {
    let who: &[Who] = match level {
        VisibilityLevel::Private => &[Who::Herself],
        VisibilityLevel::Lead => &[Who::Herself, Who::OwnLead, Who::Admin],
        VisibilityLevel::Team => &[Who::Herself, Who::Teammate, Who::OwnLead, Who::Admin],
        VisibilityLevel::Public => &EVERYONE,
    };
    who.iter().copied().collect()
}

fn viewer(who: Who) -> ViewerContext {
    let team_a = BTreeSet::from(["tara".to_string(), "tom".to_string(), "lena".to_string()]);
    let team_b = BTreeSet::from(["lars".to_string(), "otto".to_string()]);
    let (id, role, team) = match who {
        Who::Herself => ("tara", MemberRole::Member, team_a),
        Who::Teammate => ("tom", MemberRole::Member, team_a),
        Who::OwnLead => ("lena", MemberRole::Lead, team_a),
        Who::OtherLead => ("lars", MemberRole::Lead, team_b),
        Who::OtherMember => ("otto", MemberRole::Member, team_b),
        Who::Admin => ("ada", MemberRole::Admin, BTreeSet::new()),
    };
    ViewerContext { member_id: id.to_string(), role, team_member_ids: team }
}

/// A store with one module and one score, owned by `tara`, who consented to `consent`.
async fn store_with_tara<S: Store>(
    open: &impl AsyncFn() -> S,
    consent: VisibilityLevel,
) -> (S, ScoreScope) {
    let store = open().await;
    let repo_id = store
        .upsert_repo(&RepoRecord {
            id: "repo".to_string(),
            root_path: "/repos/acme".to_string(),
            name: "acme".to_string(),
            default_branch: "main".to_string(),
            deployment_mode: "ci_only".to_string(),
        })
        .await
        .expect("upsert repo");
    let module_id = store
        .upsert_module(&ModuleRecord {
            id: "mod".to_string(),
            repo_id: repo_id.clone(),
            root_path: "src/payments".to_string(),
            name: "payments".to_string(),
            language: "rust".to_string(),
            criticality: 0.5,
            criticality_inputs_json: "{}".to_string(),
            line_count: 10,
            fan_in: 0,
        })
        .await
        .expect("upsert module");
    let tara = store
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
        .expect("upsert tara");
    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: tara,
            module_id: module_id.clone(),
            score: 0.7,
            computed_at: 1_765_000_000,
            signal_count: 3,
        })
        .await
        .expect("upsert score");
    (store, ScoreScope::Module { repo_id, module_id })
}

async fn who_sees_tara(
    store: &impl Store,
    scope: &ScoreScope,
    policy: VisibilityLevel,
) -> BTreeSet<Who> {
    let mut seen = BTreeSet::new();
    for who in EVERYONE {
        let scores = store.visible_scores(&viewer(who), scope, policy).await.expect("query");
        if scores.iter().any(|s| s.member_id == "tara") {
            seen.insert(who);
        }
    }
    seen
}

/// Every policy level, consent level and viewer shows exactly the expected audience.
pub async fn every_policy_consent_and_role_combination<S: Store>(open: impl AsyncFn() -> S) {
    for consent in LEVELS {
        let (store, scope) = store_with_tara(&open, consent).await;
        for policy in LEVELS {
            // Written out rather than computed with `min`, which is what the code under test uses.
            let expected = match (policy, consent) {
                (VisibilityLevel::Private, _) | (_, VisibilityLevel::Private) => {
                    audience(VisibilityLevel::Private)
                }
                (VisibilityLevel::Lead, _) | (_, VisibilityLevel::Lead) => {
                    audience(VisibilityLevel::Lead)
                }
                (VisibilityLevel::Team, _) | (_, VisibilityLevel::Team) => {
                    audience(VisibilityLevel::Team)
                }
                (VisibilityLevel::Public, VisibilityLevel::Public) => {
                    audience(VisibilityLevel::Public)
                }
            };
            let seen = who_sees_tara(&store, &scope, policy).await;
            assert_eq!(seen, expected, "policy {policy:?}, consent {consent:?}");
        }
    }
}

/// `lead` consent reaches the own lead and admins only.
pub async fn lead_consent_shows_lead_and_admins_but_not_teammates<S: Store>(
    open: impl AsyncFn() -> S,
) {
    let (store, scope) = store_with_tara(&open, VisibilityLevel::Lead).await;
    let seen = who_sees_tara(&store, &scope, VisibilityLevel::Lead).await;
    assert!(seen.contains(&Who::OwnLead));
    assert!(seen.contains(&Who::Admin));
    assert!(!seen.contains(&Who::Teammate), "teammates need `team` consent");
    assert!(!seen.contains(&Who::OtherLead), "a lead never sees other teams at `lead`");
}

/// `team` consent stays inside the team.
pub async fn team_consent_adds_teammates_only<S: Store>(open: impl AsyncFn() -> S) {
    let (store, scope) = store_with_tara(&open, VisibilityLevel::Team).await;
    let seen = who_sees_tara(&store, &scope, VisibilityLevel::Team).await;
    let expected = BTreeSet::from([Who::Herself, Who::Teammate, Who::OwnLead, Who::Admin]);
    assert_eq!(seen, expected, "other teams stay out at `team`");
}

/// Without consent, no policy shows a member to anyone else.
pub async fn nobody_sees_a_member_who_did_not_consent<S: Store>(open: impl AsyncFn() -> S) {
    let (store, scope) = store_with_tara(&open, VisibilityLevel::Private).await;
    for policy in LEVELS {
        let seen = who_sees_tara(&store, &scope, policy).await;
        assert_eq!(seen, BTreeSet::from([Who::Herself]), "policy {policy:?}");
    }
}

/// A wider policy never widens a narrower consent.
pub async fn a_wider_policy_never_overrides_narrower_consent<S: Store>(open: impl AsyncFn() -> S) {
    // Consent below the policy level shows the member to the audience she chose, and no further.
    let (store, scope) = store_with_tara(&open, VisibilityLevel::Lead).await;
    for policy in [VisibilityLevel::Team, VisibilityLevel::Public] {
        let seen = who_sees_tara(&store, &scope, policy).await;
        let expected = BTreeSet::from([Who::Herself, Who::OwnLead, Who::Admin]);
        assert_eq!(seen, expected, "policy {policy:?}");
    }
    let (store, scope) = store_with_tara(&open, VisibilityLevel::Team).await;
    let seen = who_sees_tara(&store, &scope, VisibilityLevel::Public).await;
    let expected = BTreeSet::from([Who::Herself, Who::Teammate, Who::OwnLead, Who::Admin]);
    assert_eq!(seen, expected, "team consent under a public policy stays inside the team");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_level_strictly_includes_the_one_before() {
        for pair in LEVELS.windows(2) {
            let (narrower, wider) = (audience(pair[0]), audience(pair[1]));
            assert!(narrower.is_subset(&wider), "{:?} must include {:?}", pair[1], pair[0]);
            assert!(narrower != wider, "{:?} must add someone over {:?}", pair[1], pair[0]);
        }
    }
}
