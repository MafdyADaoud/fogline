//! Privacy tests that every [`Store`](crate::Store) must pass.
//!
//! Call [`privacy_suite!`](crate::privacy_suite!) in an integration test with an async function
//! that returns a new, empty store. It adds one `#[tokio::test]` per check, so the calling crate
//! needs `tokio` with its `macros` and `rt` features:
//!
//! ```ignore
//! async fn empty_store() -> MyStore { /* … */ }
//!
//! fogline_store::privacy_suite!(empty_store);
//! ```

// These are tests: they report a broken rule by panicking.
#![allow(clippy::missing_panics_doc)]

pub mod members;
pub mod scores;
pub mod self_checks;
pub mod team_figures;

/// Run every check in [`privacy_suite`](mod@crate::privacy_suite) against the store that `$open`
/// returns.
#[macro_export]
macro_rules! privacy_suite {
    ($open:path) => {
        $crate::privacy_suite!(@each $open;
            scores::every_policy_consent_and_role_combination,
            scores::lead_consent_shows_lead_and_admins_but_not_teammates,
            scores::team_consent_adds_teammates_only,
            scores::nobody_sees_a_member_who_did_not_consent,
            scores::a_wider_policy_never_overrides_narrower_consent,
            members::visible_scores_enforces_private_by_default_and_consent,
            members::leads_only_see_their_own_team_and_admins_still_need_consent,
            members::rescans_never_reset_consent_or_role,
            members::own_signals_never_return_another_members_rows,
            members::a_consent_change_applies_at_once_and_is_audited,
            team_figures::a_member_is_counted_only_from_lead_consent_upwards,
            team_figures::a_lead_who_has_not_consented_is_not_counted_even_for_themselves,
            team_figures::withdrawing_consent_does_not_look_like_a_lost_expert,
            team_figures::ordinary_members_cannot_read_team_figures,
            self_checks::self_check_answers_are_owner_only_even_with_public_consent_and_one_time,
            self_checks::completed_self_check_only_counts_for_its_own_repository,
        );
    };
    (@each $open:path; $($group:ident :: $check:ident,)+) => {
        $(
            #[tokio::test]
            async fn $check() {
                $crate::privacy_suite::$group::$check($open).await;
            }
        )+
    };
}
