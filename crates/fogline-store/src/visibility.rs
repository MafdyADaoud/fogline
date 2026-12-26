//! The one rule for who may see what about a member.
//!
//! Every store applies these functions to the rows it reads, so a new database never gets its own
//! copy of the privacy rule. The `privacy_suite` module checks that it does.

use fogline_core::VisibilityLevel;

use crate::models::{MemberConsent, MemberRole, ViewerContext};

/// Decide whether `viewer` may see another member's individual score.
///
/// Visibility is a strict ladder, `private < lead < team < public`, where each level includes
/// everyone the one before it does:
///
/// - `private`: only the member.
/// - `lead`: the member's own team lead(s) and org admins.
/// - `team`: everyone on the member's team, plus org admins.
/// - `public`: everyone in the organization.
///
/// Consent is personal and always required. The policy level is a cap and the member's consent is
/// their own choice below it, so the score is shown at the narrower of the two: a member who
/// consented to `lead` under a `team` policy is seen by their lead and admins, not by teammates.
/// Neither side can widen the other.
#[must_use]
pub fn can_view_member_score(
    viewer: &ViewerContext,
    target_member_id: &str,
    target_consent: MemberConsent,
    visibility: VisibilityLevel,
) -> bool {
    if viewer.member_id == target_member_id {
        return true;
    }
    let same_team = viewer.team_member_ids.contains(target_member_id);
    match visibility.min(target_consent.max_visibility) {
        VisibilityLevel::Private => false,
        VisibilityLevel::Lead => match viewer.role {
            MemberRole::Admin => true,
            MemberRole::Lead => same_team,
            MemberRole::Member => false,
        },
        VisibilityLevel::Team => viewer.role == MemberRole::Admin || same_team,
        VisibilityLevel::Public => true,
    }
}

/// Decide whether `viewer` may read a knowledge entry owned by `owner_id`.
///
/// The owner always sees their own entry. For any other viewer, **both** the entry's own
/// visibility AND the resolved policy visibility must permit `viewer` (and neither may be
/// `private`), and the owner's personal consent must allow it. The entry is therefore shown at the
/// narrowest of the three levels.
#[must_use]
pub fn can_view_knowledge(
    viewer: &ViewerContext,
    owner_id: &str,
    owner_consent: MemberConsent,
    entry_visibility: VisibilityLevel,
    policy_visibility: VisibilityLevel,
) -> bool {
    if viewer.member_id == owner_id {
        return true;
    }
    if entry_visibility == VisibilityLevel::Private || policy_visibility == VisibilityLevel::Private
    {
        return false;
    }
    can_view_member_score(viewer, owner_id, owner_consent, entry_visibility)
        && can_view_member_score(viewer, owner_id, owner_consent, policy_visibility)
}

/// Whether `member_id` is one of the people `viewer` may see team aggregates about.
#[must_use]
pub fn in_team_scope(viewer: &ViewerContext, member_id: &str) -> bool {
    match viewer.role {
        MemberRole::Admin => true, // org-wide
        MemberRole::Lead => {
            viewer.member_id == member_id || viewer.team_member_ids.contains(member_id)
        }
        MemberRole::Member => false,
    }
}

/// Whether a member may be counted, without a name, in figures shared with other people (#82).
///
/// On a small team a bare count can point at one person, so it needs that person's consent to
/// `lead` visibility or wider.
#[must_use]
pub fn may_be_counted(consent: MemberConsent) -> bool {
    consent.max_visibility >= VisibilityLevel::Lead
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ladder_order_is_private_lead_team_public() {
        assert!(VisibilityLevel::Private < VisibilityLevel::Lead);
        assert!(VisibilityLevel::Lead < VisibilityLevel::Team);
        assert!(VisibilityLevel::Team < VisibilityLevel::Public);
    }
}
