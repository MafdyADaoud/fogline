//! Pure scheduling rules for team-level digests (working week and quiet hours).
//!
//! No clock is read here: callers pass the current UTC Unix timestamp in seconds so the exact same
//! logic runs natively, in CI, on the server and in WebAssembly.

use crate::policy::{DigestCadence, NotifyChannel, NotifyPolicy, Weekday};

const SECONDS_PER_HOUR: i64 = 3_600;
const SECONDS_PER_DAY: i64 = 86_400;
const SECONDS_PER_MINUTE: i64 = 60;

/// Result of evaluating whether a weekly Slack digest may be sent at a given UTC timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestScheduleDecision {
    /// Within the configured working week and outside quiet hours.
    SendNow,
    /// Digests are disabled (`notify.digest` is `off` or `notify.channel` is not `slack`).
    SkipDisabled,
    /// The local weekday falls outside `notify.working_week`.
    DeferNonWorkingDay {
        /// Local day of the week computed in `notify.quiet_hours.utc_offset_minutes`.
        local_weekday: Weekday,
    },
    /// The local hour falls inside `notify.quiet_hours`.
    DeferQuietHours {
        /// Local hour (`0..=23`) computed in `notify.quiet_hours.utc_offset_minutes`.
        local_hour: u8,
    },
}

/// Evaluate whether a Slack digest is permitted at `now_unix_secs` under `policy`.
///
/// The timestamp is shifted by `policy.quiet_hours.utc_offset_minutes` and converted into a local
/// [`Weekday`] and hour (`0..=23`) using pure Euclidean integer math (Unix epoch `1970-01-01` was
/// a Thursday).
///
/// Quiet-hours rules:
/// - `start_hour > end_hour`: overnight window (`hour >= start_hour || hour < end_hour`).
/// - `start_hour < end_hour`: daytime window (`hour >= start_hour && hour < end_hour`).
/// - `start_hour == end_hour`: quiet hours disabled.
#[must_use]
pub fn evaluate_digest_schedule(
    policy: &NotifyPolicy,
    now_unix_secs: i64,
) -> DigestScheduleDecision {
    if policy.digest == DigestCadence::Off || policy.channel != Some(NotifyChannel::Slack) {
        return DigestScheduleDecision::SkipDisabled;
    }

    let offset_secs = i64::from(policy.quiet_hours.utc_offset_minutes) * SECONDS_PER_MINUTE;
    let local_secs = now_unix_secs.saturating_add(offset_secs);
    let local_weekday = weekday_from_local_secs(local_secs);
    let secs_of_day = local_secs.rem_euclid(SECONDS_PER_DAY);
    let local_hour = u8::try_from(secs_of_day / SECONDS_PER_HOUR).unwrap_or(0);

    if !policy.working_week.contains(&local_weekday) {
        return DigestScheduleDecision::DeferNonWorkingDay { local_weekday };
    }

    if is_in_quiet_hours(local_hour, policy.quiet_hours.start_hour, policy.quiet_hours.end_hour) {
        return DigestScheduleDecision::DeferQuietHours { local_hour };
    }

    DigestScheduleDecision::SendNow
}

const fn weekday_from_local_secs(local_secs: i64) -> Weekday {
    let days_since_epoch = local_secs.div_euclid(SECONDS_PER_DAY);
    // 1970-01-01 (day 0) was a Thursday.
    match days_since_epoch.rem_euclid(7) {
        0 => Weekday::Thu,
        1 => Weekday::Fri,
        2 => Weekday::Sat,
        3 => Weekday::Sun,
        4 => Weekday::Mon,
        5 => Weekday::Tue,
        _ => Weekday::Wed,
    }
}

const fn is_in_quiet_hours(local_hour: u8, start_hour: u8, end_hour: u8) -> bool {
    if start_hour == end_hour {
        false
    } else if start_hour < end_hour {
        local_hour >= start_hour && local_hour < end_hour
    } else {
        local_hour >= start_hour || local_hour < end_hour
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::QuietHoursPolicy;

    // 2026-12-14T00:00:00Z is Monday (verified: 20798 days after 1970-01-01 Thursday; 20798 % 7 == 4? Let's compute in test helper).
    const fn unix_days(days_since_epoch: i64, hour: i64) -> i64 {
        days_since_epoch * SECONDS_PER_DAY + hour * SECONDS_PER_HOUR
    }

    fn western_policy() -> NotifyPolicy {
        NotifyPolicy {
            channel: Some(NotifyChannel::Slack),
            digest: DigestCadence::Weekly,
            working_week: vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Fri,
            ],
            quiet_hours: QuietHoursPolicy { start_hour: 18, end_hour: 9, utc_offset_minutes: 0 },
        }
    }

    fn middle_east_policy() -> NotifyPolicy {
        // From docs/PLAN.md: `[mon, tue, wed, thu, sat]` (Friday and Sunday off).
        NotifyPolicy {
            channel: Some(NotifyChannel::Slack),
            digest: DigestCadence::Weekly,
            working_week: vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Sat,
            ],
            quiet_hours: QuietHoursPolicy { start_hour: 18, end_hour: 9, utc_offset_minutes: 0 },
        }
    }

    #[test]
    fn epoch_weekday_mapping_matches_calendar() {
        assert_eq!(weekday_from_local_secs(0), Weekday::Thu);
        assert_eq!(weekday_from_local_secs(unix_days(1, 0)), Weekday::Fri);
        assert_eq!(weekday_from_local_secs(unix_days(2, 0)), Weekday::Sat);
        assert_eq!(weekday_from_local_secs(unix_days(3, 0)), Weekday::Sun);
        assert_eq!(weekday_from_local_secs(unix_days(4, 0)), Weekday::Mon);
        assert_eq!(weekday_from_local_secs(unix_days(5, 0)), Weekday::Tue);
        assert_eq!(weekday_from_local_secs(unix_days(6, 0)), Weekday::Wed);
        assert_eq!(weekday_from_local_secs(-SECONDS_PER_HOUR), Weekday::Wed);
    }

    #[test]
    fn western_working_week_and_overnight_quiet_hours() {
        let policy = western_policy();
        // Monday (day 4) 08:59 -> quiet hours
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 8) + 59 * 60),
            DigestScheduleDecision::DeferQuietHours { local_hour: 8 }
        );
        // Monday 09:00 -> allowed
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 9)),
            DigestScheduleDecision::SendNow
        );
        // Monday 17:59 -> allowed
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 17) + 59 * 60),
            DigestScheduleDecision::SendNow
        );
        // Monday 18:00 -> quiet hours
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 18)),
            DigestScheduleDecision::DeferQuietHours { local_hour: 18 }
        );
        // Friday (day 1) 12:00 -> allowed
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(1, 12)),
            DigestScheduleDecision::SendNow
        );
        // Saturday (day 2) 12:00 -> non-working day
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(2, 12)),
            DigestScheduleDecision::DeferNonWorkingDay { local_weekday: Weekday::Sat }
        );
        // Sunday (day 3) 12:00 -> non-working day
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(3, 12)),
            DigestScheduleDecision::DeferNonWorkingDay { local_weekday: Weekday::Sun }
        );
    }

    #[test]
    fn middle_east_working_week_defers_friday_and_sunday_allows_saturday() {
        let policy = middle_east_policy();
        // Friday (day 1) 12:00 -> off
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(1, 12)),
            DigestScheduleDecision::DeferNonWorkingDay { local_weekday: Weekday::Fri }
        );
        // Saturday (day 2) 12:00 -> allowed
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(2, 12)),
            DigestScheduleDecision::SendNow
        );
        // Sunday (day 3) 12:00 -> off
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(3, 12)),
            DigestScheduleDecision::DeferNonWorkingDay { local_weekday: Weekday::Sun }
        );
    }

    #[test]
    fn daytime_and_disabled_quiet_hours_windows() {
        let mut policy = western_policy();
        policy.quiet_hours =
            QuietHoursPolicy { start_hour: 12, end_hour: 14, utc_offset_minutes: 0 };
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 11)),
            DigestScheduleDecision::SendNow
        );
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 12)),
            DigestScheduleDecision::DeferQuietHours { local_hour: 12 }
        );
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 13)),
            DigestScheduleDecision::DeferQuietHours { local_hour: 13 }
        );
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 14)),
            DigestScheduleDecision::SendNow
        );

        policy.quiet_hours = QuietHoursPolicy { start_hour: 9, end_hour: 9, utc_offset_minutes: 0 };
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 3)),
            DigestScheduleDecision::SendNow
        );
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 9)),
            DigestScheduleDecision::SendNow
        );
        assert_eq!(
            evaluate_digest_schedule(&policy, unix_days(4, 22)),
            DigestScheduleDecision::SendNow
        );
    }

    #[test]
    fn positive_and_negative_utc_offsets_shift_day_and_hour() {
        // UTC+02:00: Sunday 23:00Z is Monday 01:00 local (quiet hours on a working day).
        let mut plus_two = western_policy();
        plus_two.quiet_hours.utc_offset_minutes = 120;
        assert_eq!(
            evaluate_digest_schedule(&plus_two, unix_days(3, 23)),
            DigestScheduleDecision::DeferQuietHours { local_hour: 1 }
        );
        // UTC+02:00: Monday 07:00Z is Monday 09:00 local -> allowed.
        assert_eq!(
            evaluate_digest_schedule(&plus_two, unix_days(4, 7)),
            DigestScheduleDecision::SendNow
        );
        // UTC+02:00: Friday 22:00Z is Saturday 00:00 local -> non-working day.
        assert_eq!(
            evaluate_digest_schedule(&plus_two, unix_days(1, 22)),
            DigestScheduleDecision::DeferNonWorkingDay { local_weekday: Weekday::Sat }
        );

        // UTC-05:00: Monday 02:00Z is Sunday 21:00 local -> non-working day.
        let mut minus_five = western_policy();
        minus_five.quiet_hours.utc_offset_minutes = -300;
        assert_eq!(
            evaluate_digest_schedule(&minus_five, unix_days(4, 2)),
            DigestScheduleDecision::DeferNonWorkingDay { local_weekday: Weekday::Sun }
        );
        // UTC-05:00: Monday 14:00Z is Monday 09:00 local -> allowed.
        assert_eq!(
            evaluate_digest_schedule(&minus_five, unix_days(4, 14)),
            DigestScheduleDecision::SendNow
        );
        // UTC-05:00: Monday 23:00Z is Monday 18:00 local -> quiet hours.
        assert_eq!(
            evaluate_digest_schedule(&minus_five, unix_days(4, 23)),
            DigestScheduleDecision::DeferQuietHours { local_hour: 18 }
        );
    }

    #[test]
    fn disabled_cadence_or_non_slack_channel_skips() {
        let mut off = western_policy();
        off.digest = DigestCadence::Off;
        assert_eq!(
            evaluate_digest_schedule(&off, unix_days(4, 12)),
            DigestScheduleDecision::SkipDisabled
        );

        let mut teams = western_policy();
        teams.channel = Some(NotifyChannel::Teams);
        assert_eq!(
            evaluate_digest_schedule(&teams, unix_days(4, 12)),
            DigestScheduleDecision::SkipDisabled
        );

        let mut none = western_policy();
        none.channel = None;
        assert_eq!(
            evaluate_digest_schedule(&none, unix_days(4, 12)),
            DigestScheduleDecision::SkipDisabled
        );
    }
}
