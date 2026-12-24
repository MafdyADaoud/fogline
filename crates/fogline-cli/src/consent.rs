//! `fogline consent`: see and change who may see your own scores.
//!
//! Privacy rules:
//! - "You" is the repository's `git config user.email`. There is deliberately no flag to name
//!   another member: consent is personal, and nobody can give it for someone else.
//! - Showing consent changes nothing; only `--set` does, and every change goes to `audit_log`.
//! - Output is about the caller only.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Args, ValueEnum};
use fogline_core::VisibilityLevel;
use fogline_store::SqliteStore;

use crate::policy_cmd::load_repo_policy_or_default;
use crate::selfcheck::git_user_email;

/// Arguments for `fogline consent`.
#[derive(Debug, Args)]
pub struct ConsentCliArgs {
    /// Repository root path.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Widest audience you agree to. Leave it out to see your current choice.
    #[arg(long, value_enum)]
    set: Option<ConsentLevel>,
    /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
    #[arg(long)]
    db: Option<PathBuf>,
}

/// Visibility levels as command-line values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ConsentLevel {
    /// Only you.
    Private,
    /// You, your team lead and org admins.
    Lead,
    /// Your whole team, its leads and org admins.
    Team,
    /// Everyone in the organization.
    Public,
}

impl From<ConsentLevel> for VisibilityLevel {
    fn from(level: ConsentLevel) -> Self {
        match level {
            ConsentLevel::Private => Self::Private,
            ConsentLevel::Lead => Self::Lead,
            ConsentLevel::Team => Self::Team,
            ConsentLevel::Public => Self::Public,
        }
    }
}

/// Run `fogline consent`.
///
/// # Errors
///
/// Fails when no scan database exists, `git config user.email` is unset or not in the database,
/// the policy is invalid, or the store fails.
pub fn run_consent_command(args: &ConsentCliArgs) -> Result<()> {
    let policy_level = load_repo_policy_or_default(&args.path)?.policy.visibility.individual;
    let db = args.db.clone().unwrap_or_else(|| args.path.join(".fogline").join("fogline.db"));
    if !db.is_file() {
        bail!("no scan database at `{}`; run `fogline scan` first", db.display());
    }
    let Some(email) = git_user_email(&args.path) else {
        bail!(
            "`git config user.email` is not set in `{}`; you can only see and change your own \
             consent",
            args.path.display()
        );
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).context("system clock before 1970")?;
    let now = i64::try_from(now.as_secs()).context("system clock out of range")?;

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let consent = rt.block_on(async {
        let store = SqliteStore::open_path(&db)
            .await
            .with_context(|| format!("failed to open `{}`", db.display()))?;
        show_or_change(&store, &email, args.set.map(Into::into), now).await
    })?;

    if args.set.is_some() {
        println!("Saved.\n");
    }
    print!("{}", render(&email, consent, policy_level));
    Ok(())
}

/// Apply `set` (if any) to every row belonging to `email` and return the resulting consent.
async fn show_or_change(
    store: &SqliteStore,
    email: &str,
    set: Option<VisibilityLevel>,
    now: i64,
) -> Result<VisibilityLevel> {
    // One person can have two member rows (git keeps an email's case; self-checks lower it).
    let member_ids = store.member_ids_for_email(email).await?;
    if member_ids.is_empty() {
        bail!(
            "no member with your git email `{email}` in this database; run `fogline scan` after \
             your first commit, or `fogline check`"
        );
    }
    let mut widest = VisibilityLevel::Private;
    for id in &member_ids {
        if let Some(level) = set {
            store.change_own_visibility_consent(id, level, now).await?;
        }
        // Rows can differ until the next `--set`. Report the widest, so nobody is told they are
        // more private than they are.
        if let Some(member) = store.get_member(id).await? {
            widest = widest.max(member.consent.max_visibility);
        }
    }
    Ok(widest)
}

const fn level_name(level: VisibilityLevel) -> &'static str {
    match level {
        VisibilityLevel::Private => "private",
        VisibilityLevel::Lead => "lead",
        VisibilityLevel::Team => "team",
        VisibilityLevel::Public => "public",
    }
}

const fn audience(level: VisibilityLevel) -> &'static str {
    match level {
        VisibilityLevel::Private => "only you",
        VisibilityLevel::Lead => "you, your team lead and org admins",
        VisibilityLevel::Team => "your whole team, its leads and org admins",
        VisibilityLevel::Public => "everyone in the organization",
    }
}

fn render(email: &str, consent: VisibilityLevel, policy: VisibilityLevel) -> String {
    let counted = if consent >= VisibilityLevel::Lead {
        "yes, as a number without your name"
    } else {
        "no (needs `lead` or wider)"
    };
    let next = if consent == VisibilityLevel::Private {
        "Change it with `fogline consent --set lead|team|public`."
    } else {
        "Take it back any time with `fogline consent --set private`."
    };
    format!(
        "Consent for {email}\n\
         \x20 Your choice:             {}\n\
         \x20 Team policy allows:      {}\n\
         \x20 Who sees your scores:    {}\n\
         \x20 Counted in team health:  {counted}\n\n\
         The narrower of your choice and the team policy applies. It covers your scores, your \
         name as an expert and the notes you share.\n\
         This is stored in this database only.\n\
         {next}\n",
        level_name(consent),
        level_name(policy),
        audience(consent.min(policy)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_audience_shown_is_the_narrower_of_choice_and_policy() {
        use VisibilityLevel::{Lead, Private, Public, Team};
        for (consent, policy, seen_by) in [
            (Private, Public, "only you"),
            (Public, Private, "only you"),
            (Lead, Team, "you, your team lead and org admins"),
            (Public, Team, "your whole team, its leads and org admins"),
            (Public, Public, "everyone in the organization"),
        ] {
            let text = render("a@example.com", consent, policy);
            let line = text.lines().find(|l| l.contains("Who sees")).expect("audience line");
            assert!(line.ends_with(&format!("  {seen_by}")), "{consent:?}/{policy:?}: {line}");
        }
    }

    #[test]
    fn team_health_counts_follow_the_members_choice_not_the_policy() {
        let private = render("a@example.com", VisibilityLevel::Private, VisibilityLevel::Public);
        assert!(private.contains("no (needs `lead` or wider)"), "{private}");
        let lead = render("a@example.com", VisibilityLevel::Lead, VisibilityLevel::Private);
        assert!(lead.contains("yes, as a number"), "{lead}");
    }
}
