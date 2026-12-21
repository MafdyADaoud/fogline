//! `fogline profile`: a member's private XP, level and the modules they understand (P2-08).
//!
//! Privacy rules:
//! - "You" is the repository's `git config user.email`. There is deliberately no flag to name
//!   another member.
//! - Data comes only from viewer-scoped queries ([`SqliteStore::own_signals`] and
//!   [`SqliteStore::visible_scores`] at `private`), filtered again to the viewer's own rows.
//! - The HTML page is written inside the git-ignored `.fogline/` directory by default, readable
//!   only by the owner on Unix.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use fogline_core::{
    LevelProgress, Policy, VisibilityLevel, XpSignal, is_expert, level_progress, local_day,
    total_xp,
};
use fogline_store::{MemberRole, ScoreScope, SqliteStore, ViewerContext};

use crate::policy_cmd::load_repo_policy_or_default;
use crate::scan::{ignore_state_dir, repo_id_for};
use crate::selfcheck::git_user_email;

/// Arguments for `fogline profile`.
pub struct ProfileArgs {
    /// Repository root.
    pub path: PathBuf,
    /// Scan database (defaults to `<path>/.fogline/fogline.db`).
    pub db: Option<PathBuf>,
    /// Also write a self-contained HTML page.
    pub html: bool,
    /// HTML output path (defaults to `<path>/.fogline/profile.html`).
    pub out: Option<PathBuf>,
}

/// One module the member understands.
#[derive(Debug, Clone, PartialEq)]
pub struct UnderstoodModule {
    /// Module root path.
    pub root_path: String,
    /// The member's score on it.
    pub score: f64,
}

/// Everything the profile shows. Holds only the viewer's own data.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    /// Repository folder name.
    pub repo_name: String,
    /// The viewer's own email.
    pub email: String,
    /// XP and level.
    pub progress: LevelProgress,
    /// Signals XP was computed from.
    pub signal_count: usize,
    /// Expert threshold θ.
    pub expert_threshold: f64,
    /// Modules at or above θ, highest score first.
    pub modules: Vec<UnderstoodModule>,
}

/// Run `fogline profile`.
///
/// # Errors
///
/// Fails when no scan database exists, `git config user.email` is unset, or the store fails.
pub fn run_profile(args: &ProfileArgs) -> Result<()> {
    let resolved = load_repo_policy_or_default(&args.path)?;
    let state_dir = args.path.join(".fogline");
    let db = args.db.clone().unwrap_or_else(|| state_dir.join("fogline.db"));
    if !db.is_file() {
        bail!(
            "no scan database at `{}`; run `fogline scan` first, then `fogline check` to add \
             self-checks",
            db.display()
        );
    }
    let Some(email) = git_user_email(&args.path) else {
        bail!(
            "`git config user.email` is not set in `{}`; the profile shows only that identity",
            args.path.display()
        );
    };

    let canonical = args.path.canonicalize().unwrap_or_else(|_| args.path.clone());
    let repo_name = canonical
        .file_name()
        .map_or_else(|| "repository".to_string(), |n| n.to_string_lossy().into_owned());
    let repo_id = repo_id_for(&repo_name, &canonical.to_string_lossy());

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let profile = rt.block_on(async {
        let store = SqliteStore::open_path(&db)
            .await
            .with_context(|| format!("failed to open `{}`", db.display()))?;
        load_profile(&store, &resolved.policy, &repo_id, &repo_name, &email).await
    })?;

    print!("{}", render_terminal(&profile));
    if args.html {
        let out = args.out.clone().unwrap_or_else(|| state_dir.join("profile.html"));
        if args.out.is_none() {
            ignore_state_dir(&state_dir)?;
        }
        write_private_file(&out, &render_html(&profile))?;
        println!("\nWrote your private profile to `{}`. Only you should open it.", out.display());
    }
    Ok(())
}

/// Build the profile for `email` from viewer-scoped queries only.
///
/// # Errors
///
/// Returns an error if a store query fails.
pub async fn load_profile(
    store: &SqliteStore,
    policy: &Policy,
    repo_id: &str,
    repo_name: &str,
    email: &str,
) -> Result<Profile> {
    // One person can have two member rows (git keeps an email's case; self-checks lower it).
    let member_ids = store.member_ids_for_email(email).await?;

    let mut xp_signals = Vec::new();
    let mut best: BTreeMap<String, f64> = BTreeMap::new();
    for member_id in &member_ids {
        let viewer = ViewerContext {
            member_id: member_id.clone(),
            role: MemberRole::Member,
            team_member_ids: BTreeSet::new(),
        };
        let offset =
            store.get_member(member_id).await?.map_or(0, |m| utc_offset_minutes(&m.timezone));

        for sig in store.own_signals(&viewer, repo_id).await? {
            if sig.member_id != viewer.member_id {
                continue;
            }
            xp_signals.push(XpSignal {
                kind: sig.kind,
                quality: sig.quality,
                occurred_at: sig.occurred_at,
                day: local_day(sig.occurred_at, offset),
            });
        }

        let scope = ScoreScope::Repo(repo_id.to_string());
        for score in store.visible_scores(&viewer, &scope, VisibilityLevel::Private).await? {
            if score.member_id != viewer.member_id {
                continue;
            }
            let entry = best.entry(score.module_id).or_insert(score.score);
            *entry = entry.max(score.score);
        }
    }

    let theta = policy.scoring.expert_threshold;
    let mut modules = Vec::new();
    for (module_id, score) in best {
        if !is_expert(score, theta) {
            continue;
        }
        let Some(module) = store.get_module(&module_id).await? else { continue };
        modules.push(UnderstoodModule { root_path: module.root_path, score });
    }
    modules.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.root_path.cmp(&b.root_path)));

    let progress = level_progress(total_xp(&xp_signals, policy), &policy.game.xp);
    Ok(Profile {
        repo_name: repo_name.to_string(),
        email: email.to_string(),
        progress,
        signal_count: xp_signals.len(),
        expert_threshold: theta,
        modules,
    })
}

/// Minutes east of UTC for `UTC`, `Z`, `UTC+03:00`, `+0300` or `-05:30` style time zones.
///
/// Anything else (including IANA names, which need a time zone database) counts as UTC.
fn utc_offset_minutes(timezone: &str) -> i32 {
    let tz = timezone.trim();
    let rest = tz.strip_prefix("UTC").or_else(|| tz.strip_prefix("GMT")).unwrap_or(tz);
    if rest.is_empty() || rest == "Z" {
        return 0;
    }
    let (sign, digits) = match rest.as_bytes().first() {
        Some(b'+') => (1, &rest[1..]),
        Some(b'-') => (-1, &rest[1..]),
        _ => return 0,
    };
    let digits: String = digits.chars().filter(|c| *c != ':').collect();
    let (h, m) = match digits.len() {
        1 | 2 => (digits.parse::<i32>().ok(), Some(0)),
        4 => (digits[..2].parse::<i32>().ok(), digits[2..].parse::<i32>().ok()),
        _ => (None, None),
    };
    match (h, m) {
        (Some(h), Some(m)) if h <= 14 && m < 60 => sign * (h * 60 + m),
        _ => 0,
    }
}

fn render_terminal(p: &Profile) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Your Fogline profile for {} ({})", p.repo_name, p.email);
    let _ = writeln!(out, "Only you see this. It shows no one else's data.\n");
    let to_go = p.progress.next_level_xp.saturating_sub(p.progress.total_xp);
    let _ = writeln!(
        out,
        "Level {} · {} XP ({} XP to level {})",
        p.progress.level,
        p.progress.total_xp,
        to_go,
        p.progress.level.saturating_add(1)
    );
    let _ = writeln!(out, "XP comes from {} of your signals.\n", p.signal_count);
    let _ = writeln!(
        out,
        "Modules you understand (score ≥ θ = {:.2}): {}",
        p.expert_threshold,
        p.modules.len()
    );
    if p.modules.is_empty() {
        let _ = writeln!(
            out,
            "  None yet. A self-check (`fogline check`) is the quickest way to add evidence."
        );
    }
    for m in &p.modules {
        let _ = writeln!(out, "  {:<40} {:.2}", m.root_path, m.score);
    }
    out
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

const PROFILE_CSS: &str = "\
  :root { --bg:#0d1117; --card:#161b22; --fg:#e6edf3; --muted:#8b949e; --clear:#238636; --border:#30363d; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); padding:24px; max-width:760px; }
  h1 { margin:0 0 4px; font-size:22px; }
  .sub { color:var(--muted); margin:0 0 20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:16px; margin-bottom:16px; }
  .level { font-size:28px; font-weight:700; }
  .bar { height:10px; background:var(--border); border-radius:999px; overflow:hidden; margin:10px 0 6px; }
  .bar span { display:block; height:100%; background:var(--clear); }
  table { width:100%; border-collapse:collapse; }
  td { padding:6px 0; border-bottom:1px solid var(--border); }
  td.score { text-align:right; font-variant-numeric:tabular-nums; }";

fn render_html(p: &Profile) -> String {
    let span = p.progress.next_level_xp.saturating_sub(p.progress.level_xp).max(1);
    let into = p.progress.total_xp.saturating_sub(p.progress.level_xp);
    #[allow(clippy::cast_precision_loss)]
    let pct = (into as f64 / span as f64 * 100.0).clamp(0.0, 100.0);

    let mut rows = String::new();
    for m in &p.modules {
        let _ = write!(
            rows,
            "<tr><td>{}</td><td class=\"score\">{:.2}</td></tr>",
            escape_html(&m.root_path),
            m.score
        );
    }
    let modules = if p.modules.is_empty() {
        "<p class=\"sub\">None yet. A self-check (<code>fogline check</code>) is the quickest \
         way to add evidence.</p>"
            .to_string()
    } else {
        format!("<table>{rows}</table>")
    };

    format!(
        "<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">
<meta name=\"referrer\" content=\"no-referrer\">
<meta name=\"robots\" content=\"noindex\">
<title>Your Fogline profile — {repo}</title>
<style>
{css}
</style>
</head>
<body>
  <h1>Your Fogline profile — {repo}</h1>
  <p class=\"sub\">{email} · Private: only you see this page, and it holds no one else's data.</p>
  <section class=\"card\">
    <div class=\"level\">Level {level}</div>
    <div class=\"bar\" role=\"progressbar\" aria-valuenow=\"{pct:.0}\" aria-valuemin=\"0\" aria-valuemax=\"100\"><span style=\"width:{pct:.1}%\"></span></div>
    <div class=\"sub\">{total} XP · next level at {next} XP · from {signals} signals</div>
  </section>
  <section class=\"card\">
    <h2>Modules you understand</h2>
    <p class=\"sub\">Your score is at or above θ = {theta:.2} on {count} module(s).</p>
    {modules}
  </section>
</body>
</html>
",
        repo = escape_html(&p.repo_name),
        css = PROFILE_CSS,
        email = escape_html(&p.email),
        level = p.progress.level,
        total = p.progress.total_xp,
        next = p.progress.next_level_xp,
        signals = p.signal_count,
        theta = p.expert_threshold,
        count = p.modules.len(),
    )
}

/// Write `contents` to `path`, readable only by the owner on Unix.
pub(crate) fn write_private_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create `{}`", parent.display()))?;
    }
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to write `{}`", path.display()))?;
        // An existing file keeps its old mode on open; tighten it.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(contents.as_bytes())?;
    }
    #[cfg(not(unix))]
    fs::write(path, contents).with_context(|| format!("failed to write `{}`", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixed_offsets_and_falls_back_to_utc() {
        assert_eq!(utc_offset_minutes("UTC"), 0);
        assert_eq!(utc_offset_minutes("UTC+03:00"), 180);
        assert_eq!(utc_offset_minutes("+0530"), 330);
        assert_eq!(utc_offset_minutes("GMT-5"), -300);
        assert_eq!(utc_offset_minutes("Africa/Cairo"), 0);
        assert_eq!(utc_offset_minutes("UTC+99:00"), 0);
    }

    #[test]
    fn html_escapes_module_paths_and_email() {
        let p = Profile {
            repo_name: "<repo>".into(),
            email: "a\"b@example.com".into(),
            progress: level_progress(150, &fogline_core::XpPolicy::default()),
            signal_count: 3,
            expert_threshold: 0.6,
            modules: vec![UnderstoodModule { root_path: "src/<script>".into(), score: 0.7 }],
        };
        let html = render_html(&p);
        assert!(!html.contains("<script>"));
        assert!(html.contains("src/&lt;script&gt;"));
        assert!(html.contains("a&quot;b@example.com"));
        assert!(html.contains("Level 1"));
    }
}
