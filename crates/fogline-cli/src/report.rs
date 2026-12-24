//! `fogline report`: export aggregate-only audit and compliance reports as CSV or PDF (`P5-03`).
//!
//! Privacy invariants:
//! - Draws strictly from [`SqliteStore::compliance_report`], which returns aggregate counts,
//!   per-module compliance status (without `best_score`), and pseudonymized/sanitized audit log
//!   entries.
//! - Zero new crate dependencies: pure-Rust RFC 4180 CSV writer (with spreadsheet formula-injection
//!   neutralization) and pure-Rust PDF 1.4 generator with exact `xref` offsets and multi-page
//!   pagination.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use fogline_store::{ComplianceReportData, SqliteStore};

use crate::glob::{glob_match, normalize_rel_path};
use crate::policy_cmd::{load_policy_file, load_repo_policy_or_default};
use crate::scan::repo_id_for;

const SECONDS_PER_DAY: i64 = 86_400;
const CONSENTING_EXPERTS_NOTE: &str =
    "Only members who consented to `lead` visibility or wider; real coverage may be higher.";
const PRIVACY_ATTESTATION: &str = "Aggregate-only compliance report. Contains no member names, emails, individual comprehension scores, peak per-module scores, self-check answer text, or source code snippets. Audit actors are pseudonymized via domain-separated SHA-256.";

// PDF 1.4 layout constants (US Letter, points).
const PDF_PAGE_WIDTH: f32 = 612.0;
const PDF_PAGE_HEIGHT: f32 = 792.0;
const PDF_MARGIN_X: f32 = 42.0;
const PDF_TOP_Y: f32 = 750.0;
const PDF_BOTTOM_Y: f32 = 58.0;
const PDF_CONTENT_W: f32 = PDF_PAGE_WIDTH - (2.0 * PDF_MARGIN_X);
const PDF_FOOTER_Y: f32 = 30.0;

/// Output format for `fogline report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    /// RFC 4180 CSV with spreadsheet formula-injection neutralization.
    Csv,
    /// Pure-Rust PDF 1.4 report with multi-page pagination.
    Pdf,
}

/// CLI arguments for `fogline report`.
#[derive(clap::Args)]
pub struct ReportCliArgs {
    /// Repository root path.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Export format (`csv` or `pdf`).
    #[arg(long, value_enum)]
    pub format: ReportFormat,
    /// Destination file path for the generated report.
    #[arg(long)]
    pub out: PathBuf,
    /// Number of days to include when `--since` is omitted (`0` includes all history).
    #[arg(long, default_value_t = 30)]
    pub days: u32,
    /// Period start (`YYYY-MM-DD`, RFC 3339 UTC/offset timestamp, or Unix seconds).
    #[arg(long)]
    pub since: Option<String>,
    /// Period end (`YYYY-MM-DD`, RFC 3339 UTC/offset timestamp, or Unix seconds; defaults to now).
    #[arg(long)]
    pub until: Option<String>,
    /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Path to an explicit `.fogline.yml` policy file.
    #[arg(long = "policy")]
    pub policy_file: Option<PathBuf>,
    /// Repository `owner/name` prefix for scoping `audit_log` entries.
    #[arg(long)]
    pub repo: Option<String>,
}

/// Entry point for `fogline report`.
///
/// # Errors
///
/// Returns an error if period flags are invalid, the scan database is missing, policy loading
/// fails, the repository is not found in the database, or writing the output file fails.
pub fn run_report_command(args: &ReportCliArgs) -> Result<()> {
    let now_secs = current_unix_secs();
    let (since_secs, until_secs) =
        resolve_period(args.since.as_deref(), args.until.as_deref(), args.days, now_secs)?;

    let resolved = match args.policy_file.as_deref() {
        Some(path) => load_policy_file(path)?.1,
        None => load_repo_policy_or_default(&args.path)?,
    };
    let policy = &resolved.policy;

    let db_path = args.db.clone().unwrap_or_else(|| args.path.join(".fogline").join("fogline.db"));
    if !db_path.is_file() {
        bail!("no scan database at `{}`; run `fogline scan` first", db_path.display());
    }

    let canonical = args.path.canonicalize().unwrap_or_else(|_| args.path.clone());
    let canonical_str = canonical.to_string_lossy().into_owned();
    let raw_str = args.path.to_string_lossy().into_owned();
    let repo_name = canonical
        .file_name()
        .map_or_else(|| "repository".to_string(), |n| n.to_string_lossy().into_owned());

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let report = rt.block_on(async {
        let store = SqliteStore::open_path(&db_path)
            .await
            .with_context(|| format!("failed to open `{}`", db_path.display()))?;

        let repo_id = if let Some(repo) = store.get_repo_by_root_path(&canonical_str).await? {
            repo.id
        } else if let Some(repo) = store.get_repo_by_root_path(&raw_str).await? {
            repo.id
        } else {
            repo_id_for(&repo_name, &canonical_str)
        };

        let modules = store.list_repo_modules(&repo_id).await?;
        let mut listed_critical_paths = BTreeSet::new();
        for module in &modules {
            let norm = normalize_rel_path(&module.root_path);
            if !norm.is_empty()
                && policy.scoring.critical_paths.iter().any(|pat| glob_match(pat, &norm))
            {
                listed_critical_paths.insert(module.root_path.clone());
            }
        }

        store
            .compliance_report(
                &repo_id,
                since_secs,
                until_secs,
                policy.scoring.expert_threshold,
                policy.scoring.critical_threshold,
                policy.scoring.min_experts,
                &listed_critical_paths,
                args.repo.as_deref(),
                now_secs,
            )
            .await
            .with_context(|| {
                format!(
                    "failed to build compliance report for `{}` (run `fogline scan` first)",
                    args.path.display()
                )
            })
    })?;

    write_report_file(&args.out, args.format, &report)?;

    let format_label = match args.format {
        ReportFormat::Csv => "CSV",
        ReportFormat::Pdf => "PDF",
    };
    println!(
        "Wrote aggregate {format_label} compliance report for `{}` ({} to {}) to `{}` ({} modules, {} audit entries).",
        report.repo_name,
        format_unix_utc(report.period_since),
        format_unix_utc(report.period_until),
        args.out.display(),
        report.total_modules,
        report.audit_entries.len()
    );
    Ok(())
}

fn write_report_file(
    out: &Path,
    format: ReportFormat,
    report: &ComplianceReportData,
) -> Result<()> {
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory `{}`", parent.display()))?;
    }
    let bytes = match format {
        ReportFormat::Csv => render_csv(report).into_bytes(),
        ReportFormat::Pdf => render_pdf(report),
    };
    fs::write(out, bytes).with_context(|| format!("failed to write `{}`", out.display()))
}

fn current_unix_secs() -> i64 {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}

/// Resolve `[since_secs, until_secs]` from CLI flags and validate `since_secs <= until_secs`.
///
/// # Errors
///
/// Returns an error if either timestamp cannot be parsed or if `since > until`.
pub fn resolve_period(
    since: Option<&str>,
    until: Option<&str>,
    days: u32,
    now_secs: i64,
) -> Result<(i64, i64)> {
    let until_secs = match until {
        Some(raw) => parse_period_bound(raw, true)
            .with_context(|| format!("invalid --until value `{raw}`"))?,
        None => now_secs,
    };
    let since_secs = match since {
        Some(raw) => parse_period_bound(raw, false)
            .with_context(|| format!("invalid --since value `{raw}`"))?,
        None if days == 0 => 0,
        None => until_secs.saturating_sub(i64::from(days).saturating_mul(SECONDS_PER_DAY)),
    };
    if since_secs > until_secs {
        bail!(
            "invalid period: --since ({}) must be on or before --until ({})",
            format_unix_utc(since_secs),
            format_unix_utc(until_secs)
        );
    }
    Ok((since_secs, until_secs))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's proleptic Gregorian `days_from_civil` algorithm (epoch `1970-01-01`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's proleptic Gregorian `civil_from_days` algorithm (epoch `1970-01-01`).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    let month = u32::try_from(m).unwrap_or(1);
    let day = u32::try_from(d).unwrap_or(1);
    (year, month, day)
}

/// Format Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn format_unix_utc(secs: i64) -> String {
    let days = secs.div_euclid(SECONDS_PER_DAY);
    let sod = secs.rem_euclid(SECONDS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn parse_uint(s: &str, expected: &str) -> Result<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("expected numeric {expected}, got `{s}`");
    }
    s.parse::<u32>().with_context(|| format!("invalid {expected} `{s}`"))
}

fn parse_date_ymd(s: &str) -> Result<(i64, u32, u32)> {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        bail!("expected YYYY-MM-DD date, got `{s}`");
    }
    let year_u = parse_uint(&s[0..4], "year")?;
    let year = i64::from(year_u);
    let month = parse_uint(&s[5..7], "month")?;
    let day = parse_uint(&s[8..10], "day")?;
    if !(1..=12).contains(&month) {
        bail!("month out of range in `{s}`");
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        bail!("day out of range in `{s}`");
    }
    Ok((year, month, day))
}

fn parse_tz_offset_secs(tz: &str) -> Result<i64> {
    if tz.eq_ignore_ascii_case("Z") {
        return Ok(0);
    }
    let (sign, rest) = if let Some(r) = tz.strip_prefix('+') {
        (1_i64, r)
    } else if let Some(r) = tz.strip_prefix('-') {
        (-1_i64, r)
    } else {
        bail!("invalid RFC 3339 timezone offset `{tz}`");
    };
    let (hh, mm) = if rest.len() == 5 && rest.as_bytes()[2] == b':' {
        (&rest[0..2], &rest[3..5])
    } else if rest.len() == 4 {
        (&rest[0..2], &rest[2..4])
    } else {
        bail!("invalid RFC 3339 timezone offset `{tz}`");
    };
    let hours = parse_uint(hh, "offset hour")?;
    let mins = parse_uint(mm, "offset minute")?;
    if hours > 23 || mins > 59 {
        bail!("RFC 3339 timezone offset out of range `{tz}`");
    }
    Ok(sign * (i64::from(hours) * 3_600 + i64::from(mins) * 60))
}

/// Parse `YYYY-MM-DD`, RFC 3339 timestamp, or Unix integer seconds.
///
/// For bare `YYYY-MM-DD` dates, `end_of_day = false` returns `00:00:00Z` and
/// `end_of_day = true` returns `23:59:59Z`.
///
/// # Errors
///
/// Returns an error if `raw` does not match any supported format or has out-of-range fields.
pub fn parse_period_bound(raw: &str, end_of_day: bool) -> Result<i64> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("timestamp cannot be empty");
    }

    // Unix integer seconds (digits with optional leading `-`).
    let int_body = s.strip_prefix('-').unwrap_or(s);
    if !int_body.is_empty() && int_body.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<i64>().with_context(|| format!("invalid Unix timestamp `{s}`"));
    }

    // Bare date `YYYY-MM-DD`.
    if s.len() == 10 {
        let (y, m, d) = parse_date_ymd(s)?;
        let base = days_from_civil(y, m, d).saturating_mul(SECONDS_PER_DAY);
        return Ok(if end_of_day { base.saturating_add(SECONDS_PER_DAY - 1) } else { base });
    }

    // RFC 3339 `YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)`.
    let sep_pos = s.find(['T', 't']).ok_or_else(|| {
        anyhow::anyhow!("expected YYYY-MM-DD, RFC 3339 timestamp, or Unix seconds, got `{s}`")
    })?;
    let (date_part, rest) = s.split_at(sep_pos);
    let time_and_tz = &rest[1..];
    let (y, m, d) = parse_date_ymd(date_part)?;
    if time_and_tz.len() < 9
        || time_and_tz.as_bytes()[2] != b':'
        || time_and_tz.as_bytes()[5] != b':'
    {
        bail!("invalid RFC 3339 time component in `{s}`");
    }
    let hour = parse_uint(&time_and_tz[0..2], "hour")?;
    let min = parse_uint(&time_and_tz[3..5], "minute")?;
    let sec = parse_uint(&time_and_tz[6..8], "second")?;
    if hour > 23 || min > 59 || sec > 59 {
        bail!("time out of range in `{s}`");
    }
    let after_sec = &time_and_tz[8..];
    let tz_part = if let Some(frac_rest) = after_sec.strip_prefix('.') {
        let tz_idx = frac_rest
            .find(['Z', 'z', '+', '-'])
            .ok_or_else(|| anyhow::anyhow!("missing timezone in `{s}`"))?;
        let digits = &frac_rest[..tz_idx];
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid fractional seconds in `{s}`");
        }
        &frac_rest[tz_idx..]
    } else {
        after_sec
    };
    let offset = parse_tz_offset_secs(tz_part)?;
    let utc_days = days_from_civil(y, m, d);
    let local_secs = utc_days
        .saturating_mul(SECONDS_PER_DAY)
        .saturating_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec));
    Ok(local_secs.saturating_sub(offset))
}

fn is_plain_number(value: &str) -> bool {
    let body = value.strip_prefix('-').unwrap_or(value);
    !body.is_empty()
        && body != "."
        && body.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && body.bytes().filter(|&b| b == b'.').count() <= 1
}

/// Neutralize spreadsheet formula injection and encode one RFC 4180 CSV field.
#[must_use]
pub fn csv_escape_field(value: &str) -> String {
    let trimmed_start = value.trim_start_matches([' ', '\t', '\r', '\n']);
    let needs_formula_guard = (trimmed_start.starts_with(['=', '+', '-', '@'])
        || value.starts_with(['\t', '\r']))
        && !is_plain_number(value);
    let guarded = if needs_formula_guard { format!("'{value}") } else { value.to_string() };
    if guarded.contains([',', '"', '\r', '\n']) {
        let escaped = guarded.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        guarded
    }
}

fn push_csv_row(out: &mut String, fields: &[&str]) {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&csv_escape_field(field));
    }
    out.push_str("\r\n");
}

fn csv_summary_rows(
    report: &ComplianceReportData,
    generated_iso: &str,
) -> Vec<(&'static str, String)> {
    let coverage_str =
        report.understanding_coverage.map_or_else(|| "n/a".to_string(), |c| format!("{c:.4}"));
    vec![
        ("generated_at", generated_iso.to_string()),
        ("commits_in_period", report.commits_in_period.to_string()),
        ("ai_lines", report.ai_lines.to_string()),
        ("human_lines", report.human_lines.to_string()),
        ("unknown_lines", report.unknown_lines.to_string()),
        ("ai_share", format!("{:.4}", report.ai_share)),
        ("total_modules", report.total_modules.to_string()),
        ("critical_modules", report.critical_modules.to_string()),
        ("covered_critical_modules", report.covered_critical_modules.to_string()),
        ("understanding_coverage", coverage_str),
        ("expert_threshold", format!("{:.4}", report.expert_threshold)),
        ("critical_threshold", format!("{:.4}", report.critical_threshold)),
        ("min_experts", report.min_experts.to_string()),
        ("expert_counts_include", CONSENTING_EXPERTS_NOTE.to_string()),
        ("self_checks_created", report.self_checks_created.to_string()),
        ("self_checks_completed", report.self_checks_completed.to_string()),
        ("self_checks_pending", report.self_checks_pending.to_string()),
        ("self_checks_expired", report.self_checks_expired.to_string()),
        ("gate_bypasses_accepted", report.gate_bypasses_accepted.to_string()),
        ("gate_bypasses_rejected", report.gate_bypasses_rejected.to_string()),
        ("signal.human_review_total", report.signals.human_review_total().to_string()),
        ("signal.understanding_total", report.signals.understanding_total().to_string()),
        ("signal.authored_ai_accepted", report.signals.authored_ai_accepted.to_string()),
        ("signal.authored_human", report.signals.authored_human.to_string()),
        ("signal.authored_unknown", report.signals.authored_unknown.to_string()),
        ("signal.review_substantive", report.signals.review_substantive.to_string()),
        ("signal.approve_only", report.signals.approve_only.to_string()),
        ("signal.explain_back", report.signals.explain_back.to_string()),
        ("signal.teach_back", report.signals.teach_back.to_string()),
        ("signal.recorded_decision", report.signals.recorded_decision.to_string()),
        ("signal.edited_ai_code", report.signals.edited_ai_code.to_string()),
        ("signal.answered_question", report.signals.answered_question.to_string()),
        ("signal.incident_fix", report.signals.incident_fix.to_string()),
        ("signal.brief_read", report.signals.brief_read.to_string()),
    ]
}

/// Render an aggregate-only [`ComplianceReportData`] as RFC 4180 CSV with formula-injection
/// protection.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_csv(report: &ComplianceReportData) -> String {
    let mut out = String::new();
    let since_iso = format_unix_utc(report.period_since);
    let until_iso = format_unix_utc(report.period_until);
    let generated_iso = format_unix_utc(report.generated_at);

    push_csv_row(
        &mut out,
        &[
            "section",
            "repo",
            "period_since",
            "period_until",
            "key_or_path",
            "metric_or_action",
            "value_or_status",
            "critical",
            "experts",
            "min_experts",
            "review_signals",
            "understanding_signals",
            "approve_only_signals",
            "ai_accepted_signals",
            "human_authored_signals",
            "actor_ref",
            "timestamp",
            "summary",
        ],
    );

    for (key, val) in csv_summary_rows(report, &generated_iso) {
        push_csv_row(
            &mut out,
            &[
                "summary",
                &report.repo_name,
                &since_iso,
                &until_iso,
                key,
                key,
                &val,
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                &generated_iso,
                "",
            ],
        );
    }

    for m in &report.modules {
        let status = if !m.is_critical {
            "n/a"
        } else if m.meets_expert_floor {
            "pass"
        } else {
            "gap"
        };
        let critical = if m.is_critical { "true" } else { "false" };
        let experts = m.expert_count.to_string();
        let min_experts = m.min_experts.to_string();
        let review = m.review_signals.to_string();
        let understand = m.understanding_signals.to_string();
        let approve_only = m.approve_only_signals.to_string();
        let ai_acc = m.ai_accepted_signals.to_string();
        let human = m.human_authored_signals.to_string();
        push_csv_row(
            &mut out,
            &[
                "module",
                &report.repo_name,
                &since_iso,
                &until_iso,
                &m.root_path,
                &m.language,
                status,
                critical,
                &experts,
                &min_experts,
                &review,
                &understand,
                &approve_only,
                &ai_acc,
                &human,
                "",
                "",
                "",
            ],
        );
    }

    for entry in &report.audit_entries {
        let ts = format_unix_utc(entry.at);
        push_csv_row(
            &mut out,
            &[
                "audit",
                &report.repo_name,
                &since_iso,
                &until_iso,
                &entry.target,
                &entry.action,
                "recorded",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                &entry.actor_ref,
                &ts,
                &entry.summary,
            ],
        );
    }

    push_csv_row(
        &mut out,
        &[
            "attestation",
            &report.repo_name,
            &since_iso,
            &until_iso,
            "privacy",
            "aggregate_only",
            "true",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            &generated_iso,
            PRIVACY_ATTESTATION,
        ],
    );

    out
}

/// Escape text into a PDF 1.4 literal string using WinAnsi/ASCII-safe characters.
fn pdf_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\r' | '\n' | '\t' => out.push(' '),
            '—' | '–' => out.push('-'),
            '•' => out.push('*'),
            '‘' | '’' => out.push('\''),
            '“' | '”' => out.push('"'),
            '≥' => out.push_str(">="),
            '≤' => out.push_str("<="),
            'θ' => out.push_str("theta"),
            c if c.is_ascii() && (0x20..=0x7E).contains(&(c as u32)) => out.push(c),
            c if c.is_control() => {}
            _ => out.push('?'),
        }
    }
    out
}

fn fit_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn wrap_chars(text: &str, max_chars: usize) -> Vec<String> {
    if max_chars == 0 {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            if word.chars().count() > max_chars {
                let mut rest = word;
                while !rest.is_empty() {
                    let take = rest.chars().take(max_chars).collect::<String>();
                    let byte_len = take.len();
                    lines.push(take);
                    rest = &rest[byte_len..];
                }
            } else {
                current.push_str(word);
            }
        } else if current.chars().count() + 1 + word.chars().count() <= max_chars {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            if word.chars().count() > max_chars {
                let mut rest = word;
                while !rest.is_empty() {
                    let take = rest.chars().take(max_chars).collect::<String>();
                    let byte_len = take.len();
                    lines.push(take);
                    rest = &rest[byte_len..];
                }
            } else {
                current.push_str(word);
            }
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

struct PdfBuilder {
    pages: Vec<String>,
    current: String,
    y: f32,
    repo_label: String,
    period_label: String,
}

impl PdfBuilder {
    fn new(repo_label: String, period_label: String) -> Self {
        Self { pages: Vec::new(), current: String::new(), y: PDF_TOP_Y, repo_label, period_label }
    }

    fn text(&mut self, font: &str, size: f32, x: f32, y: f32, content: &str) {
        let escaped = pdf_escape(content);
        let _ = writeln!(
            self.current,
            "BT /{font} {size:.1} Tf 1 0 0 1 {x:.2} {y:.2} Tm ({escaped}) Tj ET"
        );
    }

    fn rgb_fill(&mut self, r: f32, g: f32, b: f32) {
        let _ = writeln!(self.current, "{r:.3} {g:.3} {b:.3} rg");
    }

    fn rgb_stroke(&mut self, r: f32, g: f32, b: f32) {
        let _ = writeln!(self.current, "{r:.3} {g:.3} {b:.3} RG");
    }

    fn rect_fill(&mut self, x: f32, y: f32, w: f32, h: f32) {
        let _ = writeln!(self.current, "{x:.2} {y:.2} {w:.2} {h:.2} re f");
    }

    fn line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, width: f32) {
        let _ = writeln!(self.current, "{width:.2} w {x1:.2} {y1:.2} m {x2:.2} {y2:.2} l S");
    }

    fn start_continuation_page(&mut self) {
        let finished = std::mem::take(&mut self.current);
        self.pages.push(finished);
        self.y = PDF_TOP_Y;
        self.rgb_fill(0.35, 0.42, 0.50);
        let header = format!(
            "Fogline Audit & Compliance Report | {} | {}",
            fit_chars(&self.repo_label, 32),
            self.period_label
        );
        self.text("F1", 8.0, PDF_MARGIN_X, self.y, &header);
        self.rgb_stroke(0.80, 0.84, 0.89);
        self.line(PDF_MARGIN_X, self.y - 6.0, PDF_MARGIN_X + PDF_CONTENT_W, self.y - 6.0, 0.6);
        self.rgb_fill(0.10, 0.14, 0.20);
        self.y -= 24.0;
    }

    fn ensure_space(&mut self, needed: f32) -> bool {
        if self.y - needed < PDF_BOTTOM_Y {
            self.start_continuation_page();
            true
        } else {
            false
        }
    }

    fn section_heading(&mut self, title: &str) {
        self.ensure_space(34.0);
        self.rgb_fill(0.08, 0.16, 0.28);
        self.text("F2", 11.5, PDF_MARGIN_X, self.y, title);
        self.rgb_stroke(0.16, 0.36, 0.62);
        self.line(PDF_MARGIN_X, self.y - 4.0, PDF_MARGIN_X + PDF_CONTENT_W, self.y - 4.0, 1.0);
        self.rgb_fill(0.10, 0.14, 0.20);
        self.y -= 18.0;
    }

    fn draw_module_table_header(&mut self) {
        self.rgb_fill(0.92, 0.95, 0.98);
        self.rect_fill(PDF_MARGIN_X, self.y - 4.0, PDF_CONTENT_W, 15.0);
        self.rgb_fill(0.12, 0.20, 0.32);
        self.text("F2", 8.0, PDF_MARGIN_X + 4.0, self.y, "Module Path");
        self.text("F2", 8.0, PDF_MARGIN_X + 204.0, self.y, "Crit");
        self.text("F2", 8.0, PDF_MARGIN_X + 236.0, self.y, "Experts");
        self.text("F2", 8.0, PDF_MARGIN_X + 282.0, self.y, "Floor");
        self.text("F2", 8.0, PDF_MARGIN_X + 322.0, self.y, "Review");
        self.text("F2", 8.0, PDF_MARGIN_X + 364.0, self.y, "Underst");
        self.text("F2", 8.0, PDF_MARGIN_X + 410.0, self.y, "Appr-Only");
        self.text("F2", 8.0, PDF_MARGIN_X + 462.0, self.y, "AI");
        self.text("F2", 8.0, PDF_MARGIN_X + 494.0, self.y, "Human");
        self.rgb_fill(0.10, 0.14, 0.20);
        self.y -= 16.0;
    }

    fn draw_audit_table_header(&mut self) {
        self.rgb_fill(0.92, 0.95, 0.98);
        self.rect_fill(PDF_MARGIN_X, self.y - 4.0, PDF_CONTENT_W, 15.0);
        self.rgb_fill(0.12, 0.20, 0.32);
        self.text("F2", 8.0, PDF_MARGIN_X + 4.0, self.y, "Timestamp (UTC)");
        self.text("F2", 8.0, PDF_MARGIN_X + 102.0, self.y, "Actor");
        self.text("F2", 8.0, PDF_MARGIN_X + 190.0, self.y, "Action");
        self.text("F2", 8.0, PDF_MARGIN_X + 278.0, self.y, "Target");
        self.text("F2", 8.0, PDF_MARGIN_X + 368.0, self.y, "Summary");
        self.rgb_fill(0.10, 0.14, 0.20);
        self.y -= 16.0;
    }

    fn finish(mut self) -> Vec<u8> {
        self.pages.push(self.current);
        let total_pages = self.pages.len();

        // Stamp page footers onto every page before serializing PDF objects.
        for (idx, stream) in self.pages.iter_mut().enumerate() {
            let page_num = idx + 1;
            let _ = writeln!(
                stream,
                "0.800 0.840 0.890 RG 0.50 w {PDF_MARGIN_X:.2} {:.2} m {:.2} {:.2} l S",
                PDF_FOOTER_Y + 12.0,
                PDF_MARGIN_X + PDF_CONTENT_W,
                PDF_FOOTER_Y + 12.0
            );
            let left = pdf_escape(
                "Fogline Audit & Compliance Report - Aggregate-only (no PII, individual scores, answers, or code)",
            );
            let right = pdf_escape(&format!("Page {page_num} of {total_pages}"));
            let _ = writeln!(
                stream,
                "0.350 0.420 0.500 rg BT /F1 7.5 Tf 1 0 0 1 {PDF_MARGIN_X:.2} {PDF_FOOTER_Y:.2} Tm ({left}) Tj ET"
            );
            let _ = writeln!(
                stream,
                "BT /F1 7.5 Tf 1 0 0 1 {:.2} {PDF_FOOTER_Y:.2} Tm ({right}) Tj ET",
                PDF_MARGIN_X + PDF_CONTENT_W - 56.0
            );
        }

        // Object numbering:
        // 1: Catalog, 2: Pages, 3: Font /F1 (Helvetica), 4: Font /F2 (Helvetica-Bold)
        // For page i (0..total_pages): stream = 5 + 2*i, page = 6 + 2*i
        let total_objects = 4 + total_pages * 2;
        let mut offsets = vec![0_usize; total_objects + 1];
        let mut pdf = Vec::with_capacity(4_096 * total_pages);

        pdf.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");

        let push_obj = |pdf: &mut Vec<u8>, offsets: &mut [usize], id: usize, body: &[u8]| {
            offsets[id] = pdf.len();
            let header = format!("{id} 0 obj\n");
            pdf.extend_from_slice(header.as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        };

        push_obj(&mut pdf, &mut offsets, 1, b"<< /Type /Catalog /Pages 2 0 R >>");

        let kids =
            (0..total_pages).map(|i| format!("{} 0 R", 6 + i * 2)).collect::<Vec<_>>().join(" ");
        let root_pages_dict = format!("<< /Type /Pages /Kids [ {kids} ] /Count {total_pages} >>");
        push_obj(&mut pdf, &mut offsets, 2, root_pages_dict.as_bytes());

        push_obj(
            &mut pdf,
            &mut offsets,
            3,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        );
        push_obj(
            &mut pdf,
            &mut offsets,
            4,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
        );

        for (i, stream) in self.pages.iter().enumerate() {
            let stream_id = 5 + i * 2;
            let page_id = 6 + i * 2;
            let stream_bytes = stream.as_bytes();
            let mut stream_obj = Vec::with_capacity(stream_bytes.len() + 64);
            let stream_hdr = format!("<< /Length {} >>\nstream\n", stream_bytes.len());
            stream_obj.extend_from_slice(stream_hdr.as_bytes());
            stream_obj.extend_from_slice(stream_bytes);
            stream_obj.extend_from_slice(b"endstream");
            push_obj(&mut pdf, &mut offsets, stream_id, &stream_obj);

            let page_obj = format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PDF_PAGE_WIDTH:.0} {PDF_PAGE_HEIGHT:.0}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {stream_id} 0 R >>"
            );
            push_obj(&mut pdf, &mut offsets, page_id, page_obj.as_bytes());
        }

        let xref_offset = pdf.len();
        let xref_hdr = format!("xref\n0 {}\n0000000000 65535 f \n", total_objects + 1);
        pdf.extend_from_slice(xref_hdr.as_bytes());
        for offset in offsets.iter().skip(1) {
            let entry = format!("{offset:010} 00000 n \n");
            pdf.extend_from_slice(entry.as_bytes());
        }

        let trailer = format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            total_objects + 1
        );
        pdf.extend_from_slice(trailer.as_bytes());
        pdf
    }
}

/// Render an aggregate-only [`ComplianceReportData`] as a valid multi-page PDF 1.4 document.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_pdf(report: &ComplianceReportData) -> Vec<u8> {
    let since_iso = format_unix_utc(report.period_since);
    let until_iso = format_unix_utc(report.period_until);
    let generated_iso = format_unix_utc(report.generated_at);
    let period_label = format!("{since_iso} to {until_iso}");

    let mut b = PdfBuilder::new(report.repo_name.clone(), period_label.clone());

    // Title banner.
    b.rgb_fill(0.08, 0.16, 0.28);
    b.rect_fill(PDF_MARGIN_X, b.y - 46.0, PDF_CONTENT_W, 56.0);
    b.rgb_fill(1.0, 1.0, 1.0);
    b.text("F2", 16.0, PDF_MARGIN_X + 14.0, b.y - 12.0, "Fogline Audit & Compliance Report");
    b.text(
        "F1",
        9.0,
        PDF_MARGIN_X + 14.0,
        b.y - 28.0,
        "Evidence of human review and understanding of AI-written code (aggregate-only)",
    );
    b.rgb_fill(0.10, 0.14, 0.20);
    b.y -= 64.0;

    // Metadata grid.
    b.text("F2", 9.0, PDF_MARGIN_X, b.y, "Repository:");
    b.text("F1", 9.0, PDF_MARGIN_X + 86.0, b.y, &fit_chars(&report.repo_name, 48));
    b.text("F2", 9.0, PDF_MARGIN_X + 300.0, b.y, "Generated:");
    b.text("F1", 9.0, PDF_MARGIN_X + 368.0, b.y, &generated_iso);
    b.y -= 14.0;

    b.text("F2", 9.0, PDF_MARGIN_X, b.y, "Period (UTC):");
    b.text("F1", 9.0, PDF_MARGIN_X + 86.0, b.y, &period_label);
    b.y -= 14.0;

    b.text("F2", 9.0, PDF_MARGIN_X, b.y, "Policy Thresholds:");
    let policy_line = format!(
        "expert >= {:.2} | critical >= {:.2} | min experts per critical module: {}",
        report.expert_threshold, report.critical_threshold, report.min_experts
    );
    b.text("F1", 9.0, PDF_MARGIN_X + 86.0, b.y, &policy_line);
    b.y -= 14.0;

    b.text("F2", 9.0, PDF_MARGIN_X, b.y, "Experts counted:");
    b.text("F1", 9.0, PDF_MARGIN_X + 86.0, b.y, CONSENTING_EXPERTS_NOTE);
    b.y -= 24.0;

    // Executive summary.
    b.section_heading("Executive Summary");
    let coverage_display = report.understanding_coverage.map_or_else(
        || "n/a (0 critical modules)".to_string(),
        |c| {
            format!(
                "{:.1}% ({}/{})",
                c * 100.0,
                report.covered_critical_modules,
                report.critical_modules
            )
        },
    );
    let summary_pairs = [
        (
            "Commits in period",
            report.commits_in_period.to_string(),
            "Total modules",
            report.total_modules.to_string(),
        ),
        (
            "AI-attributed lines",
            report.ai_lines.to_string(),
            "Critical modules",
            report.critical_modules.to_string(),
        ),
        (
            "Human-attributed lines",
            report.human_lines.to_string(),
            "Understanding coverage",
            coverage_display,
        ),
        (
            "Unknown-authorship lines",
            report.unknown_lines.to_string(),
            "AI line share",
            format!("{:.1}%", report.ai_share * 100.0),
        ),
        (
            "Human review signals",
            report.signals.human_review_total().to_string(),
            "Understanding signals",
            report.signals.understanding_total().to_string(),
        ),
        (
            "  Substantive reviews",
            report.signals.review_substantive.to_string(),
            "  Explain-back signals",
            report.signals.explain_back.to_string(),
        ),
        (
            "  Edited AI code",
            report.signals.edited_ai_code.to_string(),
            "  Teach-back signals",
            report.signals.teach_back.to_string(),
        ),
        (
            "  Answered questions",
            report.signals.answered_question.to_string(),
            "  Recorded decisions",
            report.signals.recorded_decision.to_string(),
        ),
        (
            "Approve-only signals",
            report.signals.approve_only.to_string(),
            "Incident fixes / Brief reads",
            format!("{} / {}", report.signals.incident_fix, report.signals.brief_read),
        ),
        (
            "Self-checks (created/done)",
            format!("{} / {}", report.self_checks_created, report.self_checks_completed),
            "Self-checks (pending/exp)",
            format!("{} / {}", report.self_checks_pending, report.self_checks_expired),
        ),
        (
            "Gate bypasses accepted",
            report.gate_bypasses_accepted.to_string(),
            "Gate bypasses rejected",
            report.gate_bypasses_rejected.to_string(),
        ),
    ];

    for (idx, (lk, lv, rk, rv)) in summary_pairs.iter().enumerate() {
        b.ensure_space(16.0);
        if idx % 2 == 0 {
            b.rgb_fill(0.97, 0.98, 0.99);
            b.rect_fill(PDF_MARGIN_X, b.y - 3.5, PDF_CONTENT_W, 13.5);
        }
        b.rgb_fill(0.20, 0.25, 0.32);
        b.text("F1", 8.5, PDF_MARGIN_X + 4.0, b.y, lk);
        b.rgb_fill(0.08, 0.14, 0.22);
        b.text("F2", 8.5, PDF_MARGIN_X + 150.0, b.y, lv);
        b.rgb_fill(0.20, 0.25, 0.32);
        b.text("F1", 8.5, PDF_MARGIN_X + 266.0, b.y, rk);
        b.rgb_fill(0.08, 0.14, 0.22);
        b.text("F2", 8.5, PDF_MARGIN_X + 410.0, b.y, rv);
        b.y -= 14.0;
    }
    b.y -= 10.0;

    // Module compliance table.
    b.section_heading("Module Compliance");
    if report.modules.is_empty() {
        b.ensure_space(16.0);
        b.rgb_fill(0.35, 0.42, 0.50);
        b.text("F1", 8.5, PDF_MARGIN_X + 4.0, b.y, "No modules recorded for this repository.");
        b.y -= 18.0;
    } else {
        b.draw_module_table_header();
        for (idx, m) in report.modules.iter().enumerate() {
            if b.ensure_space(14.0) {
                b.draw_module_table_header();
            }
            if idx % 2 == 1 {
                b.rgb_fill(0.97, 0.98, 0.99);
                b.rect_fill(PDF_MARGIN_X, b.y - 3.0, PDF_CONTENT_W, 12.5);
            }
            let floor = if !m.is_critical {
                "N/A"
            } else if m.meets_expert_floor {
                "PASS"
            } else {
                "GAP"
            };
            b.rgb_fill(0.10, 0.14, 0.20);
            b.text("F1", 7.8, PDF_MARGIN_X + 4.0, b.y, &fit_chars(&m.root_path, 42));
            b.text("F1", 7.8, PDF_MARGIN_X + 204.0, b.y, if m.is_critical { "Y" } else { "N" });
            b.text(
                "F1",
                7.8,
                PDF_MARGIN_X + 236.0,
                b.y,
                &format!("{}/{}", m.expert_count, m.min_experts),
            );
            b.text("F2", 7.8, PDF_MARGIN_X + 282.0, b.y, floor);
            b.text("F1", 7.8, PDF_MARGIN_X + 322.0, b.y, &m.review_signals.to_string());
            b.text("F1", 7.8, PDF_MARGIN_X + 364.0, b.y, &m.understanding_signals.to_string());
            b.text("F1", 7.8, PDF_MARGIN_X + 410.0, b.y, &m.approve_only_signals.to_string());
            b.text("F1", 7.8, PDF_MARGIN_X + 462.0, b.y, &m.ai_accepted_signals.to_string());
            b.text("F1", 7.8, PDF_MARGIN_X + 494.0, b.y, &m.human_authored_signals.to_string());
            b.y -= 13.0;
        }
        b.y -= 10.0;
    }

    // Sanitized audit log table.
    b.section_heading("Sanitized Audit Log");
    if report.audit_entries.is_empty() {
        b.ensure_space(16.0);
        b.rgb_fill(0.35, 0.42, 0.50);
        b.text(
            "F1",
            8.5,
            PDF_MARGIN_X + 4.0,
            b.y,
            "No audit log entries recorded for this repository and period.",
        );
        b.y -= 18.0;
    } else {
        b.draw_audit_table_header();
        for (idx, entry) in report.audit_entries.iter().enumerate() {
            let summary_lines = wrap_chars(&entry.summary, 36);
            let row_lines = summary_lines.len().max(1);
            #[allow(clippy::cast_precision_loss)]
            let row_height = (row_lines as f32) * 10.5 + 3.5;
            if b.ensure_space(row_height) {
                b.draw_audit_table_header();
            }
            if idx % 2 == 1 {
                b.rgb_fill(0.97, 0.98, 0.99);
                b.rect_fill(PDF_MARGIN_X, b.y - row_height + 9.5, PDF_CONTENT_W, row_height);
            }
            b.rgb_fill(0.10, 0.14, 0.20);
            b.text("F1", 7.5, PDF_MARGIN_X + 4.0, b.y, &format_unix_utc(entry.at));
            b.text("F1", 7.5, PDF_MARGIN_X + 102.0, b.y, &fit_chars(&entry.actor_ref, 20));
            b.text("F1", 7.5, PDF_MARGIN_X + 190.0, b.y, &fit_chars(&entry.action, 20));
            b.text("F1", 7.5, PDF_MARGIN_X + 278.0, b.y, &fit_chars(&entry.target, 20));
            for (line_idx, sline) in summary_lines.iter().enumerate() {
                #[allow(clippy::cast_precision_loss)]
                let line_y = b.y - (line_idx as f32) * 10.5;
                b.text("F1", 7.5, PDF_MARGIN_X + 368.0, line_y, sline);
            }
            b.y -= row_height;
        }
        b.y -= 10.0;
    }

    // Privacy attestation box.
    let attestation_lines = wrap_chars(PRIVACY_ATTESTATION, 102);
    #[allow(clippy::cast_precision_loss)]
    let box_h = 22.0 + (attestation_lines.len() as f32) * 10.5;
    b.ensure_space(box_h + 6.0);
    b.rgb_fill(0.94, 0.97, 0.95);
    b.rect_fill(PDF_MARGIN_X, b.y - box_h + 10.0, PDF_CONTENT_W, box_h);
    b.rgb_stroke(0.24, 0.55, 0.36);
    b.line(PDF_MARGIN_X, b.y - box_h + 10.0, PDF_MARGIN_X, b.y + 10.0, 2.5);
    b.rgb_fill(0.10, 0.30, 0.18);
    b.text("F2", 8.5, PDF_MARGIN_X + 10.0, b.y - 2.0, "Privacy Attestation");
    b.rgb_fill(0.15, 0.25, 0.18);
    for (i, line) in attestation_lines.iter().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let line_y = b.y - 14.0 - (i as f32) * 10.5;
        b.text("F1", 7.8, PDF_MARGIN_X + 10.0, line_y, line);
    }

    b.finish()
}

#[cfg(test)]
mod tests {
    use fogline_store::{
        ComplianceAuditEntry, ComplianceModuleRow, ComplianceReportData, ComplianceSignalCounts,
    };

    use super::{
        csv_escape_field, format_unix_utc, parse_period_bound, render_csv, render_pdf,
        resolve_period, wrap_chars,
    };

    fn sample_report(module_count: usize, audit_count: usize) -> ComplianceReportData {
        let modules = (0..module_count)
            .map(|i| ComplianceModuleRow {
                module_id: format!("mod-{i}"),
                root_path: format!("services/module-{i:03}"),
                name: format!("module-{i:03}"),
                language: "rust".to_string(),
                line_count: 250,
                criticality: if i % 2 == 0 { 0.75 } else { 0.20 },
                is_critical: i % 2 == 0,
                expert_count: u32::from(i % 4 == 0),
                min_experts: 2,
                meets_expert_floor: i % 2 != 0,
                review_signals: 3,
                understanding_signals: 2,
                approve_only_signals: 1,
                ai_accepted_signals: 4,
                human_authored_signals: 2,
            })
            .collect();
        let audit_entries = (0..audit_count)
            .map(|i| ComplianceAuditEntry {
                actor_ref: format!("actor:{i:012x}"),
                action: "gate_bypass".to_string(),
                target: format!("acme/api#{}", i + 1),
                summary:
                    "before.mode=hard_block; after.actor_role=lead; after.bypass_accepted=true"
                        .to_string(),
                at: 1_765_000_000 + i64::try_from(i).unwrap_or(0) * 60,
            })
            .collect();
        let signals = ComplianceSignalCounts {
            review_substantive: 5,
            explain_back: 3,
            teach_back: 2,
            approve_only: 4,
            authored_ai_accepted: 10,
            authored_human: 6,
            ..ComplianceSignalCounts::default()
        };
        ComplianceReportData {
            repo_id: "repo:api:1".to_string(),
            repo_name: "api".to_string(),
            period_since: 1_764_000_000,
            period_until: 1_766_592_000,
            generated_at: 1_766_592_100,
            expert_threshold: 0.6,
            critical_threshold: 0.5,
            min_experts: 2,
            commits_in_period: 12,
            ai_lines: 300,
            human_lines: 150,
            unknown_lines: 50,
            ai_share: 0.6,
            total_modules: module_count,
            critical_modules: module_count.div_ceil(2),
            covered_critical_modules: 0,
            understanding_coverage: if module_count == 0 { None } else { Some(0.0) },
            signals,
            self_checks_created: 4,
            self_checks_completed: 3,
            self_checks_pending: 1,
            self_checks_expired: 0,
            gate_bypasses_accepted: u64::try_from(audit_count).unwrap_or(0),
            gate_bypasses_rejected: 0,
            modules,
            audit_entries,
        }
    }

    /// Parse the PDF xref table and verify every single object offset points at `<id> 0 obj`.
    fn verify_pdf_structure(bytes: &[u8]) -> usize {
        assert!(bytes.starts_with(b"%PDF-1.4\n"), "missing PDF 1.4 header");
        let text = String::from_utf8_lossy(bytes);
        assert!(text.ends_with("%%EOF\n"), "missing %%EOF trailer");

        let startxref_pos = text.rfind("startxref\n").expect("startxref");
        let xref_offset_str =
            text[startxref_pos + "startxref\n".len()..].lines().next().expect("xref offset line");
        let xref_offset: usize = xref_offset_str.parse().expect("numeric startxref");
        assert!(bytes[xref_offset..].starts_with(b"xref\n"), "startxref does not point to xref");

        let xref_text = std::str::from_utf8(&bytes[xref_offset..]).expect("utf8 xref");
        let mut lines = xref_text.lines();
        assert_eq!(lines.next(), Some("xref"));
        let count_line = lines.next().expect("xref count line");
        let total: usize = count_line.split_whitespace().nth(1).expect("count").parse().expect("n");
        let free = lines.next().expect("free entry");
        assert_eq!(free, "0000000000 65535 f ");

        for id in 1..total {
            let entry = lines.next().expect("xref entry");
            assert_eq!(entry.len(), 19, "xref entry length (without LF): `{entry}`");
            assert!(entry.ends_with(" 00000 n "), "bad xref entry: `{entry}`");
            let offset: usize = entry[0..10].parse().expect("offset digits");
            let expected_prefix = format!("{id} 0 obj\n");
            assert!(
                bytes[offset..].starts_with(expected_prefix.as_bytes()),
                "object {id} offset {offset} does not start with `{expected_prefix:?}`"
            );
        }

        // Count `/Type /Page` entries (excluding `/Type /Pages`).
        text.matches("/Type /Page ").count()
    }

    #[test]
    fn date_parsing_and_formatting_round_trip() {
        let start = parse_period_bound("2026-12-01", false).expect("date start");
        let end = parse_period_bound("2026-12-01", true).expect("date end");
        assert_eq!(format_unix_utc(start), "2026-12-01T00:00:00Z");
        assert_eq!(format_unix_utc(end), "2026-12-01T23:59:59Z");

        let rfc = parse_period_bound("2026-12-15T12:30:45Z", false).expect("rfc3339 Z");
        assert_eq!(format_unix_utc(rfc), "2026-12-15T12:30:45Z");

        let offset = parse_period_bound("2026-12-15T15:30:45.123+03:00", false).expect("offset");
        assert_eq!(offset, rfc);

        let unix = parse_period_bound("1765000000", false).expect("unix");
        assert_eq!(unix, 1_765_000_000);

        // Leap year validation.
        assert!(parse_period_bound("2024-02-29", false).is_ok());
        assert!(parse_period_bound("2026-02-29", false).is_err());

        // Inverted period fails.
        assert!(resolve_period(Some("2026-12-10"), Some("2026-12-01"), 30, 1_800_000_000).is_err());

        // Default 30-day window.
        let (s, u) = resolve_period(None, None, 30, 1_765_000_000).expect("default 30d");
        assert_eq!(u, 1_765_000_000);
        assert_eq!(u - s, 30 * 86_400);
    }

    #[test]
    fn csv_neutralizes_formula_injection_but_preserves_plain_numbers() {
        assert_eq!(
            csv_escape_field("=HYPERLINK(\"http://evil\")"),
            "\"'=HYPERLINK(\"\"http://evil\"\")\""
        );
        assert_eq!(
            csv_escape_field(" =HYPERLINK(\"http://evil\")"),
            "\"' =HYPERLINK(\"\"http://evil\"\")\""
        );
        assert_eq!(csv_escape_field("+cmd|' /C calc'!A0"), "'+cmd|' /C calc'!A0");
        assert_eq!(csv_escape_field("@SUM(1+1)"), "'@SUM(1+1)");
        assert_eq!(csv_escape_field("-1+1"), "'-1+1");
        assert_eq!(csv_escape_field("\tleading"), "'\tleading");
        assert_eq!(csv_escape_field("\rleading"), "\"'\rleading\"");

        // Plain numeric values stay unprefixed.
        assert_eq!(csv_escape_field("0"), "0");
        assert_eq!(csv_escape_field("42.5"), "42.5");
        assert_eq!(csv_escape_field("-1"), "-1");
        assert_eq!(csv_escape_field("-3.14"), "-3.14");

        // Check rendered CSV uses CRLF and neutralizes formula payloads in module paths.
        let mut r = sample_report(1, 1);
        r.modules[0].root_path = "=SUM(A1:A2)".to_string();
        let csv = render_csv(&r);
        assert!(csv.contains("\r\n"));
        assert!(csv.contains(",'=SUM(A1:A2),"));
        assert!(csv.contains("attestation"));
    }

    #[test]
    fn pdf_has_exact_xref_offsets_and_paginates_large_reports() {
        let report = sample_report(60, 8);
        let bytes = render_pdf(&report);
        let pages = verify_pdf_structure(&bytes);
        assert!(pages >= 2, "expected multi-page PDF for 60 modules, got {pages}");
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("Fogline Audit & Compliance Report"));
        assert!(text.contains("Executive Summary"));
        assert!(text.contains("Module Compliance"));
        assert!(text.contains("Sanitized Audit Log"));
        assert!(text.contains("Privacy Attestation"));
        assert!(text.contains("services/module-059"));
        assert!(text.contains("actor:000000000007"));
    }

    #[test]
    fn wrap_chars_splits_long_words_after_existing_line_without_truncating() {
        let lines = wrap_chars("ok ABCDEFGHIJKLMNOP", 6);
        assert_eq!(lines, vec!["ok", "ABCDEF", "GHIJKL", "MNOP"]);
    }

    #[test]
    fn pdf_escapes_special_characters_without_breaking_structure() {
        let mut report = sample_report(1, 1);
        report.repo_name = "acme/(api)\\test".to_string();
        report.audit_entries[0].summary = "mode=hard_block (rule) \\ — θ ≥ 0.60".to_string();
        let bytes = render_pdf(&report);
        let pages = verify_pdf_structure(&bytes);
        assert_eq!(pages, 1);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("acme/\\(api\\)\\\\test"));
        assert!(text.contains("theta >= 0.60"));
    }
}
