//! `fogline hook`: non-blocking agent hooks for Claude Code, Cursor, Copilot, and Codex.
//!
//! Supported invocations:
//! - `fogline hook install <agent> [PATH]`
//! - `fogline hook <agent> --event <post-edit|stop> [PATH]`
//!
//! Privacy and non-blocking invariants:
//! - Runtime hooks (`post-edit`, `stop`) always fail open and exit `0` quickly.
//! - Source code is never written to session logs; only file paths, changed line counts,
//!   timestamps, and agent names are recorded under git-ignored `.fogline/hooks/sessions/`.
//! - When Git AI (`git-ai`) is installed, `post-edit` skips recording so attribution isn't
//!   duplicated.
//! - `stop` stays silent below the resolved `hooks.teach_back_min_lines` threshold unless a
//!   critical module was touched, and never blocks the agent.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::Args;
use fogline_core::Policy;
use fogline_store::SqliteStore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::glob::{glob_match, normalize_rel_path};
use crate::policy_cmd::load_repo_policy_or_default;
use crate::scan::ignore_state_dir;

/// Maximum bytes read from stdin on a hook invocation.
const MAX_STDIN_BYTES: u64 = 1_048_576;
/// Maximum time spent waiting for stdin before failing open.
const STDIN_TIMEOUT: Duration = Duration::from_millis(250);
/// Maximum session JSONL file size read by `stop` to keep latency bounded.
const MAX_SESSION_BYTES: u64 = 4 * 1_048_576;
/// Maximum length of a sanitized session ID filename stem.
const MAX_SESSION_ID_LEN: usize = 64;

/// CLI arguments for `fogline hook`.
#[derive(Debug, Args)]
pub struct HookCliArgs {
    /// Either `install` or an agent name (`claude-code`, `cursor`, `copilot`, `codex`).
    #[arg(value_name = "AGENT_OR_INSTALL")]
    pub first: String,
    /// Agent name (when using `install`) or repository path (when running an event).
    #[arg(value_name = "AGENT_OR_PATH")]
    pub second: Option<String>,
    /// Repository path when running `fogline hook install <agent> [PATH]`.
    #[arg(value_name = "PATH")]
    pub third: Option<PathBuf>,
    /// Hook event (`post-edit`, `stop`, or `install`).
    #[arg(long)]
    pub event: Option<String>,
}

/// Supported AI coding agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookAgent {
    /// Anthropic Claude Code (`.claude/settings.json`).
    ClaudeCode,
    /// Cursor IDE (`.cursor/hooks.json`).
    Cursor,
    /// GitHub Copilot (`.github/hooks/fogline.json`).
    Copilot,
    /// `OpenAI` Codex (`.codex/hooks.json`).
    Codex,
}

impl HookAgent {
    /// Parse an agent identifier from CLI input.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported agent names.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude-code" => Ok(Self::ClaudeCode),
            "cursor" => Ok(Self::Cursor),
            "copilot" => Ok(Self::Copilot),
            "codex" => Ok(Self::Codex),
            other => bail!(
                "unsupported agent `{other}` (expected one of: claude-code, cursor, copilot, codex)"
            ),
        }
    }

    /// Canonical CLI identifier for this agent.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::Copilot => "copilot",
            Self::Codex => "codex",
        }
    }

    /// Repository-relative path where `fogline hook install` writes this agent's hook config.
    #[must_use]
    pub const fn config_rel_path(self) -> &'static str {
        match self {
            Self::ClaudeCode => ".claude/settings.json",
            Self::Cursor => ".cursor/hooks.json",
            Self::Copilot => ".github/hooks/fogline.json",
            Self::Codex => ".codex/hooks.json",
        }
    }

    fn post_edit_command(self) -> String {
        format!("fogline hook {} --event post-edit", self.as_str())
    }

    fn stop_command(self) -> String {
        format!("fogline hook {} --event stop", self.as_str())
    }

    /// Merge Fogline's hook entries into an existing agent config JSON value idempotently,
    /// preserving all unrelated user settings and hooks.
    ///
    /// # Errors
    ///
    /// Returns an error if the existing document is not a JSON object or has a non-object
    /// `hooks` field or non-array event bucket.
    pub fn merge_config(self, doc: &mut Value) -> Result<()> {
        let root = doc.as_object_mut().context("hook config root must be a JSON object")?;
        if matches!(self, Self::Cursor | Self::Copilot) {
            root.entry("version".to_string()).or_insert_with(|| json!(1));
        }

        let hooks_val = root.entry("hooks".to_string()).or_insert_with(|| json!({}));
        let hooks = hooks_val.as_object_mut().context("`hooks` field must be a JSON object")?;

        let post_cmd = self.post_edit_command();
        let stop_cmd = self.stop_command();

        match self {
            Self::ClaudeCode => {
                insert_hook_entry(
                    hooks,
                    "PostToolUse",
                    &post_cmd,
                    json!({
                        "matcher": "Write|Edit",
                        "hooks": [{
                            "type": "command",
                            "command": post_cmd,
                            "async": true
                        }]
                    }),
                )?;
                insert_hook_entry(
                    hooks,
                    "Stop",
                    &stop_cmd,
                    json!({
                        "hooks": [{
                            "type": "command",
                            "command": stop_cmd
                        }]
                    }),
                )?;
            }
            Self::Cursor => {
                insert_hook_entry(
                    hooks,
                    "afterFileEdit",
                    &post_cmd,
                    json!({ "command": post_cmd }),
                )?;
                insert_hook_entry(hooks, "stop", &stop_cmd, json!({ "command": stop_cmd }))?;
            }
            Self::Copilot => {
                insert_hook_entry(
                    hooks,
                    "postToolUse",
                    &post_cmd,
                    json!({
                        "type": "command",
                        "bash": post_cmd,
                        "powershell": post_cmd
                    }),
                )?;
                insert_hook_entry(
                    hooks,
                    "sessionEnd",
                    &stop_cmd,
                    json!({
                        "type": "command",
                        "bash": stop_cmd,
                        "powershell": stop_cmd
                    }),
                )?;
            }
            Self::Codex => {
                insert_hook_entry(
                    hooks,
                    "PostToolUse",
                    &post_cmd,
                    json!({
                        "matcher": "apply_patch|Edit|Write",
                        "hooks": [{
                            "type": "command",
                            "command": post_cmd
                        }]
                    }),
                )?;
                insert_hook_entry(
                    hooks,
                    "Stop",
                    &stop_cmd,
                    json!({
                        "hooks": [{
                            "type": "command",
                            "command": stop_cmd
                        }]
                    }),
                )?;
            }
        }
        Ok(())
    }
}

fn insert_hook_entry(
    hooks: &mut Map<String, Value>,
    event_key: &str,
    command: &str,
    entry: Value,
) -> Result<()> {
    let bucket = hooks.entry(event_key.to_string()).or_insert_with(|| json!([]));
    let arr = bucket
        .as_array_mut()
        .with_context(|| format!("`hooks.{event_key}` must be a JSON array"))?;
    if !arr.iter().any(|item| value_contains_command(item, command)) {
        arr.push(entry);
    }
    Ok(())
}

fn value_contains_command(value: &Value, command: &str) -> bool {
    match value {
        Value::Object(map) => {
            for key in ["command", "bash", "powershell"] {
                if map.get(key).and_then(Value::as_str) == Some(command) {
                    return true;
                }
            }
            map.get("hooks")
                .and_then(Value::as_array)
                .is_some_and(|nested| nested.iter().any(|v| value_contains_command(v, command)))
        }
        Value::Array(items) => items.iter().any(|v| value_contains_command(v, command)),
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HookInvocation {
    Install { agent: HookAgent, repo_path: PathBuf },
    PostEdit { agent: HookAgent, repo_path: PathBuf },
    Stop { agent: HookAgent, repo_path: PathBuf },
}

fn parse_invocation(args: &HookCliArgs) -> Result<HookInvocation> {
    if args.first.eq_ignore_ascii_case("install") {
        if let Some(ev) = &args.event
            && !ev.eq_ignore_ascii_case("install")
        {
            bail!(
                "unexpected `--event {ev}` with `install`; use `fogline hook <agent> --event {ev}`"
            );
        }
        let raw_agent = args.second.as_deref().context(
            "missing agent name; usage: `fogline hook install <claude-code|cursor|copilot|codex> [PATH]`",
        )?;
        let agent = HookAgent::parse(raw_agent)?;
        let repo_path = args.third.clone().unwrap_or_else(|| PathBuf::from("."));
        return Ok(HookInvocation::Install { agent, repo_path });
    }

    if args.third.is_some() {
        bail!(
            "unexpected extra argument; usage: `fogline hook <agent> --event <post-edit|stop> [PATH]`"
        );
    }

    let agent = HookAgent::parse(&args.first)?;
    let repo_path = args.second.as_deref().map_or_else(|| PathBuf::from("."), PathBuf::from);
    let event = args.event.as_deref().map(str::trim).map(str::to_ascii_lowercase);

    match event.as_deref() {
        Some("install") => Ok(HookInvocation::Install { agent, repo_path }),
        Some("post-edit") => Ok(HookInvocation::PostEdit { agent, repo_path }),
        Some("stop") => Ok(HookInvocation::Stop { agent, repo_path }),
        Some(other) => {
            bail!("unknown hook event `{other}` (expected `post-edit`, `stop`, or `install`)")
        }
        None => bail!(
            "missing `--event <post-edit|stop>`; to install hooks run `fogline hook install {}`",
            agent.as_str()
        ),
    }
}

/// Code-free record appended to `.fogline/hooks/sessions/<session_id>.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct HookEditEvent {
    ts: i64,
    agent: String,
    file: String,
    changed_lines: u64,
}

/// Execute a `fogline hook` command.
///
/// `install` surfaces configuration and I/O errors directly. Runtime events (`post-edit`,
/// `stop`) always fail open and return `Ok(())` so they never block an AI coding agent.
///
/// # Errors
///
/// Returns an error for invalid CLI usage or when `install` fails to read/parse/write the
/// target agent's configuration file.
pub fn run_hook_command(args: &HookCliArgs) -> Result<()> {
    match parse_invocation(args)? {
        HookInvocation::Install { agent, repo_path } => {
            let written = install_hook(agent, &repo_path)?;
            println!("Installed {} hooks in `{}`", agent.as_str(), written.display());
            Ok(())
        }
        HookInvocation::PostEdit { agent, repo_path } => {
            let stdin = read_stdin_bounded();
            let now = unix_now_secs();
            let _ = handle_post_edit(agent, &repo_path, &stdin, now, is_git_ai_installed());
            Ok(())
        }
        HookInvocation::Stop { agent, repo_path } => {
            let stdin = read_stdin_bounded();
            if let Some(message) = handle_stop(&repo_path, &stdin) {
                println!("{}", render_stop_output(agent, &message));
            }
            Ok(())
        }
    }
}

/// Install or idempotently update `agent`'s hook configuration inside `repo_path`.
///
/// # Errors
///
/// Returns an error if an existing configuration file cannot be read or contains invalid JSON,
/// or if writing the updated file fails.
pub fn install_hook(agent: HookAgent, repo_path: &Path) -> Result<PathBuf> {
    let target = repo_path.join(agent.config_rel_path());
    let mut doc = if target.exists() {
        let raw = fs::read_to_string(&target).with_context(|| {
            format!("failed to read existing hook config `{}`", target.display())
        })?;
        if raw.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&raw).with_context(|| {
                format!("existing hook config `{}` is not valid JSON", target.display())
            })?
        }
    } else {
        json!({})
    };

    agent.merge_config(&mut doc)?;

    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory `{}`", parent.display()))?;
    }

    let mut rendered =
        serde_json::to_string_pretty(&doc).context("failed to serialize hook config")?;
    rendered.push('\n');
    fs::write(&target, rendered)
        .with_context(|| format!("failed to write hook config `{}`", target.display()))?;
    Ok(target)
}

fn handle_post_edit(
    agent: HookAgent,
    repo_path: &Path,
    stdin: &[u8],
    now_ts: i64,
    git_ai_installed: bool,
) -> Result<()> {
    if git_ai_installed {
        return Ok(());
    }
    let payload: Value = match serde_json::from_slice(stdin) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let edits: Vec<(String, u64)> = match extract_apply_patch(&payload) {
        Some(patch) => parse_apply_patch(patch)
            .into_iter()
            .filter_map(|(file, lines)| Some((relativize_to_repo(&file, repo_path)?, lines)))
            .collect(),
        None => extract_file_path(&payload, repo_path)
            .map(|file| (file, extract_changed_lines(&payload)))
            .into_iter()
            .collect(),
    };
    // Edits outside the repository say nothing about its modules.
    let edits: Vec<(String, u64)> =
        edits.into_iter().filter(|(file, _)| is_inside_repo(file)).collect();
    if edits.is_empty() {
        return Ok(());
    }
    let session_id = extract_session_id(&payload);

    let state_dir = repo_path.join(".fogline");
    ignore_state_dir(&state_dir)?;
    let sessions_dir = state_dir.join("hooks").join("sessions");
    fs::create_dir_all(&sessions_dir)
        .with_context(|| format!("failed to create `{}`", sessions_dir.display()))?;

    let log_path = sessions_dir.join(format!("{session_id}.jsonl"));
    let mut lines = String::new();
    for (file, changed_lines) in edits {
        let event =
            HookEditEvent { ts: now_ts, agent: agent.as_str().to_string(), file, changed_lines };
        lines.push_str(&serde_json::to_string(&event)?);
        lines.push('\n');
    }
    append_private_file(&log_path, &lines)?;
    Ok(())
}

/// A relative path that stays inside the repository (no absolute path, no `..` segment).
fn is_inside_repo(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains(':')
        && !rel.split('/').any(|seg| seg == "..")
}

/// The patch text of a Codex `apply_patch` call (`tool_input.command`), if this is one.
fn extract_apply_patch(payload: &Value) -> Option<&str> {
    let input = payload.get("tool_input")?;
    let command = match input.get("command")? {
        Value::String(s) => s.as_str(),
        // Some Codex builds pass the argv form: `["apply_patch", "<patch>"]`.
        Value::Array(items) => items.iter().rev().find_map(Value::as_str)?,
        _ => return None,
    };
    command.contains("*** Begin Patch").then_some(command)
}

/// Changed-line counts per file in a Codex `apply_patch` envelope. Only the counts are kept:
/// the patch text itself is dropped once counted.
fn parse_apply_patch(patch: &str) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = Vec::new();
    for line in patch.lines() {
        let header = ["*** Add File: ", "*** Update File: ", "*** Delete File: "]
            .iter()
            .find_map(|prefix| line.strip_prefix(prefix));
        if let Some(path) = header {
            out.push((path.trim().to_string(), 0));
        } else if let Some(path) = line.strip_prefix("*** Move to: ") {
            if let Some(last) = out.last_mut() {
                last.0 = path.trim().to_string();
            }
        } else if line.starts_with("***") {
            // `*** Begin Patch`, `*** End Patch`, `*** End of File`.
        } else if (line.starts_with('+') || line.starts_with('-'))
            && let Some(last) = out.last_mut()
        {
            last.1 = last.1.saturating_add(1);
        }
    }
    out
}

fn handle_stop(repo_path: &Path, stdin: &[u8]) -> Option<String> {
    let payload = serde_json::from_slice::<Value>(stdin).ok().unwrap_or(Value::Null);
    let session_id = extract_session_id(&payload);
    let log_path = repo_path
        .join(".fogline")
        .join("hooks")
        .join("sessions")
        .join(format!("{session_id}.jsonl"));

    // Claude Code and Codex fire `Stop` at the end of every turn: offer once per session.
    let offered_marker = log_path.with_extension("offered");
    if offered_marker.exists() {
        return None;
    }
    let events = read_session_events(&log_path);
    if events.is_empty() {
        return None;
    }

    let total_lines = events.iter().fold(0_u64, |acc, ev| acc.saturating_add(ev.changed_lines));
    let touched_files: BTreeSet<String> = events.into_iter().map(|ev| ev.file).collect();

    let policy = load_repo_policy_or_default(repo_path)
        .map_or_else(|_| Policy::default(), |resolved| resolved.policy);
    let threshold = u64::from(policy.hooks.teach_back_min_lines);

    let critical_files = find_critical_files(repo_path, &touched_files, &policy);
    if total_lines < threshold && critical_files.is_empty() {
        return None;
    }

    // If the marker can't be written, offer anyway: repeating the offer beats losing it.
    let _ = append_private_file(&offered_marker, "");
    Some(format_teach_back_offer(total_lines, threshold, &critical_files))
}

/// Render a teach-back offer the way `agent` shows it to the user without blocking.
///
/// Claude Code only shows a `Stop` hook's plain stdout in transcript mode, and Codex rejects plain
/// text from `Stop`, so both get `{"systemMessage": ...}`, which each surfaces as a notice and
/// which never asks the agent to continue. Cursor and Copilot get plain text: their stop events
/// either ignore output or would turn a JSON `followup_message` into a new prompt.
fn render_stop_output(agent: HookAgent, message: &str) -> String {
    match agent {
        HookAgent::ClaudeCode | HookAgent::Codex => json!({ "systemMessage": message }).to_string(),
        HookAgent::Cursor | HookAgent::Copilot => message.to_string(),
    }
}

fn format_teach_back_offer(total_lines: u64, threshold: u64, critical_files: &[String]) -> String {
    let reason = if critical_files.is_empty() {
        format!("{total_lines} changed lines in this session (threshold: {threshold})")
    } else {
        let preview: Vec<&str> = critical_files.iter().take(3).map(String::as_str).collect();
        let extra = critical_files.len().saturating_sub(preview.len());
        let list = if extra > 0 {
            format!("{} (+{extra} more)", preview.join(", "))
        } else {
            preview.join(", ")
        };
        if total_lines >= threshold {
            format!(
                "{total_lines} changed lines (threshold: {threshold}) and critical module touched: {list}"
            )
        } else {
            format!("critical module touched: {list} ({total_lines} changed lines)")
        }
    };

    format!(
        "Fogline teach-back (optional, ~2 min): {reason}.\n\
         Run `fogline check` for a private self-check on what changed.\n\
         Skipping is always allowed and costs nothing."
    )
}

fn find_critical_files(
    repo_path: &Path,
    touched_files: &BTreeSet<String>,
    policy: &Policy,
) -> Vec<String> {
    let mut critical: BTreeSet<String> = BTreeSet::new();

    for file in touched_files {
        if policy.scoring.critical_paths.iter().any(|pat| glob_match(pat, file)) {
            critical.insert(file.clone());
        }
    }

    let db_path = repo_path.join(".fogline").join("fogline.db");
    if db_path.is_file() {
        let db_critical_roots =
            load_critical_module_roots(repo_path, &db_path, policy.scoring.critical_threshold);
        for file in touched_files {
            if critical.contains(file) {
                continue;
            }
            if db_critical_roots.iter().any(|root| file_in_module(file, root)) {
                critical.insert(file.clone());
            }
        }
    }

    critical.into_iter().collect()
}

fn file_in_module(file: &str, module_root: &str) -> bool {
    let root = normalize_rel_path(module_root);
    if root.is_empty() || root == "." {
        return true;
    }
    file == root || file.strip_prefix(&root).is_some_and(|rest| rest.starts_with('/'))
}

fn load_critical_module_roots(
    repo_path: &Path,
    db_path: &Path,
    critical_threshold: f64,
) -> Vec<String> {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
        return Vec::new();
    };
    let canonical_root = repo_path
        .canonicalize()
        .unwrap_or_else(|_| repo_path.to_path_buf())
        .to_string_lossy()
        .into_owned();

    rt.block_on(async move {
        let Ok(store) = SqliteStore::open_path(db_path).await else {
            return Vec::new();
        };
        let Ok(Some(repo)) = store.get_repo_by_root_path(&canonical_root).await else {
            return Vec::new();
        };
        let Ok(modules) = store.list_repo_modules(&repo.id).await else {
            return Vec::new();
        };
        modules
            .into_iter()
            .filter(|m| m.criticality >= critical_threshold)
            .map(|m| m.root_path)
            .collect()
    })
}

fn read_session_events(path: &Path) -> Vec<HookEditEvent> {
    let Ok(meta) = fs::metadata(path) else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() > MAX_SESSION_BYTES {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            serde_json::from_str::<HookEditEvent>(trimmed).ok()
        })
        .collect()
}

fn extract_session_id(payload: &Value) -> String {
    for key in ["session_id", "sessionId", "conversation_id", "conversationId"] {
        if let Some(raw) = payload.get(key).and_then(Value::as_str) {
            let cleaned = sanitize_session_id(raw);
            if !cleaned.is_empty() {
                return cleaned;
            }
        }
    }
    "default".to_string()
}

/// Sanitize an untrusted session identifier so it is always a single safe filename component
/// inside `.fogline/hooks/sessions/`.
pub(crate) fn sanitize_session_id(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_SESSION_ID_LEN));
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            cleaned.push(ch);
        } else {
            cleaned.push('_');
        }
    }
    let trimmed = cleaned.trim_matches(|c| c == '_' || c == '-');
    if trimmed.is_empty() {
        return "default".to_string();
    }
    if trimmed.len() <= MAX_SESSION_ID_LEN {
        trimmed.to_string()
    } else {
        // Preserve readability while avoiding collisions between distinct long session IDs.
        let prefix = &trimmed[..47];
        let hash = fnv1a64(raw.as_bytes());
        format!("{prefix}-{hash:016x}")
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    bytes.iter().fold(OFFSET, |hash, &b| (hash ^ u64::from(b)).wrapping_mul(PRIME))
}

fn tool_args_object(payload: &Value) -> Option<Value> {
    for key in ["tool_input", "toolInput", "toolArgs"] {
        let Some(val) = payload.get(key) else { continue };
        match val {
            Value::Object(_) => return Some(val.clone()),
            Value::String(s) => {
                if let Ok(parsed) = serde_json::from_str::<Value>(s)
                    && parsed.is_object()
                {
                    return Some(parsed);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_file_path(payload: &Value, repo_path: &Path) -> Option<String> {
    let nested = tool_args_object(payload);
    let sources = [Some(payload), nested.as_ref()];
    for src in sources.into_iter().flatten() {
        for key in ["file_path", "filePath", "path", "file"] {
            if let Some(raw) = src.get(key).and_then(Value::as_str) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return relativize_to_repo(trimmed, repo_path);
                }
            }
        }
    }
    None
}

/// `raw_path` relative to the repository root, or `None` for an absolute path outside it.
fn relativize_to_repo(raw_path: &str, repo_path: &Path) -> Option<String> {
    let norm_file = raw_path.replace('\\', "/");
    for candidate_root in
        [repo_path.canonicalize().ok(), Some(repo_path.to_path_buf())].into_iter().flatten()
    {
        let root_str = candidate_root.to_string_lossy().replace('\\', "/");
        let root_trimmed = root_str.trim_end_matches('/');
        if root_trimmed.is_empty() {
            continue;
        }
        let stripped = strip_path_prefix(&norm_file, root_trimmed);
        if let Some(rel) = stripped {
            return Some(normalize_rel_path(rel));
        }
    }
    let bytes = norm_file.as_bytes();
    let is_absolute = norm_file.starts_with('/')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':');
    (!is_absolute).then(|| normalize_rel_path(&norm_file))
}

fn strip_path_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    // Handle case-insensitive Windows drive letters while keeping POSIX exact.
    #[cfg(windows)]
    let matches_prefix = path.len() >= prefix.len()
        && path.is_char_boundary(prefix.len())
        && path[..prefix.len()].eq_ignore_ascii_case(prefix);
    #[cfg(not(windows))]
    let matches_prefix = path.starts_with(prefix);

    if !matches_prefix {
        return None;
    }
    let rest = &path[prefix.len()..];
    if rest.is_empty() { Some("") } else { rest.strip_prefix('/') }
}

fn extract_changed_lines(payload: &Value) -> u64 {
    let nested = tool_args_object(payload);
    let sources = [Some(payload), nested.as_ref()];

    for src in sources.into_iter().flatten() {
        for key in ["changed_lines", "changedLines", "lines_changed", "linesChanged"] {
            if let Some(n) = src.get(key).and_then(Value::as_u64) {
                return n;
            }
        }
    }

    for src in sources.into_iter().flatten() {
        if let Some(edits) = src.get("edits").and_then(Value::as_array) {
            let mut total = 0_u64;
            for edit in edits {
                total = total.saturating_add(count_edit_object_lines(edit));
            }
            return total;
        }
        let direct = count_edit_object_lines(src);
        if direct > 0 {
            return direct;
        }
        for key in ["content", "file_text", "new_content"] {
            if let Some(text) = src.get(key).and_then(Value::as_str) {
                return text.lines().count() as u64;
            }
        }
    }

    0
}

fn count_edit_object_lines(obj: &Value) -> u64 {
    for (old_key, new_key) in [("old_string", "new_string"), ("old_str", "new_str")] {
        let old = obj.get(old_key).and_then(Value::as_str);
        let new = obj.get(new_key).and_then(Value::as_str);
        if old.is_some() || new.is_some() {
            return count_replacement_lines(old.unwrap_or(""), new.unwrap_or(""));
        }
    }
    0
}

fn count_replacement_lines(old: &str, new: &str) -> u64 {
    if old == new {
        return 0;
    }
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();

    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut suffix = 0;
    while suffix < old_lines.len() - prefix
        && suffix < new_lines.len() - prefix
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let removed = old_lines.len().saturating_sub(prefix + suffix);
    let added = new_lines.len().saturating_sub(prefix + suffix);
    (removed + added) as u64
}

fn append_private_file(path: &Path, line: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to open `{}`", path.display()))?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.write_all(line.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("failed to open `{}`", path.display()))?;
        file.write_all(line.as_bytes())?;
    }
    Ok(())
}

/// Detect whether Git AI (`git-ai`) is installed.
///
/// Respects the `FOGLINE_GIT_AI_INSTALLED` environment variable override (`1`/`true`/`yes` or
/// `0`/`false`/`no`) for deterministic testing; otherwise scans `PATH` without spawning a
/// subprocess.
#[must_use]
pub fn is_git_ai_installed() -> bool {
    if let Ok(val) = std::env::var("FOGLINE_GIT_AI_INSTALLED") {
        match val.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => return true,
            "0" | "false" | "no" => return false,
            _ => {}
        }
    }

    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };

    #[cfg(windows)]
    let candidates = ["git-ai.exe", "git-ai.cmd", "git-ai.bat", "git-ai"];
    #[cfg(not(windows))]
    let candidates = ["git-ai"];

    for dir in std::env::split_paths(&path_var) {
        for name in candidates {
            if dir.join(name).is_file() {
                return true;
            }
        }
    }
    false
}

fn read_stdin_bounded() -> Vec<u8> {
    if io::stdin().is_terminal() {
        return Vec::new();
    }
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = io::stdin().take(MAX_STDIN_BYTES).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    rx.recv_timeout(STDIN_TIMEOUT).unwrap_or_default()
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("fogline-hook-unit-{name}-{}-{seq}", std::process::id()));
            if dir.exists() {
                let _ = fs::remove_dir_all(&dir);
            }
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sanitize_session_id_blocks_traversal_and_bounds_length() {
        assert_eq!(sanitize_session_id("../../etc/passwd"), "etc_passwd");
        assert_eq!(sanitize_session_id("..\\..\\secret"), "secret");
        assert_eq!(sanitize_session_id("///...///"), "default");
        assert_eq!(sanitize_session_id("sess_abc-123"), "sess_abc-123");

        let long_a = format!("{}a", "x".repeat(100));
        let long_b = format!("{}b", "x".repeat(100));
        let sa = sanitize_session_id(&long_a);
        let sb = sanitize_session_id(&long_b);
        assert_eq!(sa.len(), MAX_SESSION_ID_LEN);
        assert_eq!(sb.len(), MAX_SESSION_ID_LEN);
        assert_ne!(sa, sb);
    }

    #[test]
    fn count_replacement_lines_ignores_unchanged_context() {
        let old = "a\nb\nc\nd\n";
        let new = "a\nB\nc\nd\n";
        assert_eq!(count_replacement_lines(old, new), 2);
        assert_eq!(count_replacement_lines(old, old), 0);
        assert_eq!(count_replacement_lines("", "x\ny\nz\n"), 3);
    }

    #[test]
    fn install_is_idempotent_and_preserves_existing_hooks_for_all_agents() {
        for agent in
            [HookAgent::ClaudeCode, HookAgent::Cursor, HookAgent::Copilot, HookAgent::Codex]
        {
            let dir = TempDir::new(agent.as_str());
            let target = dir.0.join(agent.config_rel_path());
            fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
            fs::write(
                &target,
                r#"{"custom": true, "hooks": {"ExistingEvent": [{"command": "echo hi"}]}}"#,
            )
            .expect("seed existing config");

            install_hook(agent, &dir.0).expect("first install");
            let first = fs::read_to_string(&target).expect("read first");
            install_hook(agent, &dir.0).expect("second install");
            let second = fs::read_to_string(&target).expect("read second");
            assert_eq!(first, second, "install must be idempotent for {}", agent.as_str());

            let parsed: Value = serde_json::from_str(&second).expect("parse json");
            assert_eq!(parsed["custom"], json!(true));
            assert_eq!(parsed["hooks"]["ExistingEvent"][0]["command"], json!("echo hi"));
            if matches!(agent, HookAgent::Cursor | HookAgent::Copilot) {
                assert_eq!(parsed["version"], json!(1));
            }
        }
    }

    #[test]
    fn post_edit_never_stores_source_code_and_skips_when_git_ai_installed() {
        let dir = TempDir::new("post-edit");
        let payload = serde_json::json!({
            "session_id": "../evil/sess-1",
            "tool_input": {
                "file_path": dir.0.join("src/auth/login.rs").to_string_lossy(),
                "old_string": "let secret = \"SUPER_SECRET_OLD\";\n",
                "new_string": "let secret = \"SUPER_SECRET_NEW\";\nlet extra = 1;\n"
            }
        });
        let bytes = serde_json::to_vec(&payload).expect("encode payload");

        handle_post_edit(HookAgent::ClaudeCode, &dir.0, &bytes, 1_700_000_000, true)
            .expect("skip when git-ai installed");
        assert!(!dir.0.join(".fogline/hooks/sessions").exists());

        handle_post_edit(HookAgent::ClaudeCode, &dir.0, &bytes, 1_700_000_000, false)
            .expect("record edit");
        let log_path = dir.0.join(".fogline/hooks/sessions/evil_sess-1.jsonl");
        let raw = fs::read_to_string(&log_path).expect("read session log");
        assert!(!raw.contains("SUPER_SECRET"), "session log leaked source code: {raw}");
        let ev: HookEditEvent = serde_json::from_str(raw.trim()).expect("parse log line");
        assert_eq!(ev.agent, "claude-code");
        assert_eq!(ev.file, "src/auth/login.rs");
        assert_eq!(ev.changed_lines, 3);
        assert_eq!(ev.ts, 1_700_000_000);
        assert!(dir.0.join(".fogline/.gitignore").is_file());
    }

    #[test]
    fn stop_respects_policy_threshold_and_critical_paths() {
        let dir = TempDir::new("stop");
        fs::write(
            dir.0.join(".fogline.yml"),
            "version: 1\nhooks:\n  teach_back_min_lines: 20\nscoring:\n  critical_paths: [\"src/auth/**\"]\n",
        )
        .expect("write policy");

        let small = serde_json::json!({
            "session_id": "s1",
            "file_path": "src/ui/button.rs",
            "changed_lines": 19
        });
        handle_post_edit(
            HookAgent::Cursor,
            &dir.0,
            &serde_json::to_vec(&small).expect("json"),
            10,
            false,
        )
        .expect("record small");
        assert!(
            handle_stop(&dir.0, br#"{"session_id":"s1"}"#).is_none(),
            "below threshold must stay silent"
        );

        let bump = serde_json::json!({
            "session_id": "s1",
            "file_path": "src/ui/button.rs",
            "changed_lines": 1
        });
        handle_post_edit(
            HookAgent::Cursor,
            &dir.0,
            &serde_json::to_vec(&bump).expect("json"),
            11,
            false,
        )
        .expect("record bump");
        let msg = handle_stop(&dir.0, br#"{"session_id":"s1"}"#).expect("offer teach-back");
        assert!(msg.contains("20 changed lines"), "{msg}");
        assert!(msg.contains("fogline check"), "{msg}");
        assert!(!msg.contains("teach_back"), "no MCP `teach_back` tool exists yet: {msg}");
        assert!(handle_stop(&dir.0, br#"{"session_id":"s1"}"#).is_none(), "offer once per session");

        let crit = serde_json::json!({
            "session_id": "s2",
            "file_path": "src/auth/token.rs",
            "changed_lines": 2
        });
        handle_post_edit(
            HookAgent::Codex,
            &dir.0,
            &serde_json::to_vec(&crit).expect("json"),
            12,
            false,
        )
        .expect("record critical");
        let crit_msg = handle_stop(&dir.0, br#"{"session_id":"s2"}"#).expect("offer on critical");
        assert!(crit_msg.contains("src/auth/token.rs"), "{crit_msg}");
    }

    #[test]
    fn parse_invocation_accepts_both_documented_forms() {
        let install = parse_invocation(&HookCliArgs {
            first: "install".into(),
            second: Some("claude-code".into()),
            third: Some(PathBuf::from("/tmp/repo")),
            event: None,
        })
        .expect("parse install");
        assert_eq!(
            install,
            HookInvocation::Install {
                agent: HookAgent::ClaudeCode,
                repo_path: PathBuf::from("/tmp/repo"),
            }
        );

        let event = parse_invocation(&HookCliArgs {
            first: "copilot".into(),
            second: Some("/tmp/repo".into()),
            third: None,
            event: Some("post-edit".into()),
        })
        .expect("parse event");
        assert_eq!(
            event,
            HookInvocation::PostEdit {
                agent: HookAgent::Copilot,
                repo_path: PathBuf::from("/tmp/repo"),
            }
        );

        assert!(
            parse_invocation(&HookCliArgs {
                first: "cursor".into(),
                second: None,
                third: None,
                event: None,
            })
            .is_err(),
            "bare agent name without --event should error"
        );
    }

    #[test]
    fn codex_apply_patch_records_each_file_without_patch_text() {
        let dir = TempDir::new("codex-patch");
        let patch = "*** Begin Patch\n*** Update File: src/auth/token.rs\n@@ fn issue()\n-let ttl = 60;\n+let ttl = SECRET_TTL;\n+audit();\n*** Add File: src/new.rs\n+fn new() {}\n*** Delete File: ../outside.rs\n*** End Patch\n";
        let payload = json!({
            "session_id": "cx-1",
            "tool_name": "apply_patch",
            "tool_input": { "command": patch }
        });
        handle_post_edit(
            HookAgent::Codex,
            &dir.0,
            &serde_json::to_vec(&payload).expect("json"),
            5,
            false,
        )
        .expect("record patch");
        let raw = fs::read_to_string(dir.0.join(".fogline/hooks/sessions/cx-1.jsonl"))
            .expect("session log");
        assert!(!raw.contains("SECRET_TTL"), "patch text leaked: {raw}");
        assert!(!raw.contains("outside.rs"), "file outside the repo recorded: {raw}");
        let events: Vec<HookEditEvent> =
            raw.lines().map(|l| serde_json::from_str(l).expect("event")).collect();
        let got: Vec<(&str, u64)> =
            events.iter().map(|e| (e.file.as_str(), e.changed_lines)).collect();
        assert_eq!(got, vec![("src/auth/token.rs", 3), ("src/new.rs", 1)]);

        // A Bash call matched by a broad matcher records nothing.
        let bash = json!({"session_id": "cx-2", "tool_input": {"command": "cargo test"}});
        handle_post_edit(
            HookAgent::Codex,
            &dir.0,
            &serde_json::to_vec(&bash).expect("json"),
            6,
            false,
        )
        .expect("bash");
        assert!(!dir.0.join(".fogline/hooks/sessions/cx-2.jsonl").exists());
    }

    #[test]
    fn edits_outside_the_repo_are_not_recorded() {
        let dir = TempDir::new("outside");
        for file in ["/etc/passwd", "../sibling/x.rs", "C:/Windows/x.rs"] {
            let payload = json!({"session_id": "out", "file_path": file, "changed_lines": 500});
            handle_post_edit(
                HookAgent::Cursor,
                &dir.0,
                &serde_json::to_vec(&payload).expect("json"),
                1,
                false,
            )
            .expect("skip");
        }
        assert!(!dir.0.join(".fogline/hooks/sessions/out.jsonl").exists());
    }

    #[test]
    fn stop_output_is_json_for_claude_code_and_codex_and_text_otherwise() {
        for agent in [HookAgent::ClaudeCode, HookAgent::Codex] {
            let out: Value =
                serde_json::from_str(&render_stop_output(agent, "hi")).expect("valid JSON");
            assert_eq!(out, json!({"systemMessage": "hi"}), "{}", agent.as_str());
        }
        for agent in [HookAgent::Cursor, HookAgent::Copilot] {
            assert_eq!(render_stop_output(agent, "hi"), "hi");
        }
    }

    #[test]
    fn copilot_stringified_tool_args_are_parsed() {
        let payload = serde_json::json!({
            "sessionId": "cp-1",
            "toolArgs": "{\"path\":\"src/lib.rs\",\"content\":\"fn a() {}\\nfn b() {}\\n\"}"
        });
        assert_eq!(extract_file_path(&payload, Path::new("/repo")), Some("src/lib.rs".to_string()));
        assert_eq!(extract_changed_lines(&payload), 2);
        assert_eq!(extract_session_id(&payload), "cp-1");
    }
}
