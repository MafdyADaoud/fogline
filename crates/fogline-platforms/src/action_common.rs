//! Shared Action/CI runner egress guard and local git readers.

use std::collections::BTreeMap;
use std::env;
use std::path::Path;
use std::process::Command;

use url::Url;

use crate::http_common::{extract_hunks_patch, validate_rel_path};
use crate::transport::{HttpRequest, HttpTransport, TransportFuture};
use crate::{ChangedFile, FileChangeStatus, PlatformError, RepoRef};

/// Transport wrapper enforcing that Action mode only calls the configured platform API origin.
#[derive(Debug, Clone)]
pub struct ActionEgressGuard<T> {
    allowed_scheme: String,
    allowed_host: String,
    allowed_port: Option<u16>,
    allowed_path_prefix: String,
    inner: T,
}

impl<T: HttpTransport> ActionEgressGuard<T> {
    /// Construct a guard restricting all HTTP traffic to `api_base_url`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::EgressBlocked`] if `api_base_url` is not a valid HTTP(S) URL with
    /// an explicit host.
    pub fn new(api_base_url: &str, inner: T) -> Result<Self, PlatformError> {
        let parsed = Url::parse(api_base_url).map_err(|e| PlatformError::EgressBlocked {
            url: api_base_url.to_string(),
            reason: format!("invalid API base URL: {e}"),
        })?;
        let host = parsed.host_str().ok_or_else(|| PlatformError::EgressBlocked {
            url: api_base_url.to_string(),
            reason: "API base URL has no host".to_string(),
        })?;
        Ok(Self {
            allowed_scheme: parsed.scheme().to_ascii_lowercase(),
            allowed_host: host.to_ascii_lowercase(),
            allowed_port: parsed.port_or_known_default(),
            allowed_path_prefix: parsed.path().trim_end_matches('/').to_string(),
            inner,
        })
    }

    /// Borrow the wrapped inner transport.
    #[must_use]
    pub fn inner(&self) -> &T {
        &self.inner
    }

    fn verify_url(&self, raw_url: &str) -> Result<(), PlatformError> {
        let target = Url::parse(raw_url).map_err(|e| PlatformError::EgressBlocked {
            url: raw_url.to_string(),
            reason: format!("invalid URL: {e}"),
        })?;
        let scheme = target.scheme().to_ascii_lowercase();
        let host = target.host_str().map(str::to_ascii_lowercase);
        let port = target.port_or_known_default();
        if scheme != self.allowed_scheme
            || host.as_deref() != Some(self.allowed_host.as_str())
            || port != self.allowed_port
        {
            return Err(PlatformError::EgressBlocked {
                url: raw_url.to_string(),
                reason: format!(
                    "host/origin does not match configured platform API {}://{}",
                    self.allowed_scheme, self.allowed_host
                ),
            });
        }
        let matches_prefix = self.allowed_path_prefix.is_empty()
            || target.path() == self.allowed_path_prefix
            || target
                .path()
                .strip_prefix(&self.allowed_path_prefix)
                .is_some_and(|rest| rest.starts_with('/'));
        if !matches_prefix {
            return Err(PlatformError::EgressBlocked {
                url: raw_url.to_string(),
                reason: "URL path escapes configured API base prefix".to_string(),
            });
        }
        Ok(())
    }
}

impl<T: HttpTransport> HttpTransport for ActionEgressGuard<T> {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        Box::pin(async move {
            self.verify_url(&req.url)?;
            self.inner.send(req).await
        })
    }
}

/// Read a required non-empty trimmed environment variable.
pub(crate) fn required_env(key: &'static str) -> Result<String, PlatformError> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or(PlatformError::MissingEnv(key))
}

/// Read an optional non-empty trimmed environment variable.
pub(crate) fn optional_env(key: &str) -> Option<String> {
    env::var(key).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// Ensure a request targets the runner's configured repository.
pub(crate) fn verify_runner_repo(expected: &RepoRef, repo: &RepoRef) -> Result<(), PlatformError> {
    if repo == expected {
        Ok(())
    } else {
        Err(PlatformError::InvalidRepoRef(format!(
            "{repo} does not match runner repository {expected}"
        )))
    }
}

/// Accept only full hex object IDs so event/API values can never act as `git` flags or expressions.
pub(crate) fn validate_commit_sha(sha: &str) -> Result<(), PlatformError> {
    if matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(PlatformError::GitCommand(format!("invalid commit SHA: `{sha}`")))
    }
}

/// Return `true` when `git_ref` is a full 40- or 64-character hex commit SHA.
pub(crate) fn is_full_commit_sha(git_ref: &str) -> bool {
    matches!(git_ref.len(), 40 | 64) && git_ref.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Refs passed to `git rev-parse`/`cat-file`: no option-looking, empty, or `:`-carrying values.
pub(crate) fn validate_git_ref(git_ref: &str) -> Result<(), PlatformError> {
    let bad = git_ref.is_empty()
        || git_ref.starts_with('-')
        || git_ref.contains(':')
        || git_ref.chars().any(|c| c.is_whitespace() || c.is_control());
    if bad {
        Err(PlatformError::GitCommand(format!("invalid git ref `{git_ref}`")))
    } else {
        Ok(())
    }
}

/// Compute changed files and hunk-only patches strictly from the runner's local git repository.
///
/// Diffs from the merge base, as the platforms do: `base_sha` is the tip of the target branch, so
/// diffing from it directly would blame the pull request for everything merged there since.
pub(crate) fn local_changed_files(
    workspace_dir: &Path,
    base_sha: &str,
    head_sha: &str,
) -> Result<Vec<ChangedFile>, PlatformError> {
    validate_commit_sha(base_sha)?;
    validate_commit_sha(head_sha)?;
    let merge_base = local_merge_base(workspace_dir, base_sha, head_sha)?;
    let range = format!("{merge_base}..{head_sha}");
    let status_bytes = run_git_bytes(
        workspace_dir,
        &["diff", "--no-ext-diff", "--no-textconv", "--name-status", "-M", "-z", &range],
    )?;
    let numstat_bytes = run_git_bytes(
        workspace_dir,
        &["diff", "--no-ext-diff", "--no-textconv", "--numstat", "-M", "-z", &range],
    )?;

    let statuses = parse_name_status_z(&status_bytes)?;
    let counts = parse_numstat_z(&numstat_bytes)?;

    statuses
        .into_iter()
        .map(|entry| {
            let (additions, deletions) = counts.get(&entry.path).copied().unwrap_or((0, 0));
            let patch = local_patch(workspace_dir, &range, &entry)?;
            Ok(ChangedFile {
                path: entry.path,
                previous_path: entry.previous_path,
                status: entry.status,
                additions,
                deletions,
                patch,
            })
        })
        .collect()
}

fn local_merge_base(
    workspace_dir: &Path,
    base_sha: &str,
    head_sha: &str,
) -> Result<String, PlatformError> {
    let out = run_git_bytes(workspace_dir, &["merge-base", base_sha, head_sha]).map_err(|e| {
        PlatformError::GitCommand(format!(
            "no common ancestor of `{base_sha}` and `{head_sha}` in the runner's checkout \
             (shallow clone? check out the full history): {e}"
        ))
    })?;
    let sha = String::from_utf8_lossy(&out).trim().to_string();
    validate_commit_sha(&sha)?;
    Ok(sha)
}

/// Read `path` at `git_ref` from the runner's local git objects (never from the network or FS).
///
/// Honors `git_ref` like App mode does and cannot follow symlinks or `..` out of the repository.
pub(crate) fn local_file_content(
    workspace_dir: &Path,
    git_ref: &str,
    path: &str,
) -> Result<Option<String>, PlatformError> {
    let rel = validate_rel_path(path)?;
    validate_git_ref(git_ref)?;
    let commit_spec = format!("{git_ref}^{{commit}}");
    if run_git_bytes(workspace_dir, &["rev-parse", "--verify", "--quiet", &commit_spec]).is_err() {
        return Err(PlatformError::GitCommand(format!(
            "ref `{git_ref}` is not in the runner's checkout (shallow clone? fetch it first)"
        )));
    }
    let object = format!("{git_ref}:{rel}");
    let Ok(kind) = run_git_bytes(workspace_dir, &["cat-file", "-t", &object]) else {
        return Ok(None);
    };
    if kind.trim_ascii() != b"blob" {
        return Err(PlatformError::InvalidPath(path.to_string()));
    }
    let bytes = run_git_bytes(workspace_dir, &["cat-file", "blob", &object])?;
    let text = String::from_utf8(bytes)
        .map_err(|e| PlatformError::Serialization(format!("non-UTF-8 file content: {e}")))?;
    Ok(Some(text))
}

struct NameStatusEntry {
    status: FileChangeStatus,
    previous_path: Option<String>,
    path: String,
}

fn local_patch(
    workspace_dir: &Path,
    range: &str,
    entry: &NameStatusEntry,
) -> Result<Option<String>, PlatformError> {
    let mut args = vec![
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "-M",
        range,
        "--",
        entry.path.as_str(),
    ];
    if let Some(prev) = entry.previous_path.as_deref() {
        args.push(prev);
    }
    let raw = run_git_bytes(workspace_dir, &args)?;
    let text = String::from_utf8_lossy(&raw);
    Ok(extract_hunks_patch(&text))
}

fn run_git_bytes(workspace: &Path, args: &[&str]) -> Result<Vec<u8>, PlatformError> {
    let out = Command::new("git").arg("-C").arg(workspace).args(args).output()?;
    if !out.status.success() {
        return Err(PlatformError::GitCommand(String::from_utf8_lossy(&out.stderr).into_owned()));
    }
    Ok(out.stdout)
}

fn parse_name_status_z(bytes: &[u8]) -> Result<Vec<NameStatusEntry>, PlatformError> {
    let tokens: Vec<String> = bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let mut entries = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let code = &tokens[i];
        i += 1;
        let Some(first_path) = tokens.get(i).cloned() else {
            return Err(PlatformError::GitCommand("truncated git --name-status output".into()));
        };
        i += 1;
        if code.starts_with('R') || code.starts_with('C') {
            let Some(new_path) = tokens.get(i).cloned() else {
                return Err(PlatformError::GitCommand("truncated git rename output".into()));
            };
            i += 1;
            let status = if code.starts_with('R') {
                FileChangeStatus::Renamed
            } else {
                FileChangeStatus::Copied
            };
            entries.push(NameStatusEntry {
                status,
                previous_path: Some(first_path),
                path: new_path,
            });
        } else {
            let status = match code.as_bytes().first().copied() {
                Some(b'A') => FileChangeStatus::Added,
                Some(b'D') => FileChangeStatus::Removed,
                Some(b'T' | b'M') => FileChangeStatus::Modified,
                _ => FileChangeStatus::Changed,
            };
            entries.push(NameStatusEntry { status, previous_path: None, path: first_path });
        }
    }
    Ok(entries)
}

fn parse_numstat_z(bytes: &[u8]) -> Result<BTreeMap<String, (u64, u64)>, PlatformError> {
    let fields: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut map = BTreeMap::new();
    let mut i = 0;
    while i < fields.len() {
        let rec = fields[i];
        i += 1;
        if rec.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(rec);
        let mut parts = line.splitn(3, '\t');
        let (Some(add_s), Some(del_s), Some(path_part)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(PlatformError::GitCommand("malformed git --numstat -z record".into()));
        };
        let add = add_s.parse::<u64>().unwrap_or(0);
        let del = del_s.parse::<u64>().unwrap_or(0);
        let path = if path_part.is_empty() {
            // In `-z` mode, renamed/copied entries place NUL-separated `old\0new` in subsequent fields.
            let _old = fields.get(i).copied().unwrap_or_default();
            i += 1;
            let new_raw = fields.get(i).copied().unwrap_or_default();
            i += 1;
            String::from_utf8_lossy(new_raw).into_owned()
        } else {
            path_part.to_string()
        };
        map.insert(path, (add, del));
    }
    Ok(map)
}
