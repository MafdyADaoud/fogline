//! GitHub Action mode adapter (`AdapterMode::Action`): sends no source code off the runner.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use fogline_core::policy::Platform;
use serde::Deserialize;
use url::Url;

use super::DEFAULT_API_BASE_URL;
use super::api::{
    GhPullRequest, create_check_run, fetch_comments, fetch_reviews, upsert_marked_comment,
    validate_rel_path,
};
use crate::transport::{HttpRequest, HttpTransport, ReqwestTransport, TransportFuture};
use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, CodePlatform, FileChangeStatus,
    PlatformError, PlatformFuture, PrComment, PrReview, PullRequest, PullRequestRef, RepoRef,
    UpsertCommentOutcome,
};

/// Configuration for [`GitHubActionAdapter`] read from runner environment variables or tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubActionConfig {
    /// GitHub Actions `GITHUB_TOKEN` (used strictly for PR comments, reviews, and check runs).
    pub token: String,
    /// Path to the `GITHUB_EVENT_PATH` webhook JSON payload on the runner.
    pub event_path: PathBuf,
    /// Target `owner/name` repository (`GITHUB_REPOSITORY`).
    pub repository: RepoRef,
    /// Checked-out repository root on the runner (`GITHUB_WORKSPACE`).
    pub workspace_dir: PathBuf,
    /// Allowed GitHub REST API base URL (`GITHUB_API_URL`, defaults to `https://api.github.com`).
    pub api_base_url: String,
}

impl GitHubActionConfig {
    /// Load configuration from standard GitHub Actions environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::MissingEnv`] or [`PlatformError::InvalidRepoRef`] if any required
    /// variable is missing, empty, or malformed.
    pub fn from_env() -> Result<Self, PlatformError> {
        let token = required_env("GITHUB_TOKEN")?;
        let event_path = PathBuf::from(required_env("GITHUB_EVENT_PATH")?);
        let repository = RepoRef::parse(&required_env("GITHUB_REPOSITORY")?)?;
        let workspace_dir = PathBuf::from(required_env("GITHUB_WORKSPACE")?);
        let api_base_url = env::var("GITHUB_API_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_API_BASE_URL.to_string());
        Ok(Self { token, event_path, repository, workspace_dir, api_base_url })
    }
}

fn required_env(key: &'static str) -> Result<String, PlatformError> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or(PlatformError::MissingEnv(key))
}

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
        if !self.allowed_path_prefix.is_empty()
            && !target.path().starts_with(&self.allowed_path_prefix)
        {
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

/// [`CodePlatform`] adapter operating strictly inside a GitHub Actions runner.
///
/// Code, diffs, and PR metadata stay on the runner (read from `GITHUB_EVENT_PATH`, local git, and
/// `GITHUB_WORKSPACE`). Only comment, review, and check-run API calls hit `api_base_url` through
/// [`ActionEgressGuard`].
#[derive(Debug, Clone)]
pub struct GitHubActionAdapter<T = ReqwestTransport> {
    config: GitHubActionConfig,
    guarded_transport: ActionEgressGuard<T>,
}

impl GitHubActionAdapter<ReqwestTransport> {
    /// Construct a production [`GitHubActionAdapter`] using [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if client setup fails or `api_base_url` is invalid.
    pub fn new(config: GitHubActionConfig) -> Result<Self, PlatformError> {
        Self::with_transport(config, ReqwestTransport::new()?)
    }
}

impl<T: HttpTransport> GitHubActionAdapter<T> {
    /// Construct a [`GitHubActionAdapter`] with a caller-supplied [`HttpTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::EgressBlocked`] if `config.api_base_url` is invalid.
    pub fn with_transport(config: GitHubActionConfig, transport: T) -> Result<Self, PlatformError> {
        let guarded_transport = ActionEgressGuard::new(&config.api_base_url, transport)?;
        Ok(Self { config, guarded_transport })
    }

    /// Borrow the underlying transport for diagnostics/tests.
    #[must_use]
    pub fn transport(&self) -> &T {
        self.guarded_transport.inner()
    }

    fn verify_repo(&self, repo: &RepoRef) -> Result<(), PlatformError> {
        if repo == &self.config.repository {
            Ok(())
        } else {
            Err(PlatformError::InvalidRepoRef(format!(
                "{repo} does not match runner repository {}",
                self.config.repository
            )))
        }
    }

    fn read_event_pr(&self, pr: &PullRequestRef) -> Result<PullRequest, PlatformError> {
        self.verify_repo(&pr.repo)?;
        let raw = fs::read_to_string(&self.config.event_path)?;
        let envelope: EventPayload = serde_json::from_str(&raw)
            .map_err(|e| PlatformError::Serialization(format!("invalid event JSON: {e}")))?;
        if let Some(repo_meta) = envelope.repository
            && repo_meta.full_name != pr.repo.full_name()
        {
            return Err(PlatformError::InvalidRepoRef(repo_meta.full_name));
        }
        let gh_pr = envelope
            .pull_request
            .ok_or_else(|| PlatformError::Serialization("event missing `pull_request`".into()))?;
        if gh_pr.number != pr.number {
            return Err(PlatformError::Serialization(format!(
                "event pull_request.number {} != requested {}",
                gh_pr.number, pr.number
            )));
        }
        Ok(gh_pr.into_domain())
    }

    fn local_changed_files(&self, pr: &PullRequestRef) -> Result<Vec<ChangedFile>, PlatformError> {
        let meta = self.read_event_pr(pr)?;
        validate_commit_sha(&meta.base_sha)?;
        validate_commit_sha(&meta.head_sha)?;
        let range = format!("{}..{}", meta.base_sha, meta.head_sha);
        let status_bytes = run_git_bytes(
            &self.config.workspace_dir,
            &["diff", "--no-ext-diff", "--no-textconv", "--name-status", "-M", "-z", &range],
        )?;
        let numstat_bytes = run_git_bytes(
            &self.config.workspace_dir,
            &["diff", "--no-ext-diff", "--no-textconv", "--numstat", "-M", "-z", &range],
        )?;

        let statuses = parse_name_status_z(&status_bytes)?;
        let counts = parse_numstat_z(&numstat_bytes)?;

        statuses
            .into_iter()
            .map(|entry| {
                let (additions, deletions) = counts.get(&entry.path).copied().unwrap_or((0, 0));
                let patch = self.local_patch(&range, &entry)?;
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

    /// Unified diff hunks for one file, computed on the runner, in the shape GitHub's
    /// `pulls/{n}/files` `patch` field uses: hunks only (from the first `@@`), no file headers,
    /// no trailing newline, and `None` when there are no hunks (binary, pure rename, empty file).
    fn local_patch(
        &self,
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
        let raw = run_git_bytes(&self.config.workspace_dir, &args)?;
        let text = String::from_utf8_lossy(&raw);
        let Some(start) = text
            .find("\n@@")
            .map(|i| i + 1)
            .or_else(|| if text.starts_with("@@") { Some(0) } else { None })
        else {
            return Ok(None);
        };
        Ok(Some(text[start..].trim_end_matches('\n').to_string()))
    }

    /// Read `path` at `git_ref` from the runner's local git objects (never from the network).
    ///
    /// Honors `git_ref` like App mode does, instead of reading whatever is checked out, and can't
    /// follow symlinks or `..` out of the repository because it reads git blobs, not files.
    fn local_file_content(
        &self,
        repo: &RepoRef,
        git_ref: &str,
        path: &str,
    ) -> Result<Option<String>, PlatformError> {
        self.verify_repo(repo)?;
        let rel = validate_rel_path(path)?;
        validate_git_ref(git_ref)?;
        let ws = &self.config.workspace_dir;
        let commit_spec = format!("{git_ref}^{{commit}}");
        if run_git_bytes(ws, &["rev-parse", "--verify", "--quiet", &commit_spec]).is_err() {
            return Err(PlatformError::GitCommand(format!(
                "ref `{git_ref}` is not in the runner's checkout (shallow clone? fetch it first)"
            )));
        }
        let object = format!("{git_ref}:{rel}");
        let Ok(kind) = run_git_bytes(ws, &["cat-file", "-t", &object]) else {
            return Ok(None);
        };
        if kind.trim_ascii() != b"blob" {
            return Err(PlatformError::InvalidPath(path.to_string()));
        }
        let bytes = run_git_bytes(ws, &["cat-file", "blob", &object])?;
        let text = String::from_utf8(bytes)
            .map_err(|e| PlatformError::Serialization(format!("non-UTF-8 file content: {e}")))?;
        Ok(Some(text))
    }
}

impl<T: HttpTransport> CodePlatform for GitHubActionAdapter<T> {
    fn platform_kind(&self) -> Platform {
        Platform::Github
    }

    fn mode(&self) -> AdapterMode {
        AdapterMode::Action
    }

    fn get_pull_request<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, PullRequest> {
        Box::pin(async move { self.read_event_pr(pr) })
    }

    fn list_changed_files<'a>(
        &'a self,
        pr: &'a PullRequestRef,
    ) -> PlatformFuture<'a, Vec<ChangedFile>> {
        Box::pin(async move { self.local_changed_files(pr) })
    }

    fn list_comments<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrComment>> {
        Box::pin(async move {
            self.verify_repo(&pr.repo)?;
            fetch_comments(
                &self.guarded_transport,
                &self.config.api_base_url,
                &self.config.token,
                pr,
            )
            .await
        })
    }

    fn upsert_marked_comment<'a>(
        &'a self,
        pr: &'a PullRequestRef,
        marker: &'a str,
        body: &'a str,
    ) -> PlatformFuture<'a, UpsertCommentOutcome> {
        Box::pin(async move {
            self.verify_repo(&pr.repo)?;
            upsert_marked_comment(
                &self.guarded_transport,
                &self.config.api_base_url,
                &self.config.token,
                pr,
                marker,
                body,
            )
            .await
        })
    }

    fn list_reviews<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrReview>> {
        Box::pin(async move {
            self.verify_repo(&pr.repo)?;
            fetch_reviews(
                &self.guarded_transport,
                &self.config.api_base_url,
                &self.config.token,
                pr,
            )
            .await
        })
    }

    fn publish_check_run<'a>(
        &'a self,
        repo: &'a RepoRef,
        check: &'a CheckRunRequest,
    ) -> PlatformFuture<'a, CheckRunResult> {
        Box::pin(async move {
            self.verify_repo(repo)?;
            create_check_run(
                &self.guarded_transport,
                &self.config.api_base_url,
                &self.config.token,
                repo,
                check,
            )
            .await
        })
    }

    fn get_file_content<'a>(
        &'a self,
        repo: &'a RepoRef,
        git_ref: &'a str,
        path: &'a str,
    ) -> PlatformFuture<'a, Option<String>> {
        Box::pin(async move { self.local_file_content(repo, git_ref, path) })
    }
}

#[derive(Debug, Deserialize)]
struct EventRepo {
    full_name: String,
}

#[derive(Debug, Deserialize)]
struct EventPayload {
    #[serde(default)]
    repository: Option<EventRepo>,
    #[serde(default)]
    pull_request: Option<GhPullRequest>,
}

struct NameStatusEntry {
    status: FileChangeStatus,
    previous_path: Option<String>,
    path: String,
}

/// Event SHAs go into a `git diff` argument; accept only full hex object IDs so a value can never
/// be read as an option (`--output=…`) or a revision expression.
fn validate_commit_sha(sha: &str) -> Result<(), PlatformError> {
    if matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(PlatformError::GitCommand(format!("invalid commit SHA in event payload: `{sha}`")))
    }
}

/// Refs passed to `git rev-parse`/`cat-file`: no option-looking, empty, or `:`-carrying values.
fn validate_git_ref(git_ref: &str) -> Result<(), PlatformError> {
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
