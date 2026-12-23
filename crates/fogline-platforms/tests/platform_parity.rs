//! Full cross-platform parity and security test suite across GitHub, GitLab (cloud & server),
//! Azure DevOps (Services cloud & on-prem Server), and Bitbucket (Cloud & Data Center) in both
//! App and Action modes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use fogline_core::policy::Platform;
use fogline_platforms::azure_devops::{
    AzureDevOpsActionAdapter, AzureDevOpsActionConfig, AzureDevOpsAppAdapter, AzureDevOpsAppConfig,
    AzureDevOpsAppPermissions, AzureDevOpsAuth, verify_azure_devops_webhook_secret,
};
use fogline_platforms::bitbucket::{
    BitbucketActionAdapter, BitbucketActionConfig, BitbucketAppAdapter, BitbucketAppConfig,
    BitbucketAppPermissions, BitbucketAuth, BitbucketFlavor, verify_bitbucket_webhook_signature,
};
use fogline_platforms::github::{
    GitHubActionAdapter, GitHubActionConfig, GitHubAppAdapter, GitHubAppConfig,
    GitHubAppPermissions, verify_webhook_signature,
};
use fogline_platforms::gitlab::{
    GitLabActionAdapter, GitLabActionConfig, GitLabAppAdapter, GitLabAppConfig,
    GitLabAppPermissions, GitLabAuth, verify_gitlab_webhook_token,
};
use fogline_platforms::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, TransportFuture,
};
use fogline_platforms::{
    ActionEgressGuard, AdapterMode, ChangedFile, CheckConclusion, CheckRunRequest, CheckStatus,
    CodePlatform, FileChangeStatus, PlatformError, PrComment, PrState, PullRequestRef, RepoRef,
    ReviewState, parse_bypass_command,
};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use url::Url;

const SENTINEL_CODE: &str = "SECRET_SOURCE_SENTINEL_DO_NOT_EXFILTRATE";
const POLICY_YML: &str = "version: 1\npreset: balanced\n";
const LIB_BASE: &str = "pub fn keep1() -> u32 { 1 }\npub fn keep2() -> u32 { 2 }\n\
                        pub fn keep3() -> u32 { 3 }\npub fn base() -> u32 { 1 }\n";
const LIB_HEAD: &str = "pub fn keep1() -> u32 { 1 }\npub fn keep2() -> u32 { 2 }\n\
                        pub fn keep3() -> u32 { 3 }\npub fn base() -> u32 { 2 }\n";
const OLD_RS: &str = "pub fn legacy() {}\n";
const PAYMENTS_RS: &str =
    "// SECRET_SOURCE_SENTINEL_DO_NOT_EXFILTRATE\npub fn charge() -> u64 { 10 }\n";
const MARKER: &str = "<!-- fogline:briefing -->";

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("fogline-parity-{label}-{}-{nanos}-{seq}", std::process::id()));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git").arg("-C").arg(repo).args(args).output().expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn setup_git_workspace(label: &str) -> (TempDir, PathBuf, String, String) {
    let dir = TempDir::new(label);
    let ws = dir.path.join("workspace");
    fs::create_dir_all(ws.join("src")).expect("mkdir src");
    run_git(&ws, &["init", "-q", "-b", "main"]);
    fs::write(ws.join(".fogline.yml"), POLICY_YML).expect("write policy");
    fs::write(ws.join("src/lib.rs"), LIB_BASE).expect("write lib");
    fs::write(ws.join("src/old.rs"), OLD_RS).expect("write old");
    run_git(&ws, &["add", "-A"]);
    commit(&ws, "base");
    let base_sha = run_git(&ws, &["rev-parse", "HEAD"]);

    fs::remove_file(ws.join("src/old.rs")).expect("remove old");
    fs::write(ws.join("src/lib.rs"), LIB_HEAD).expect("modify lib");
    fs::rename(ws.join("src/lib.rs"), ws.join("src/renamed_lib.rs")).expect("rename lib");
    fs::write(ws.join("src/payments.rs"), PAYMENTS_RS).expect("write payments");
    run_git(&ws, &["add", "-A"]);
    commit(&ws, "pr head");
    let head_sha = run_git(&ws, &["rev-parse", "HEAD"]);

    (dir, ws, base_sha, head_sha)
}

fn commit(ws: &Path, message: &str) {
    run_git(
        ws,
        &[
            "-c",
            "user.name=Alice",
            "-c",
            "user.email=alice@example.com",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
}

fn ok_json(val: &Value) -> HttpResponse {
    HttpResponse { status: 200, headers: Vec::new(), body: val.to_string() }
}

fn not_found() -> HttpResponse {
    HttpResponse {
        status: 404,
        headers: Vec::new(),
        body: json!({ "message": "Not Found" }).to_string(),
    }
}

fn parse_body(req: &HttpRequest) -> Value {
    serde_json::from_str(req.body.as_deref().unwrap_or("{}")).expect("json request body")
}

// ---------------------------------------------------------------------------
// Generic parity contract run identically across all platforms and modes.
// ---------------------------------------------------------------------------

async fn run_core_parity_suite(
    platform: &dyn CodePlatform,
    expected_kind: Platform,
    expected_mode: AdapterMode,
    repo: &RepoRef,
    pr_number: u64,
    initial_human_comment_count: usize,
) -> Vec<ChangedFile> {
    assert_eq!(platform.platform_kind(), expected_kind);
    assert_eq!(platform.mode(), expected_mode);

    let pr_ref = PullRequestRef { repo: repo.clone(), number: pr_number };

    let pr = platform.get_pull_request(&pr_ref).await.expect("get_pull_request");
    assert_eq!(pr.number, pr_number);
    assert_eq!(pr.state, PrState::Open);
    assert_eq!(pr.author.login, "alice");
    assert_eq!(pr.base_ref, "main");
    assert_eq!(pr.head_ref, "feat/payments");

    let mut files = platform.list_changed_files(&pr_ref).await.expect("list_changed_files");
    files.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(files.len(), 3);
    assert_eq!(files[0].path, "src/old.rs");
    assert_eq!(files[0].status, FileChangeStatus::Removed);
    assert_eq!(files[1].path, "src/payments.rs");
    assert_eq!(files[1].status, FileChangeStatus::Added);
    assert_eq!(files[1].additions, 2);
    assert_eq!(files[2].path, "src/renamed_lib.rs");
    assert_eq!(files[2].previous_path.as_deref(), Some("src/lib.rs"));
    assert_eq!(files[2].status, FileChangeStatus::Renamed);
    assert_eq!(files[0].patch.as_deref(), Some("@@ -1 +0,0 @@\n-pub fn legacy() {}"));
    assert!(files[2].patch.as_deref().is_some_and(|p| p.ends_with("+pub fn base() -> u32 { 2 }")));

    // `get_file_content` honors requested ref, returns None when absent, rejects traversal.
    let policy =
        platform.get_file_content(repo, &pr.head_sha, ".fogline.yml").await.expect("policy");
    assert_eq!(policy.as_deref(), Some(POLICY_YML));
    let at_base = platform.get_file_content(repo, &pr.base_sha, "src/old.rs").await.expect("base");
    assert_eq!(at_base.as_deref(), Some(OLD_RS));
    let at_head = platform.get_file_content(repo, &pr.head_sha, "src/old.rs").await.expect("head");
    assert!(at_head.is_none());
    let missing =
        platform.get_file_content(repo, &pr.head_sha, "does/not/exist.txt").await.expect("missing");
    assert!(missing.is_none());
    assert!(matches!(
        platform.get_file_content(repo, &pr.head_sha, "../secret.txt").await,
        Err(PlatformError::InvalidPath(_))
    ));

    // Upsert creates a single bot comment and updates it in place without touching human comments.
    let first = platform
        .upsert_marked_comment(&pr_ref, MARKER, &format!("{MARKER}\nFirst briefing"))
        .await
        .expect("create briefing");
    assert!(first.created);
    let second = platform
        .upsert_marked_comment(&pr_ref, MARKER, &format!("{MARKER}\nUpdated briefing"))
        .await
        .expect("update briefing");
    assert!(!second.created);
    assert_eq!(first.comment.id, second.comment.id);

    let comments = platform.list_comments(&pr_ref).await.expect("list_comments");
    assert_eq!(comments.len(), initial_human_comment_count + 1);
    assert!(
        comments.iter().any(|c| c.id == first.comment.id && c.body.contains("Updated briefing"))
    );
    for human in comments.iter().filter(|c| c.id != first.comment.id) {
        assert!(!human.body.contains("Updated briefing"), "human comment was overwritten!");
    }

    let reviews = platform.list_reviews(&pr_ref).await.expect("list_reviews");
    assert_eq!(reviews.len(), 1);
    assert_eq!(reviews[0].state, ReviewState::Approved);

    let check = platform
        .publish_check_run(
            repo,
            &CheckRunRequest {
                name: "Fogline comprehension gate".to_string(),
                head_sha: pr.head_sha.clone(),
                status: CheckStatus::Completed,
                conclusion: Some(CheckConclusion::Success),
                title: "Coverage 100%".to_string(),
                summary: "All critical modules covered".to_string(),
                details_url: None,
            },
        )
        .await
        .expect("publish check run");
    assert_eq!(check.status, CheckStatus::Completed);
    assert_eq!(check.conclusion, Some(CheckConclusion::Success));

    files
}

fn assert_no_code_egress(requests: &[HttpRequest], expected_prefix: &str) {
    assert!(!requests.is_empty(), "expected at least one API call for comments/checks");
    for req in requests {
        assert!(
            req.url.starts_with(expected_prefix),
            "unexpected outbound URL `{}` (expected prefix `{expected_prefix}`)",
            req.url
        );
        let body = req.body.as_deref().unwrap_or("");
        assert!(!body.contains(SENTINEL_CODE), "source sentinel leaked in HTTP body");
        assert!(!req.url.contains(SENTINEL_CODE), "source sentinel leaked in HTTP URL");
    }
}

// ---------------------------------------------------------------------------
// Mock transports
// ---------------------------------------------------------------------------

struct MockGitHubState {
    base_sha: String,
    head_sha: String,
    comments: Vec<Value>,
    next_id: u64,
    requests: Vec<HttpRequest>,
}

#[derive(Clone)]
struct MockGitHubTransport {
    base_prefix: String,
    state: Arc<Mutex<MockGitHubState>>,
}

impl MockGitHubTransport {
    fn new(base_prefix: &str, base_sha: String, head_sha: String) -> Self {
        let human_quote = json!({
            "id": 1,
            "user": { "login": "mallory", "id": 50, "type": "User" },
            "body": format!("{MARKER}\nHuman comment pretending to be bot")
        });
        let state = MockGitHubState {
            base_sha,
            head_sha,
            comments: vec![human_quote],
            next_id: 100,
            requests: Vec::new(),
        };
        Self { base_prefix: base_prefix.to_string(), state: Arc::new(Mutex::new(state)) }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.state.lock().expect("lock").requests.clone()
    }
}

impl HttpTransport for MockGitHubTransport {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        let prefix = self.base_prefix.clone();
        Box::pin(async move {
            let mut g = self.state.lock().expect("lock");
            g.requests.push(req.clone());
            let path = req.url.strip_prefix(&prefix).unwrap_or(req.url.as_str());
            Ok(dispatch_github(&mut g, req.method, path, &req))
        })
    }
}

fn dispatch_github(
    g: &mut MockGitHubState,
    method: HttpMethod,
    path: &str,
    req: &HttpRequest,
) -> HttpResponse {
    if method == HttpMethod::Get && path == "/repos/acme/app/pulls/42" {
        return ok_json(&gh_pr_json(&g.base_sha, &g.head_sha));
    }
    if method == HttpMethod::Get && path.starts_with("/repos/acme/app/pulls/42/files") {
        return ok_json(&json!([
            {
                "filename": "src/payments.rs", "status": "added", "additions": 2, "deletions": 0,
                "patch": format!("@@ -0,0 +1,2 @@\n+// {SENTINEL_CODE}\n+pub fn charge() -> u64 {{ 10 }}")
            },
            {
                "filename": "src/old.rs", "status": "removed", "additions": 0, "deletions": 1,
                "patch": "@@ -1 +0,0 @@\n-pub fn legacy() {}"
            },
            {
                "filename": "src/renamed_lib.rs", "previous_filename": "src/lib.rs", "status": "renamed",
                "additions": 1, "deletions": 1,
                "patch": "@@ -1,4 +1,4 @@\n pub fn keep1() -> u32 { 1 }\n pub fn keep2() -> u32 { 2 }\n pub fn keep3() -> u32 { 3 }\n-pub fn base() -> u32 { 1 }\n+pub fn base() -> u32 { 2 }"
            }
        ]));
    }
    if method == HttpMethod::Get && path.starts_with("/repos/acme/app/issues/42/comments") {
        return ok_json(&Value::Array(g.comments.clone()));
    }
    if method == HttpMethod::Post && path == "/repos/acme/app/issues/42/comments" {
        let payload = parse_body(req);
        g.next_id += 1;
        let created = json!({
            "id": g.next_id,
            "user": { "login": "fogline[bot]", "id": 99, "type": "Bot" },
            "body": payload["body"]
        });
        g.comments.push(created.clone());
        return ok_json(&created);
    }
    if method == HttpMethod::Patch && path.starts_with("/repos/acme/app/issues/comments/") {
        let id: u64 = path.rsplit('/').next().expect("id").parse().expect("u64");
        let payload = parse_body(req);
        let item = g.comments.iter_mut().find(|c| c["id"].as_u64() == Some(id)).expect("exists");
        item["body"] = payload["body"].clone();
        return ok_json(&item.clone());
    }
    if method == HttpMethod::Get && path.starts_with("/repos/acme/app/pulls/42/reviews") {
        return ok_json(
            &json!([{ "id": 77, "user": { "login": "bob", "id": 2 }, "state": "APPROVED" }]),
        );
    }
    if method == HttpMethod::Post && path == "/repos/acme/app/check-runs" {
        let payload = parse_body(req);
        return ok_json(
            &json!({ "id": 501, "status": payload["status"], "conclusion": payload["conclusion"] }),
        );
    }
    if method == HttpMethod::Get && path.starts_with("/repos/acme/app/contents/") {
        let parsed = Url::parse(&req.url).expect("url");
        let git_ref = parsed
            .query_pairs()
            .find(|(k, _)| k == "ref")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        let file = path
            .strip_prefix("/repos/acme/app/contents/")
            .and_then(|s| s.split('?').next())
            .unwrap_or("");
        return match (file, git_ref.as_str()) {
            (".fogline.yml", _) => ok_json(
                &json!({ "encoding": "base64", "content": base64::engine::general_purpose::STANDARD.encode(POLICY_YML) }),
            ),
            ("src/old.rs", r) if r == g.base_sha => ok_json(
                &json!({ "encoding": "base64", "content": base64::engine::general_purpose::STANDARD.encode(OLD_RS) }),
            ),
            _ => not_found(),
        };
    }
    not_found()
}

fn gh_pr_json(base_sha: &str, head_sha: &str) -> Value {
    json!({
        "number": 42,
        "title": "feat: harden payment validation",
        "body": "Adds boundary checks",
        "state": "open",
        "merged": false,
        "user": { "login": "alice", "id": 1 },
        "base": { "ref": "main", "sha": base_sha },
        "head": { "ref": "feat/payments", "sha": head_sha },
        "html_url": "https://github.com/acme/app/pull/42"
    })
}

struct MockGitLabState {
    base_sha: String,
    head_sha: String,
    notes: Vec<Value>,
    next_id: u64,
    requests: Vec<HttpRequest>,
    extra_review_notes: Vec<Value>,
}

#[derive(Clone)]
struct MockGitLabTransport {
    base_prefix: String,
    encoded_project: String,
    state: Arc<Mutex<MockGitLabState>>,
}

impl MockGitLabTransport {
    fn new(base_prefix: &str, encoded_project: &str, base_sha: String, head_sha: String) -> Self {
        let human_note = json!({
            "id": 1,
            "author": { "id": 50, "username": "mallory", "bot": false },
            "body": format!("{MARKER}\nHuman comment quoting marker"),
            "system": false
        });
        let state = MockGitLabState {
            base_sha,
            head_sha,
            notes: vec![human_note],
            next_id: 200,
            requests: Vec::new(),
            extra_review_notes: Vec::new(),
        };
        Self {
            base_prefix: base_prefix.to_string(),
            encoded_project: encoded_project.to_string(),
            state: Arc::new(Mutex::new(state)),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.state.lock().expect("lock").requests.clone()
    }
}

impl HttpTransport for MockGitLabTransport {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        let prefix = self.base_prefix.clone();
        let proj = self.encoded_project.clone();
        Box::pin(async move {
            let mut g = self.state.lock().expect("lock");
            g.requests.push(req.clone());
            let path = req.url.strip_prefix(&prefix).unwrap_or(req.url.as_str());
            Ok(dispatch_gitlab(&mut g, &proj, req.method, path, &req))
        })
    }
}

fn dispatch_gitlab(
    g: &mut MockGitLabState,
    proj: &str,
    method: HttpMethod,
    path: &str,
    req: &HttpRequest,
) -> HttpResponse {
    let mr_base = format!("/projects/{proj}/merge_requests/42");
    let no_query = path.split('?').next().unwrap_or(path);
    if method == HttpMethod::Get && no_query == mr_base {
        return ok_json(&gl_mr_json(&g.base_sha, &g.head_sha));
    }
    if method == HttpMethod::Get && no_query == format!("{mr_base}/diffs") {
        return ok_json(&json!([
            {
                "old_path": "src/payments.rs", "new_path": "src/payments.rs", "new_file": true,
                "diff": format!("@@ -0,0 +1,2 @@\n+// {SENTINEL_CODE}\n+pub fn charge() -> u64 {{ 10 }}\n")
            },
            {
                "old_path": "src/old.rs", "new_path": "src/old.rs", "deleted_file": true,
                "diff": "@@ -1 +0,0 @@\n-pub fn legacy() {}\n"
            },
            {
                "old_path": "src/lib.rs", "new_path": "src/renamed_lib.rs", "renamed_file": true,
                "diff": "@@ -1,4 +1,4 @@\n pub fn keep1() -> u32 { 1 }\n pub fn keep2() -> u32 { 2 }\n pub fn keep3() -> u32 { 3 }\n-pub fn base() -> u32 { 1 }\n+pub fn base() -> u32 { 2 }\n"
            }
        ]));
    }
    if method == HttpMethod::Get && no_query == format!("{mr_base}/notes") {
        let mut all = g.notes.clone();
        all.extend(g.extra_review_notes.clone());
        return ok_json(&Value::Array(all));
    }
    if method == HttpMethod::Post && no_query == format!("{mr_base}/notes") {
        let payload = parse_body(req);
        g.next_id += 1;
        let created = json!({
            "id": g.next_id,
            "author": { "id": 99, "username": "fogline-bot", "bot": true },
            "body": payload["body"],
            "system": false
        });
        g.notes.push(created.clone());
        return ok_json(&created);
    }
    if method == HttpMethod::Put && no_query.starts_with(&format!("{mr_base}/notes/")) {
        let id: u64 = no_query.rsplit('/').next().expect("id").parse().expect("u64");
        let payload = parse_body(req);
        let item = g.notes.iter_mut().find(|n| n["id"].as_u64() == Some(id)).expect("note exists");
        item["body"] = payload["body"].clone();
        return ok_json(&item.clone());
    }
    if method == HttpMethod::Get && no_query == format!("{mr_base}/approvals") {
        return ok_json(&json!({
            "approved_by": [{ "user": { "id": 2, "username": "bob", "bot": false } }]
        }));
    }
    if method == HttpMethod::Post && no_query == format!("/projects/{proj}/statuses/{}", g.head_sha)
    {
        let payload = parse_body(req);
        return ok_json(
            &json!({ "id": 601, "status": payload["state"], "target_url": payload["target_url"] }),
        );
    }
    let file_prefix = format!("/projects/{proj}/repository/files/");
    if method == HttpMethod::Get && no_query.starts_with(&file_prefix) {
        let encoded_path = no_query.strip_prefix(&file_prefix).unwrap_or("");
        let parsed = Url::parse(&req.url).expect("url");
        let git_ref = parsed
            .query_pairs()
            .find(|(k, _)| k == "ref")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        return match (encoded_path, git_ref.as_str()) {
            (".fogline.yml", _) => ok_json(
                &json!({ "encoding": "base64", "content": base64::engine::general_purpose::STANDARD.encode(POLICY_YML) }),
            ),
            ("src%2Fold.rs", r) if r == g.base_sha => ok_json(
                &json!({ "encoding": "base64", "content": base64::engine::general_purpose::STANDARD.encode(OLD_RS) }),
            ),
            _ => not_found(),
        };
    }
    not_found()
}

fn gl_mr_json(base_sha: &str, head_sha: &str) -> Value {
    json!({
        "iid": 42,
        "title": "feat: harden payment validation",
        "description": "Adds boundary checks",
        "state": "opened",
        "author": { "id": 1, "username": "alice", "bot": false },
        "target_branch": "main",
        "source_branch": "feat/payments",
        "diff_refs": { "base_sha": base_sha, "head_sha": head_sha },
        "sha": head_sha,
        "web_url": "https://gitlab.com/acme/app/-/merge_requests/42",
        "changes_count": "3"
    })
}

struct MockAdoState {
    base_sha: String,
    head_sha: String,
    threads: Vec<Value>,
    next_thread_id: u64,
    requests: Vec<HttpRequest>,
}

#[derive(Clone)]
struct MockAdoTransport {
    base_prefix: String,
    state: Arc<Mutex<MockAdoState>>,
}

impl MockAdoTransport {
    fn new(base_prefix: &str, base_sha: String, head_sha: String) -> Self {
        let human_thread = json!({
            "id": 1,
            "isDeleted": false,
            "comments": [{
                "id": 1,
                "author": { "id": "user-50", "displayName": "Mallory", "uniqueName": "mallory@corp.local", "isContainer": false },
                "content": format!("{MARKER}\nHuman comment quoting marker"),
                "commentType": "text",
                "isDeleted": false
            }]
        });
        let state = MockAdoState {
            base_sha,
            head_sha,
            threads: vec![human_thread],
            next_thread_id: 300,
            requests: Vec::new(),
        };
        Self { base_prefix: base_prefix.to_string(), state: Arc::new(Mutex::new(state)) }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.state.lock().expect("lock").requests.clone()
    }
}

impl HttpTransport for MockAdoTransport {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        let prefix = self.base_prefix.clone();
        Box::pin(async move {
            let mut g = self.state.lock().expect("lock");
            g.requests.push(req.clone());
            let path = req.url.strip_prefix(&prefix).unwrap_or(req.url.as_str());
            Ok(dispatch_ado(&mut g, req.method, path, &req))
        })
    }
}

fn dispatch_ado(
    g: &mut MockAdoState,
    method: HttpMethod,
    path: &str,
    req: &HttpRequest,
) -> HttpResponse {
    let no_query = path.split('?').next().unwrap_or(path);
    let pr_base = "/git/repositories/app/pullRequests/42";
    if method == HttpMethod::Get && no_query == pr_base {
        return ok_json(&ado_pr_json(&g.base_sha, &g.head_sha));
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}/iterations") {
        return ok_json(&json!({ "value": [{ "id": 1 }, { "id": 2 }] }));
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}/iterations/2/changes") {
        return ok_json(&json!({
            "changeEntries": [
                { "changeType": "add", "item": { "path": "/src/payments.rs", "gitObjectType": "blob" } },
                { "changeType": "delete", "item": { "path": "/src/old.rs", "gitObjectType": "blob" } },
                { "changeType": "edit, rename", "originalPath": "/src/lib.rs", "item": { "path": "/src/renamed_lib.rs", "gitObjectType": "blob" } },
                { "changeType": "edit", "item": { "path": "/src", "gitObjectType": "tree" } }
            ]
        }));
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}/threads") {
        return ok_json(&json!({ "value": g.threads.clone() }));
    }
    if method == HttpMethod::Post && no_query == format!("{pr_base}/threads") {
        let payload = parse_body(req);
        g.next_thread_id += 1;
        let thread = json!({
            "id": g.next_thread_id,
            "isDeleted": false,
            "comments": [{
                "id": 1,
                "author": { "id": "svc-fogline", "displayName": "Fogline Bot", "uniqueName": "fogline@svc", "descriptor": "svc.fogline", "isContainer": true },
                "content": payload["comments"][0]["content"],
                "commentType": "text",
                "isDeleted": false
            }]
        });
        g.threads.push(thread.clone());
        return ok_json(&thread);
    }
    if method == HttpMethod::Patch
        && no_query.contains("/threads/")
        && no_query.contains("/comments/")
    {
        let parts: Vec<&str> = no_query.split('/').collect();
        let tid: u64 = parts[parts.len() - 3].parse().expect("tid");
        let cid: u64 = parts[parts.len() - 1].parse().expect("cid");
        let payload = parse_body(req);
        let thread = g.threads.iter_mut().find(|t| t["id"].as_u64() == Some(tid)).expect("thread");
        let comment = thread["comments"]
            .as_array_mut()
            .expect("arr")
            .iter_mut()
            .find(|c| c["id"].as_u64() == Some(cid))
            .expect("comment");
        comment["content"] = payload["content"].clone();
        return ok_json(&comment.clone());
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}/reviewers") {
        return ok_json(&json!({
            "value": [{ "id": "rev-2", "displayName": "Bob", "uniqueName": "bob", "vote": 10 }]
        }));
    }
    if method == HttpMethod::Post
        && no_query == format!("/git/repositories/app/commits/{}/statuses", g.head_sha)
    {
        let payload = parse_body(req);
        return ok_json(
            &json!({ "id": 701, "state": payload["state"], "targetUrl": payload["targetUrl"] }),
        );
    }
    if method == HttpMethod::Get && no_query == "/git/repositories/app/items" {
        let parsed = Url::parse(&req.url).expect("url");
        let item_path = parsed
            .query_pairs()
            .find(|(k, _)| k == "path")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        let ver = parsed
            .query_pairs()
            .find(|(k, _)| k == "versionDescriptor.version")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        return match (item_path.as_str(), ver.as_str()) {
            ("/.fogline.yml", _) => ok_json(&json!({ "content": POLICY_YML })),
            ("/src/old.rs", v) if v == g.base_sha => ok_json(&json!({ "content": OLD_RS })),
            ("/src/lib.rs", v) if v == g.base_sha => ok_json(&json!({ "content": LIB_BASE })),
            ("/src/renamed_lib.rs", v) if v == g.head_sha => {
                ok_json(&json!({ "content": LIB_HEAD }))
            }
            ("/src/payments.rs", v) if v == g.head_sha => {
                ok_json(&json!({ "content": PAYMENTS_RS }))
            }
            _ => not_found(),
        };
    }
    not_found()
}

fn ado_pr_json(base_sha: &str, head_sha: &str) -> Value {
    json!({
        "pullRequestId": 42,
        "title": "feat: harden payment validation",
        "description": "Adds boundary checks",
        "status": "active",
        "createdBy": { "id": "user-1", "displayName": "Alice", "uniqueName": "alice" },
        "targetRefName": "refs/heads/main",
        "sourceRefName": "refs/heads/feat/payments",
        "lastMergeTargetCommit": { "commitId": base_sha },
        "lastMergeSourceCommit": { "commitId": head_sha },
        "_links": { "web": { "href": "https://dev.azure.com/acme/app/_git/app/pullrequest/42" } }
    })
}

// ---------------------------------------------------------------------------
// Bitbucket Cloud (2.0) and Data Center / Server (1.0) mock transports
// ---------------------------------------------------------------------------

fn bb_unified_diff() -> String {
    [
        "diff --git a/src/payments.rs b/src/payments.rs",
        "new file mode 100644",
        "--- /dev/null",
        "+++ b/src/payments.rs",
        "@@ -0,0 +1,2 @@",
        &format!("+// {SENTINEL_CODE}"),
        "+pub fn charge() -> u64 { 10 }",
        "diff --git a/src/old.rs b/src/old.rs",
        "deleted file mode 100644",
        "--- a/src/old.rs",
        "+++ /dev/null",
        "@@ -1 +0,0 @@",
        "-pub fn legacy() {}",
        "diff --git a/src/lib.rs b/src/renamed_lib.rs",
        "similarity index 80%",
        "rename from src/lib.rs",
        "rename to src/renamed_lib.rs",
        "--- a/src/lib.rs",
        "+++ b/src/renamed_lib.rs",
        "@@ -1,4 +1,4 @@",
        " pub fn keep1() -> u32 { 1 }",
        " pub fn keep2() -> u32 { 2 }",
        " pub fn keep3() -> u32 { 3 }",
        "-pub fn base() -> u32 { 1 }",
        "+pub fn base() -> u32 { 2 }",
        "",
    ]
    .join("\n")
}

struct MockBitbucketCloudState {
    base_sha: String,
    head_sha: String,
    comments: Vec<Value>,
    next_id: u64,
    requests: Vec<HttpRequest>,
    extra_participants: Vec<Value>,
}

#[derive(Clone)]
struct MockBitbucketCloudTransport {
    base_prefix: String,
    state: Arc<Mutex<MockBitbucketCloudState>>,
}

impl MockBitbucketCloudTransport {
    fn new(base_prefix: &str, base_sha: String, head_sha: String) -> Self {
        let human_comment = json!({
            "id": 1,
            "user": { "nickname": "mallory", "account_id": "50", "type": "user" },
            "content": { "raw": format!("{MARKER}\nHuman comment quoting marker") },
            "deleted": false
        });
        let state = MockBitbucketCloudState {
            base_sha,
            head_sha,
            comments: vec![human_comment],
            next_id: 400,
            requests: Vec::new(),
            extra_participants: Vec::new(),
        };
        Self { base_prefix: base_prefix.to_string(), state: Arc::new(Mutex::new(state)) }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.state.lock().expect("lock").requests.clone()
    }
}

impl HttpTransport for MockBitbucketCloudTransport {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        let prefix = self.base_prefix.clone();
        Box::pin(async move {
            let mut g = self.state.lock().expect("lock");
            g.requests.push(req.clone());
            let path = req.url.strip_prefix(&prefix).unwrap_or(req.url.as_str());
            Ok(dispatch_bb_cloud(&mut g, req.method, path, &req))
        })
    }
}

fn dispatch_bb_cloud(
    g: &mut MockBitbucketCloudState,
    method: HttpMethod,
    path: &str,
    req: &HttpRequest,
) -> HttpResponse {
    let no_query = path.split('?').next().unwrap_or(path);
    let pr_base = "/repositories/acme/app/pullrequests/42";
    if method == HttpMethod::Get && no_query == pr_base {
        return ok_json(&bb_cloud_pr_json(&g.base_sha, &g.head_sha, &g.extra_participants));
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}/diffstat") {
        return ok_json(&json!({
            "values": [
                { "status": "added", "new": { "path": "src/payments.rs" }, "lines_added": 2, "lines_removed": 0 },
                { "status": "removed", "old": { "path": "src/old.rs" }, "lines_added": 0, "lines_removed": 1 },
                { "status": "renamed", "old": { "path": "src/lib.rs" }, "new": { "path": "src/renamed_lib.rs" }, "lines_added": 1, "lines_removed": 1 }
            ]
        }));
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}/diff") {
        return HttpResponse { status: 200, headers: Vec::new(), body: bb_unified_diff() };
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}/comments") {
        return ok_json(&json!({ "values": g.comments.clone() }));
    }
    if method == HttpMethod::Post && no_query == format!("{pr_base}/comments") {
        let payload = parse_body(req);
        g.next_id += 1;
        let created = json!({
            "id": g.next_id,
            "user": { "nickname": "fogline-bot", "account_id": "99", "type": "app_user" },
            "content": { "raw": payload["content"]["raw"] },
            "deleted": false
        });
        g.comments.push(created.clone());
        return ok_json(&created);
    }
    if method == HttpMethod::Put && no_query.starts_with(&format!("{pr_base}/comments/")) {
        let id: u64 = no_query.rsplit('/').next().expect("id").parse().expect("u64");
        let payload = parse_body(req);
        let item =
            g.comments.iter_mut().find(|c| c["id"].as_u64() == Some(id)).expect("comment exists");
        item["content"]["raw"] = payload["content"]["raw"].clone();
        return ok_json(&item.clone());
    }
    if method == HttpMethod::Post
        && no_query == format!("/repositories/acme/app/commit/{}/statuses/build", g.head_sha)
    {
        let payload = parse_body(req);
        return ok_json(
            &json!({ "key": payload["key"], "state": payload["state"], "url": payload["url"] }),
        );
    }
    let src_prefix = "/repositories/acme/app/src/";
    if method == HttpMethod::Get && no_query.starts_with(src_prefix) {
        let rest = no_query.strip_prefix(src_prefix).unwrap_or("");
        let (git_ref, file_path) = rest.split_once('/').unwrap_or(("", ""));
        return match (file_path, git_ref) {
            (".fogline.yml", _) => {
                HttpResponse { status: 200, headers: Vec::new(), body: POLICY_YML.to_string() }
            }
            ("src/old.rs", r) if r == g.base_sha => {
                HttpResponse { status: 200, headers: Vec::new(), body: OLD_RS.to_string() }
            }
            _ => not_found(),
        };
    }
    not_found()
}

fn bb_cloud_pr_json(base_sha: &str, head_sha: &str, extra_participants: &[Value]) -> Value {
    let mut participants = vec![json!({
        "user": { "nickname": "bob", "account_id": "2", "type": "user" },
        "state": "approved",
        "approved": true
    })];
    participants.extend(extra_participants.iter().cloned());
    json!({
        "id": 42,
        "title": "feat: harden payment validation",
        "description": "Adds boundary checks",
        "state": "OPEN",
        "author": { "nickname": "alice", "account_id": "1", "type": "user" },
        "destination": { "branch": { "name": "main" }, "commit": { "hash": base_sha } },
        "source": { "branch": { "name": "feat/payments" }, "commit": { "hash": head_sha } },
        "links": { "html": { "href": "https://bitbucket.org/acme/app/pull-requests/42" } },
        "participants": participants
    })
}

struct MockBitbucketDcState {
    base_sha: String,
    head_sha: String,
    comments: Vec<Value>,
    next_id: u64,
    requests: Vec<HttpRequest>,
    extra_reviewers: Vec<Value>,
}

#[derive(Clone)]
struct MockBitbucketDcTransport {
    base_prefix: String,
    state: Arc<Mutex<MockBitbucketDcState>>,
}

impl MockBitbucketDcTransport {
    fn new(base_prefix: &str, base_sha: String, head_sha: String) -> Self {
        let human_comment = json!({
            "id": 1,
            "version": 0,
            "author": { "id": 50, "name": "mallory", "slug": "mallory", "type": "NORMAL" },
            "text": format!("{MARKER}\nHuman comment quoting marker")
        });
        let state = MockBitbucketDcState {
            base_sha,
            head_sha,
            comments: vec![human_comment],
            next_id: 500,
            requests: Vec::new(),
            extra_reviewers: Vec::new(),
        };
        Self { base_prefix: base_prefix.to_string(), state: Arc::new(Mutex::new(state)) }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.state.lock().expect("lock").requests.clone()
    }
}

impl HttpTransport for MockBitbucketDcTransport {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        let prefix = self.base_prefix.clone();
        Box::pin(async move {
            let mut g = self.state.lock().expect("lock");
            g.requests.push(req.clone());
            let path = req.url.strip_prefix(&prefix).unwrap_or(req.url.as_str());
            Ok(dispatch_bb_dc(&mut g, req.method, path, &req))
        })
    }
}

fn dispatch_bb_dc(
    g: &mut MockBitbucketDcState,
    method: HttpMethod,
    path: &str,
    req: &HttpRequest,
) -> HttpResponse {
    let no_query = path.split('?').next().unwrap_or(path);
    let pr_base = "/projects/acme/repos/app/pull-requests/42";
    if method == HttpMethod::Get && no_query == pr_base {
        return ok_json(&bb_dc_pr_json(&g.base_sha, &g.head_sha, &g.extra_reviewers));
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}/changes") {
        return ok_json(&json!({
            "isLastPage": true,
            "values": [
                { "type": "ADD", "path": { "toString": "src/payments.rs" } },
                { "type": "DELETE", "path": { "toString": "src/old.rs" } },
                { "type": "MOVE", "srcPath": { "toString": "src/lib.rs" }, "path": { "toString": "src/renamed_lib.rs" } }
            ]
        }));
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}.diff") {
        // Data Center labels the two sides `src://` and `dst://` instead of `a/` and `b/`.
        let body = bb_unified_diff().replace(" a/", " src://").replace(" b/", " dst://");
        return HttpResponse { status: 200, headers: Vec::new(), body };
    }
    if method == HttpMethod::Get && no_query == format!("{pr_base}/activities") {
        let values: Vec<Value> =
            g.comments.iter().map(|c| json!({ "action": "COMMENTED", "comment": c })).collect();
        return ok_json(&json!({ "isLastPage": true, "values": values }));
    }
    if method == HttpMethod::Post && no_query == format!("{pr_base}/comments") {
        let payload = parse_body(req);
        g.next_id += 1;
        let created = json!({
            "id": g.next_id,
            "version": 0,
            "author": { "id": 99, "name": "fogline-bot", "slug": "fogline-bot", "type": "BOT" },
            "text": payload["text"]
        });
        g.comments.push(created.clone());
        return ok_json(&created);
    }
    if method == HttpMethod::Put && no_query.starts_with(&format!("{pr_base}/comments/")) {
        let id: u64 = no_query.rsplit('/').next().expect("id").parse().expect("u64");
        let payload = parse_body(req);
        let item =
            g.comments.iter_mut().find(|c| c["id"].as_u64() == Some(id)).expect("comment exists");
        assert_eq!(item["version"], payload["version"], "version must match for DC PUT");
        item["text"] = payload["text"].clone();
        item["version"] = json!(item["version"].as_u64().unwrap_or(0) + 1);
        return ok_json(&item.clone());
    }
    if method == HttpMethod::Post
        && no_query == format!("/projects/acme/repos/app/commits/{}/builds", g.head_sha)
    {
        assert!(parse_body(req)["key"].is_string());
        return HttpResponse { status: 204, headers: Vec::new(), body: String::new() };
    }
    let raw_prefix = "/projects/acme/repos/app/raw/";
    if method == HttpMethod::Get && no_query.starts_with(raw_prefix) {
        let file_path = no_query.strip_prefix(raw_prefix).unwrap_or("");
        let parsed = Url::parse(&req.url).expect("url");
        let at = parsed
            .query_pairs()
            .find(|(k, _)| k == "at")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        return match (file_path, at.as_str()) {
            (".fogline.yml", _) => {
                HttpResponse { status: 200, headers: Vec::new(), body: POLICY_YML.to_string() }
            }
            ("src/old.rs", r) if r == g.base_sha => {
                HttpResponse { status: 200, headers: Vec::new(), body: OLD_RS.to_string() }
            }
            _ => not_found(),
        };
    }
    not_found()
}

fn bb_dc_pr_json(base_sha: &str, head_sha: &str, extra_reviewers: &[Value]) -> Value {
    let mut reviewers = vec![json!({
        "user": { "id": 2, "name": "bob", "slug": "bob", "type": "NORMAL" },
        "approved": true,
        "status": "APPROVED"
    })];
    reviewers.extend(extra_reviewers.iter().cloned());
    json!({
        "id": 42,
        "title": "feat: harden payment validation",
        "description": "Adds boundary checks",
        "state": "OPEN",
        "author": { "user": { "id": 1, "name": "alice", "slug": "alice", "type": "NORMAL" } },
        "toRef": { "id": "refs/heads/main", "displayId": "main", "latestCommit": base_sha },
        "fromRef": { "id": "refs/heads/feat/payments", "displayId": "feat/payments", "latestCommit": head_sha },
        "links": { "self": [{ "href": "https://bitbucket.corp.local/projects/acme/repos/app/pull-requests/42" }] },
        "reviewers": reviewers
    })
}

// ---------------------------------------------------------------------------
// Parity tests: GitHub, GitLab Cloud/Server, Azure DevOps Cloud/Server,
// Bitbucket Cloud/Data Center
// ---------------------------------------------------------------------------

async fn verify_github_parity(
    dir: &TempDir,
    ws: &Path,
    repo: &RepoRef,
    base_sha: &str,
    head_sha: &str,
) -> Vec<ChangedFile> {
    let base = "https://api.github.com";
    let event = dir.path.join("gh_event.json");
    fs::write(&event, json!({ "repository": { "full_name": "acme/app" }, "pull_request": gh_pr_json(base_sha, head_sha) }).to_string()).expect("gh event");
    let app = GitHubAppAdapter::with_transport(
        GitHubAppConfig::new("gh-tok"),
        MockGitHubTransport::new(base, base_sha.to_string(), head_sha.to_string()),
    );
    let action_tx = MockGitHubTransport::new(base, base_sha.to_string(), head_sha.to_string());
    let action = GitHubActionAdapter::with_transport(
        GitHubActionConfig {
            token: "gh-act".into(),
            event_path: event,
            repository: repo.clone(),
            workspace_dir: ws.to_path_buf(),
            api_base_url: base.into(),
        },
        action_tx.clone(),
    )
    .expect("gh action");
    let app_files =
        run_core_parity_suite(&app, Platform::Github, AdapterMode::App, repo, 42, 1).await;
    let act_files =
        run_core_parity_suite(&action, Platform::Github, AdapterMode::Action, repo, 42, 1).await;
    assert_eq!(app_files, act_files);
    assert_no_code_egress(&action_tx.requests(), &format!("{base}/"));
    app_files
}

async fn verify_gitlab_cloud_parity(
    dir: &TempDir,
    ws: &Path,
    repo: &RepoRef,
    base_sha: &str,
    head_sha: &str,
) -> Vec<ChangedFile> {
    let base = "https://gitlab.com/api/v4";
    let event = dir.path.join("gl_event.json");
    fs::write(&event, json!({ "project": { "path_with_namespace": "acme/app" }, "merge_request": gl_mr_json(base_sha, head_sha) }).to_string()).expect("gl event");
    let app = GitLabAppAdapter::with_transport(
        GitLabAppConfig::new("gl-tok"),
        MockGitLabTransport::new(base, "acme%2Fapp", base_sha.to_string(), head_sha.to_string()),
    );
    let action_tx =
        MockGitLabTransport::new(base, "acme%2Fapp", base_sha.to_string(), head_sha.to_string());
    let action = GitLabActionAdapter::with_transport(
        GitLabActionConfig {
            token: "gl-act".into(),
            auth: GitLabAuth::PrivateToken,
            api_base_url: base.into(),
            repository: repo.clone(),
            project_path: "acme/app".into(),
            workspace_dir: ws.to_path_buf(),
            event_path: Some(event),
            merge_request_iid: Some(42),
            base_sha: Some(base_sha.to_string()),
            head_sha: Some(head_sha.to_string()),
            bot_username: None,
        },
        action_tx.clone(),
    )
    .expect("gl action");
    let app_files =
        run_core_parity_suite(&app, Platform::Gitlab, AdapterMode::App, repo, 42, 1).await;
    let act_files =
        run_core_parity_suite(&action, Platform::Gitlab, AdapterMode::Action, repo, 42, 1).await;
    assert_eq!(app_files, act_files);
    assert_no_code_egress(&action_tx.requests(), &format!("{base}/"));
    app_files
}

async fn verify_ado_cloud_parity(
    dir: &TempDir,
    ws: &Path,
    repo: &RepoRef,
    base_sha: &str,
    head_sha: &str,
) -> Vec<ChangedFile> {
    let base = "https://dev.azure.com/acme/app/_apis";
    let event = dir.path.join("ado_event.json");
    fs::write(&event, json!({ "resource": ado_pr_json(base_sha, head_sha) }).to_string())
        .expect("ado event");
    let app = AzureDevOpsAppAdapter::with_transport(
        AzureDevOpsAppConfig::cloud("acme", "app", "ado-tok"),
        MockAdoTransport::new(base, base_sha.to_string(), head_sha.to_string()),
    );
    let action_tx = MockAdoTransport::new(base, base_sha.to_string(), head_sha.to_string());
    let action = AzureDevOpsActionAdapter::with_transport(
        AzureDevOpsActionConfig {
            token: "ado-act".into(),
            auth: AzureDevOpsAuth::Bearer,
            api_base_url: base.into(),
            repository: repo.clone(),
            repository_name: "app".into(),
            workspace_dir: ws.to_path_buf(),
            event_path: Some(event),
            pull_request_id: Some(42),
            source_branch: Some("refs/heads/feat/payments".into()),
            target_branch: Some("refs/heads/main".into()),
            base_sha: Some(base_sha.to_string()),
            head_sha: Some(head_sha.to_string()),
            bot_identity: None,
        },
        action_tx.clone(),
    )
    .expect("ado action");
    let app_files =
        run_core_parity_suite(&app, Platform::AzureDevops, AdapterMode::App, repo, 42, 1).await;
    let act_files =
        run_core_parity_suite(&action, Platform::AzureDevops, AdapterMode::Action, repo, 42, 1)
            .await;
    assert_eq!(app_files, act_files);
    assert_no_code_egress(&action_tx.requests(), &format!("{base}/"));
    app_files
}

async fn verify_bitbucket_cloud_parity(
    dir: &TempDir,
    ws: &Path,
    repo: &RepoRef,
    base_sha: &str,
    head_sha: &str,
) -> Vec<ChangedFile> {
    let base = "https://api.bitbucket.org/2.0";
    let event = dir.path.join("bb_cloud_event.json");
    fs::write(
        &event,
        json!({ "pullrequest": bb_cloud_pr_json(base_sha, head_sha, &[]) }).to_string(),
    )
    .expect("bb cloud event");
    let app = BitbucketAppAdapter::with_transport(
        BitbucketAppConfig::cloud("bb-tok"),
        MockBitbucketCloudTransport::new(base, base_sha.to_string(), head_sha.to_string()),
    );
    let action_tx =
        MockBitbucketCloudTransport::new(base, base_sha.to_string(), head_sha.to_string());
    let action = BitbucketActionAdapter::with_transport(
        BitbucketActionConfig {
            token: "bb-act".into(),
            auth: BitbucketAuth::Bearer,
            flavor: BitbucketFlavor::Cloud,
            api_base_url: base.into(),
            repository: repo.clone(),
            workspace_dir: ws.to_path_buf(),
            event_path: Some(event),
            pull_request_id: Some(42),
            source_branch: Some("feat/payments".into()),
            target_branch: Some("main".into()),
            base_sha: Some(base_sha.to_string()),
            head_sha: Some(head_sha.to_string()),
            bot_username: None,
        },
        action_tx.clone(),
    )
    .expect("bb cloud action");
    let app_files =
        run_core_parity_suite(&app, Platform::Bitbucket, AdapterMode::App, repo, 42, 1).await;
    let act_files =
        run_core_parity_suite(&action, Platform::Bitbucket, AdapterMode::Action, repo, 42, 1).await;
    assert_eq!(app_files, act_files);
    assert_no_code_egress(&action_tx.requests(), &format!("{base}/"));
    app_files
}

#[tokio::test]
async fn full_parity_across_github_gitlab_azure_devops_and_bitbucket() {
    let (dir, ws, base_sha, head_sha) = setup_git_workspace("all");
    let repo = RepoRef::parse("acme/app").expect("repo");

    let github_files = verify_github_parity(&dir, &ws, &repo, &base_sha, &head_sha).await;
    let gitlab_files = verify_gitlab_cloud_parity(&dir, &ws, &repo, &base_sha, &head_sha).await;
    let ado_files = verify_ado_cloud_parity(&dir, &ws, &repo, &base_sha, &head_sha).await;
    let bb_files = verify_bitbucket_cloud_parity(&dir, &ws, &repo, &base_sha, &head_sha).await;

    assert_eq!(gitlab_files, github_files);
    assert_eq!(ado_files, github_files);
    assert_eq!(bb_files, github_files);
}

#[tokio::test]
async fn self_managed_gitlab_and_onprem_azure_devops_server_parity() {
    let (dir, ws, base_sha, head_sha) = setup_git_workspace("servers");
    let repo = RepoRef::parse("acme/app").expect("repo");

    // Self-managed GitLab Server with nested subgroup namespace `acme/platform/app`.
    let gl_server = "https://git.corp.local/api/v4";
    let gl_tx = MockGitLabTransport::new(
        gl_server,
        "acme%2Fplatform%2Fapp",
        base_sha.clone(),
        head_sha.clone(),
    );
    let gl_app = GitLabAppAdapter::with_transport(
        GitLabAppConfig::new("gl-srv-tok")
            .with_api_base_url(gl_server)
            .with_auth(GitLabAuth::PrivateToken)
            .with_project_path("acme/platform/app")
            .with_bot_username("fogline-bot"),
        gl_tx.clone(),
    );
    run_core_parity_suite(&gl_app, Platform::Gitlab, AdapterMode::App, &repo, 42, 1).await;
    assert!(gl_tx.requests().iter().all(|r| r.url.starts_with(gl_server)));
    assert!(
        gl_tx
            .requests()
            .iter()
            .all(|r| r.headers.iter().any(|(k, v)| k == "PRIVATE-TOKEN" && v == "gl-srv-tok"))
    );

    // On-prem Azure DevOps Server (TFS collection URL) with PAT Basic auth.
    let ado_server = "https://tfs.corp.local/DefaultCollection/app/_apis";
    let ado_tx = MockAdoTransport::new(ado_server, base_sha.clone(), head_sha.clone());
    let ado_app = AzureDevOpsAppAdapter::with_transport(
        AzureDevOpsAppConfig::new("ado-pat")
            .with_api_base_url(ado_server)
            .with_auth(AzureDevOpsAuth::BasicPat)
            .with_bot_identity("svc-fogline"),
        ado_tx.clone(),
    );
    run_core_parity_suite(&ado_app, Platform::AzureDevops, AdapterMode::App, &repo, 42, 1).await;
    assert!(ado_tx.requests().iter().all(|r| r.url.starts_with(ado_server)));
    let expected_basic =
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(":ado-pat"));
    assert!(
        ado_tx
            .requests()
            .iter()
            .all(|r| r.headers.iter().any(|(k, v)| k == "Authorization" && v == &expected_basic))
    );

    // Self-hosted Bitbucket Data Center / Server (REST API 1.0) in App & Action modes.
    let bb_server = "https://bitbucket.corp.local/rest/api/1.0";
    let bb_tx = MockBitbucketDcTransport::new(bb_server, base_sha.clone(), head_sha.clone());
    let bb_app = BitbucketAppAdapter::with_transport(
        BitbucketAppConfig::data_center(bb_server, "bb-dc-pass")
            .with_auth(BitbucketAuth::Basic { username: "fogline-bot".into() })
            .with_bot_username("fogline-bot"),
        bb_tx.clone(),
    );
    let bb_app_files =
        run_core_parity_suite(&bb_app, Platform::Bitbucket, AdapterMode::App, &repo, 42, 1).await;
    assert!(bb_tx.requests().iter().all(|r| r.url.starts_with(bb_server)));
    let expected_bb_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("fogline-bot:bb-dc-pass")
    );
    assert!(
        bb_tx.requests().iter().all(|r| r
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == &expected_bb_basic))
    );

    let bb_event = dir.path.join("bb_dc_event.json");
    fs::write(
        &bb_event,
        json!({ "pullRequest": bb_dc_pr_json(&base_sha, &head_sha, &[]) }).to_string(),
    )
    .expect("bb dc event");
    let bb_act_tx = MockBitbucketDcTransport::new(bb_server, base_sha, head_sha);
    let bb_action = BitbucketActionAdapter::with_transport(
        BitbucketActionConfig {
            token: "bb-dc-act".into(),
            auth: BitbucketAuth::Bearer,
            flavor: BitbucketFlavor::DataCenter,
            api_base_url: bb_server.into(),
            repository: repo.clone(),
            workspace_dir: ws.clone(),
            event_path: Some(bb_event),
            pull_request_id: Some(42),
            source_branch: Some("feat/payments".into()),
            target_branch: Some("main".into()),
            base_sha: None,
            head_sha: None,
            bot_username: Some("fogline-bot".into()),
        },
        bb_act_tx.clone(),
    )
    .expect("bb dc action");
    let bb_act_files =
        run_core_parity_suite(&bb_action, Platform::Bitbucket, AdapterMode::Action, &repo, 42, 1)
            .await;
    assert_eq!(bb_app_files, bb_act_files);
    assert_no_code_egress(&bb_act_tx.requests(), &format!("{bb_server}/"));
}

#[tokio::test]
async fn action_modes_perform_zero_network_reads_and_block_egress() {
    let (dir, ws, base_sha, head_sha) = setup_git_workspace("zero-egress");
    let repo = RepoRef::parse("acme/app").expect("repo");
    let pr_ref = PullRequestRef { repo: repo.clone(), number: 42 };

    let gl_tx = MockGitLabTransport::new(
        "https://gitlab.com/api/v4",
        "acme%2Fapp",
        base_sha.clone(),
        head_sha.clone(),
    );
    let gl_action = GitLabActionAdapter::with_transport(
        GitLabActionConfig {
            token: "gl-job".into(),
            auth: GitLabAuth::JobToken,
            api_base_url: "https://gitlab.com/api/v4".into(),
            repository: repo.clone(),
            project_path: "acme/app".into(),
            workspace_dir: ws.clone(),
            event_path: None,
            merge_request_iid: Some(42),
            base_sha: Some(base_sha.clone()),
            head_sha: Some(head_sha.clone()),
            bot_username: None,
        },
        gl_tx.clone(),
    )
    .expect("gl action");
    let _ = gl_action.get_pull_request(&pr_ref).await.expect("gl pr");
    assert_eq!(gl_action.list_changed_files(&pr_ref).await.expect("gl files").len(), 3);
    let code = gl_action
        .get_file_content(&repo, &head_sha, "src/payments.rs")
        .await
        .expect("gl file")
        .expect("exists");
    assert!(code.contains(SENTINEL_CODE));
    assert!(gl_tx.requests().is_empty(), "GitLab Action must make zero HTTP calls for reads");

    let ado_tx = MockAdoTransport::new(
        "https://dev.azure.com/acme/app/_apis",
        base_sha.clone(),
        head_sha.clone(),
    );
    let ado_action = AzureDevOpsActionAdapter::with_transport(
        AzureDevOpsActionConfig {
            token: "ado-tok".into(),
            auth: AzureDevOpsAuth::Bearer,
            api_base_url: "https://dev.azure.com/acme/app/_apis".into(),
            repository: repo.clone(),
            repository_name: "app".into(),
            workspace_dir: ws.clone(),
            event_path: None,
            pull_request_id: Some(42),
            source_branch: Some("refs/heads/feat/payments".into()),
            target_branch: Some("refs/heads/main".into()),
            base_sha: Some(base_sha.clone()),
            head_sha: Some(head_sha.clone()),
            bot_identity: None,
        },
        ado_tx.clone(),
    )
    .expect("ado action");
    let _ = ado_action.get_pull_request(&pr_ref).await.expect("ado pr");
    assert_eq!(ado_action.list_changed_files(&pr_ref).await.expect("ado files").len(), 3);
    let ado_code = ado_action
        .get_file_content(&repo, &head_sha, "src/payments.rs")
        .await
        .expect("ado file")
        .expect("exists");
    assert!(ado_code.contains(SENTINEL_CODE));
    assert!(ado_tx.requests().is_empty(), "ADO Action must make zero HTTP calls for reads");

    assert_bitbucket_action_zero_reads(&repo, &pr_ref, ws, base_sha, head_sha).await;

    // Egress guard blocks both foreign hosts AND sibling path prefix confusion (`/api/v40/...`).
    let guard = ActionEgressGuard::new("https://gitlab.com/api/v4", gl_tx).expect("guard");
    for bad_url in ["https://evil.example.com/steal", "https://gitlab.com/api/v40/projects"] {
        let err = guard
            .send(HttpRequest {
                method: HttpMethod::Post,
                url: bad_url.into(),
                headers: Vec::new(),
                body: Some(SENTINEL_CODE.into()),
            })
            .await
            .expect_err("must block");
        assert!(matches!(err, PlatformError::EgressBlocked { .. }));
    }
    let _ = dir;
}

async fn assert_bitbucket_action_zero_reads(
    repo: &RepoRef,
    pr_ref: &PullRequestRef,
    ws: PathBuf,
    base_sha: String,
    head_sha: String,
) {
    let bb_tx = MockBitbucketCloudTransport::new(
        "https://api.bitbucket.org/2.0",
        base_sha.clone(),
        head_sha.clone(),
    );
    let bb_action = BitbucketActionAdapter::with_transport(
        BitbucketActionConfig {
            token: "bb-tok".into(),
            auth: BitbucketAuth::Bearer,
            flavor: BitbucketFlavor::Cloud,
            api_base_url: "https://api.bitbucket.org/2.0".into(),
            repository: repo.clone(),
            workspace_dir: ws,
            event_path: None,
            pull_request_id: Some(42),
            source_branch: Some("feat/payments".into()),
            target_branch: Some("main".into()),
            base_sha: Some(base_sha),
            head_sha: Some(head_sha.clone()),
            bot_username: None,
        },
        bb_tx.clone(),
    )
    .expect("bb action");
    let _ = bb_action.get_pull_request(pr_ref).await.expect("bb pr");
    assert_eq!(bb_action.list_changed_files(pr_ref).await.expect("bb files").len(), 3);
    let bb_code = bb_action
        .get_file_content(repo, &head_sha, "src/payments.rs")
        .await
        .expect("bb file")
        .expect("exists");
    assert!(bb_code.contains(SENTINEL_CODE));
    assert!(bb_tx.requests().is_empty(), "Bitbucket Action must make zero HTTP calls for reads");
}

#[tokio::test]
async fn gitlab_change_request_notes_and_ado_reviewer_votes_map_correctly() {
    struct AdoVotesTransport;
    impl HttpTransport for AdoVotesTransport {
        fn send(&self, _req: HttpRequest) -> TransportFuture<'_> {
            Box::pin(async {
                Ok(ok_json(&json!({
                    "value": [
                        { "id": "1", "displayName": "A", "uniqueName": "a", "vote": 10 },
                        { "id": "2", "displayName": "B", "uniqueName": "b", "vote": 5 },
                        { "id": "3", "displayName": "C", "uniqueName": "c", "vote": -5 },
                        { "id": "4", "displayName": "D", "uniqueName": "d", "vote": -10 },
                        { "id": "5", "displayName": "E", "uniqueName": "e", "vote": 0 }
                    ]
                })))
            })
        }
    }

    let (_dir, _ws, base_sha, head_sha) = setup_git_workspace("reviews");
    let repo = RepoRef::parse("acme/app").expect("repo");
    let pr_ref = PullRequestRef { repo, number: 42 };

    let gl_tx = MockGitLabTransport::new(
        "https://gitlab.com/api/v4",
        "acme%2Fapp",
        base_sha.clone(),
        head_sha.clone(),
    );
    gl_tx.state.lock().expect("lock").extra_review_notes.push(json!({
        "id": 900, "author": { "id": 3, "username": "carol", "bot": false },
        "body": "requested changes", "system": true
    }));
    let gl = GitLabAppAdapter::with_transport(GitLabAppConfig::new("tok"), gl_tx);
    let gl_reviews = gl.list_reviews(&pr_ref).await.expect("gl reviews");
    assert_eq!(gl_reviews.len(), 2);
    assert!(gl_reviews.iter().any(|r| r.author_login == "bob" && r.state == ReviewState::Approved));
    assert!(
        gl_reviews
            .iter()
            .any(|r| r.author_login == "carol" && r.state == ReviewState::ChangesRequested)
    );

    let ado = AzureDevOpsAppAdapter::with_transport(
        AzureDevOpsAppConfig::cloud("acme", "app", "tok"),
        AdoVotesTransport,
    );
    let ado_reviews = ado.list_reviews(&pr_ref).await.expect("ado reviews");
    let states: Vec<ReviewState> = ado_reviews.into_iter().map(|r| r.state).collect();
    assert_eq!(
        states,
        vec![
            ReviewState::Approved,
            ReviewState::Approved,
            ReviewState::ChangesRequested,
            ReviewState::ChangesRequested,
            ReviewState::Pending,
        ]
    );
}

#[tokio::test]
async fn pagination_origin_check_and_ado_continuation_token() {
    struct OffOriginLinkTx {
        log: Arc<Mutex<Vec<String>>>,
        body: &'static str,
    }
    impl HttpTransport for OffOriginLinkTx {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            let log = Arc::clone(&self.log);
            let body = self.body;
            Box::pin(async move {
                log.lock().expect("lock").push(req.url);
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![(
                        "Link".into(),
                        "<https://evil.example/next?p=2>; rel=\"next\"".into(),
                    )],
                    body: body.to_string(),
                })
            })
        }
    }
    struct ContinuationTx(Arc<Mutex<u32>>);
    impl HttpTransport for ContinuationTx {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            let count = Arc::clone(&self.0);
            Box::pin(async move {
                let mut n = count.lock().expect("lock");
                *n += 1;
                if *n == 1 {
                    Ok(HttpResponse {
                        status: 200,
                        headers: vec![("x-ms-continuationtoken".into(), "page-2".into())],
                        body: json!({ "value": [{ "id": 10, "isDeleted": false, "comments": [{ "id": 1, "author": { "id": "u1", "displayName": "Alice" }, "content": "first", "commentType": "text" }] }] }).to_string(),
                    })
                } else {
                    assert!(req.url.contains("continuationToken=page-2"));
                    Ok(ok_json(
                        &json!({ "value": [{ "id": 11, "isDeleted": false, "comments": [{ "id": 1, "author": { "id": "u2", "displayName": "Bob" }, "content": "second", "commentType": "text" }] }] }),
                    ))
                }
            })
        }
    }

    let repo = RepoRef::parse("acme/app").expect("repo");
    let pr_ref = PullRequestRef { repo, number: 42 };

    let gl_log = Arc::new(Mutex::new(Vec::new()));
    let gl = GitLabAppAdapter::with_transport(
        GitLabAppConfig::new("tok"),
        OffOriginLinkTx { log: Arc::clone(&gl_log), body: "[]" },
    );
    assert!(matches!(gl.list_comments(&pr_ref).await, Err(PlatformError::Transport(_))));
    assert_eq!(gl_log.lock().expect("lock").len(), 1);

    let ado_log = Arc::new(Mutex::new(Vec::new()));
    let ado = AzureDevOpsAppAdapter::with_transport(
        AzureDevOpsAppConfig::cloud("acme", "app", "tok"),
        OffOriginLinkTx { log: Arc::clone(&ado_log), body: r#"{"value":[]}"# },
    );
    assert!(matches!(ado.list_comments(&pr_ref).await, Err(PlatformError::Transport(_))));
    assert_eq!(ado_log.lock().expect("lock").len(), 1);

    let ado_cont = AzureDevOpsAppAdapter::with_transport(
        AzureDevOpsAppConfig::cloud("acme", "app", "tok"),
        ContinuationTx(Arc::new(Mutex::new(0))),
    );
    let comments = ado_cont.list_comments(&pr_ref).await.expect("paginated ado comments");
    assert_eq!(comments.len(), 2);
}

#[test]
fn webhooks_bypass_parser_and_least_privilege_manifests() {
    // GitHub HMAC-SHA256
    let secret = b"gh_secret";
    let payload = br#"{"action":"opened"}"#;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("key");
    mac.update(payload);
    let header = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    verify_webhook_signature(secret, payload, &header).expect("valid gh webhook");
    assert!(verify_webhook_signature(b"", payload, &header).is_err());

    // GitLab X-Gitlab-Token
    assert!(verify_gitlab_webhook_token("gl_secret", "gl_secret"));
    assert!(!verify_gitlab_webhook_token("gl_secret", "wrong"));
    assert!(!verify_gitlab_webhook_token("gl_secret", "gl_secre"));
    assert!(!verify_gitlab_webhook_token("", ""));
    assert!(!verify_gitlab_webhook_token("", "anything"));

    // Azure DevOps shared secret
    assert!(verify_azure_devops_webhook_secret("ado_secret", "ado_secret"));
    assert!(!verify_azure_devops_webhook_secret("ado_secret", "wrong"));
    assert!(!verify_azure_devops_webhook_secret("", ""));
    assert!(!verify_azure_devops_webhook_secret("ado_secret", ""));

    // Shared `/fogline bypass` parsing
    let cmd = parse_bypass_command(&PrComment {
        id: "1".into(),
        author_login: "lead".into(),
        body: "/fogline bypass incident #123".into(),
        html_url: None,
        created_at: None,
        updated_at: None,
    })
    .expect("bypass parsed");
    assert_eq!(cmd.reason, "incident #123");

    // Least-privilege manifests
    assert_eq!(GitHubAppPermissions::least_privilege().contents, "read");
    assert_eq!(GitLabAppPermissions::least_privilege().repository, "read_repository");
    assert_eq!(AzureDevOpsAppPermissions::least_privilege().code, "vso.code");
    assert_eq!(BitbucketAppPermissions::least_privilege().repository, "repository");

    // Bitbucket X-Hub-Signature HMAC-SHA256
    let bb_secret = b"bb_webhook_secret";
    let mut bb_mac = Hmac::<Sha256>::new_from_slice(bb_secret).expect("key");
    bb_mac.update(payload);
    let bb_header = format!("sha256={}", hex::encode(bb_mac.finalize().into_bytes()));
    verify_bitbucket_webhook_signature(bb_secret, payload, &bb_header).expect("valid bb webhook");
    assert!(verify_bitbucket_webhook_signature(b"", payload, &bb_header).is_err());
    assert!(verify_bitbucket_webhook_signature(bb_secret, payload, "sha1=deadbeef").is_err());
    assert!(verify_bitbucket_webhook_signature(bb_secret, payload, "sha256=not-hex").is_err());
    assert!(verify_bitbucket_webhook_signature(bb_secret, payload, "sha256=deadbeef").is_err());
    assert!(verify_bitbucket_webhook_signature(b"wrong_secret", payload, &bb_header).is_err());
}

#[tokio::test]
async fn bitbucket_reviews_and_pagination_security() {
    struct OffOriginNextTx(Arc<Mutex<u32>>);
    impl HttpTransport for OffOriginNextTx {
        fn send(&self, _req: HttpRequest) -> TransportFuture<'_> {
            let calls = Arc::clone(&self.0);
            Box::pin(async move {
                *calls.lock().expect("lock") += 1;
                Ok(ok_json(&json!({
                    "values": [],
                    "next": "https://evil.example.com/2.0/comments?page=2"
                })))
            })
        }
    }

    struct DcPagedCommentsTx(Arc<Mutex<u32>>);
    impl HttpTransport for DcPagedCommentsTx {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            let calls = Arc::clone(&self.0);
            Box::pin(async move {
                let mut n = calls.lock().expect("lock");
                *n += 1;
                if *n == 1 {
                    Ok(ok_json(&json!({
                        "isLastPage": false,
                        "nextPageStart": 10,
                        "values": [{
                            "action": "COMMENTED",
                            "comment": { "id": 1, "version": 0, "author": { "id": 1, "name": "alice" }, "text": "first" }
                        }]
                    })))
                } else {
                    assert!(req.url.contains("start=10"));
                    Ok(ok_json(&json!({
                        "isLastPage": true,
                        "values": [{
                            "action": "COMMENTED",
                            "comment": { "id": 2, "version": 0, "author": { "id": 2, "name": "bob" }, "text": "second" }
                        }]
                    })))
                }
            })
        }
    }

    let (_dir, _ws, base_sha, head_sha) = setup_git_workspace("bb-extra");
    let repo = RepoRef::parse("acme/app").expect("repo");
    let pr_ref = PullRequestRef { repo, number: 42 };

    // Cloud participant changes_requested
    let cloud_tx = MockBitbucketCloudTransport::new(
        "https://api.bitbucket.org/2.0",
        base_sha.clone(),
        head_sha.clone(),
    );
    cloud_tx.state.lock().expect("lock").extra_participants.push(json!({
        "user": { "nickname": "carol", "account_id": "3", "type": "user" },
        "state": "changes_requested",
        "approved": false
    }));
    let cloud = BitbucketAppAdapter::with_transport(BitbucketAppConfig::cloud("tok"), cloud_tx);
    let reviews = cloud.list_reviews(&pr_ref).await.expect("cloud reviews");
    assert!(reviews.iter().any(|r| r.author_login == "bob" && r.state == ReviewState::Approved));
    assert!(
        reviews
            .iter()
            .any(|r| r.author_login == "carol" && r.state == ReviewState::ChangesRequested)
    );

    // Data Center reviewer NEEDS_WORK
    let dc_tx = MockBitbucketDcTransport::new(
        "https://bitbucket.corp.local/rest/api/1.0",
        base_sha,
        head_sha,
    );
    dc_tx.state.lock().expect("lock").extra_reviewers.push(json!({
        "user": { "id": 3, "name": "carol", "slug": "carol", "type": "NORMAL" },
        "approved": false,
        "status": "NEEDS_WORK"
    }));
    let dc = BitbucketAppAdapter::with_transport(
        BitbucketAppConfig::data_center("https://bitbucket.corp.local/rest/api/1.0", "tok"),
        dc_tx,
    );
    let dc_reviews = dc.list_reviews(&pr_ref).await.expect("dc reviews");
    assert!(dc_reviews.iter().any(|r| r.author_login == "bob" && r.state == ReviewState::Approved));
    assert!(
        dc_reviews
            .iter()
            .any(|r| r.author_login == "carol" && r.state == ReviewState::ChangesRequested)
    );

    // Cloud rejects off-origin `next` pagination URL
    let calls = Arc::new(Mutex::new(0_u32));
    let off_origin = BitbucketAppAdapter::with_transport(
        BitbucketAppConfig::cloud("tok"),
        OffOriginNextTx(Arc::clone(&calls)),
    );
    assert!(matches!(off_origin.list_comments(&pr_ref).await, Err(PlatformError::Transport(_))));
    assert_eq!(*calls.lock().expect("lock"), 1);

    // Data Center follows `nextPageStart` pagination
    let dc_paged = BitbucketAppAdapter::with_transport(
        BitbucketAppConfig::data_center("https://bitbucket.corp.local/rest/api/1.0", "tok"),
        DcPagedCommentsTx(Arc::new(Mutex::new(0))),
    );
    let paged_comments = dc_paged.list_comments(&pr_ref).await.expect("dc paged comments");
    assert_eq!(paged_comments.len(), 2);
}
