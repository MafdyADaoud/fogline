//! Tests for `integrations/github-action`: `run.sh` with the real binary, a real git repository and
//! a local stand-in for the GitHub API.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{Value, json};
use serde_yaml_ng::Value as Yaml;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

const BLOCKING_POLICY: &str = "version: 1\ngates:\n  - name: core\n    paths: [\"core/**\"]\n    \
     when: { or_size_gte: 1 }\n    mode: soft_block\n    \
     bypass: { roles: [lead], reason_required: true }\n\
     briefing: { min_changed_lines: 1 }\nllm: { provider: openai }\n";

fn action_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/github-action")
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git").arg("-C").arg(repo).args(args).output().expect("run git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A request the action sent: `METHOD path`, and the JSON body (`null` when empty).
type Requests = Arc<Mutex<Vec<(String, Value)>>>;

/// Answers GitHub REST calls and, under `/v1`, an OpenAI-compatible model.
fn spawn_api(pull_request: Value, comments: Value) -> (u16, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let requests: Requests = Arc::default();
    let log = Arc::clone(&requests);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            answer(stream, &pull_request, &comments, &log);
        }
    });
    (port, requests)
}

fn answer(mut stream: TcpStream, pull_request: &Value, comments: &Value, log: &Requests) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read header");
        if line.trim().is_empty() {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = v.trim().parse().expect("content length");
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("read body");
    let call = first.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    log.lock()
        .expect("lock")
        .push((call.clone(), serde_json::from_slice(&body).unwrap_or_default()));

    let reply = if call.contains("/chat/completions") {
        let briefing = json!({
            "summary": "Changes the core.", "risky_spots": [], "what_to_check": ["The core"]
        });
        json!({
            "model": "test",
            "choices": [{ "message": { "content": briefing.to_string() } }],
            "usage": { "prompt_tokens": 1, "completion_tokens": 1 }
        })
    } else if call.starts_with("GET") && call.contains("/comments") {
        comments.clone()
    } else if call.starts_with("GET") && call.contains("/pulls/7") {
        pull_request.clone()
    } else {
        json!({
            "id": 1, "body": "", "user": { "login": "github-actions[bot]", "id": 2, "type": "Bot" },
            "status": "completed"
        })
    };
    let reply = reply.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
        reply.len()
    );
}

/// A repository whose pull request #7 edits `core/`, with a target branch that has a policy.
struct Fixture {
    dir: PathBuf,
    pull_request: Value,
    comments: Value,
}

struct ActionRun {
    output: Output,
    summary: String,
    requests: Vec<(String, Value)>,
}

impl ActionRun {
    fn text(&self) -> String {
        format!(
            "{}{}",
            String::from_utf8_lossy(&self.output.stdout),
            String::from_utf8_lossy(&self.output.stderr)
        )
    }

    fn check_run(&self) -> Option<&Value> {
        self.requests.iter().find(|(c, _)| c == "POST /repos/acme/app/check-runs").map(|(_, b)| b)
    }

    fn writes(&self) -> usize {
        self.requests.iter().filter(|(c, _)| !c.starts_with("GET")).count()
    }
}

impl Fixture {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fogline-action-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let origin = dir.join("origin");
        fs::create_dir_all(origin.join("core")).expect("mkdir");
        git(&origin, &["init", "-q", "-b", "main"]);
        git(&origin, &["config", "user.name", "Dev"]);
        git(&origin, &["config", "user.email", "dev@example.com"]);
        fs::write(origin.join(".fogline.yml"), BLOCKING_POLICY).expect("policy");
        fs::write(origin.join("core/a.txt"), "one\n").expect("core");
        git(&origin, &["add", "."]);
        git(&origin, &["commit", "-qm", "base"]);
        let base = git(&origin, &["rev-parse", "HEAD"]);

        // The pull request changes the core and tries to switch its own gate off.
        git(&origin, &["checkout", "-qb", "feature"]);
        fs::write(origin.join("core/a.txt"), "one\ntwo\n").expect("core");
        fs::write(origin.join(".fogline.yml"), "version: 1\n").expect("policy");
        git(&origin, &["commit", "-qam", "change"]);
        let head = git(&origin, &["rev-parse", "HEAD"]);
        git(&origin, &["update-ref", "refs/pull/7/head", &head]);
        git(&origin, &["checkout", "-q", "main"]);

        let pull_request = json!({
            "number": 7, "title": "Change the core", "body": "", "state": "open", "draft": false,
            "user": { "login": "mallory", "id": 1, "type": "User" },
            "base": { "ref": "main", "sha": base },
            "head": { "ref": "feature", "sha": head, "repo": { "full_name": "acme/app" } }
        });
        Self { dir, pull_request, comments: json!([]) }
    }

    fn opened_from_fork(mut self) -> Self {
        self.pull_request["head"]["repo"]["full_name"] = json!("mallory/app");
        self
    }

    fn with_comment(mut self, login: &str, body: &str) -> Self {
        self.comments = json!([{
            "id": 5, "body": body, "user": { "login": login, "id": 3, "type": "User" },
            "created_at": "2026-12-24T10:00:00Z", "updated_at": "2026-12-24T10:00:00Z"
        }]);
        self
    }

    fn run(&self, event_name: &str, clone_args: &[&str], inputs: &[(&str, &str)]) -> ActionRun {
        let work = self.dir.join("work");
        let mut clone = Command::new("git");
        clone.args(["clone", "-q"]).args(clone_args);
        clone.arg(format!("file://{}", self.dir.join("origin").display())).arg(&work);
        assert!(clone.status().expect("git clone").success());

        let event = if event_name == "issue_comment" {
            json!({ "repository": { "full_name": "acme/app" },
                    "issue": { "number": 7, "pull_request": {} } })
        } else {
            json!({ "repository": { "full_name": "acme/app" }, "pull_request": self.pull_request })
        };
        let event_path = self.dir.join("event.json");
        fs::write(&event_path, event.to_string()).expect("event");
        let summary_path = self.dir.join("summary.md");
        fs::write(&summary_path, "").expect("summary");

        let (port, requests) = spawn_api(self.pull_request.clone(), self.comments.clone());
        let api = format!("http://127.0.0.1:{port}");
        let bin_dir = Path::new(env!("CARGO_BIN_EXE_fogline")).parent().expect("bin dir");
        let path = std::env::var("PATH").expect("PATH");
        let output = Command::new("bash")
            .arg(action_dir().join("run.sh"))
            .env("PATH", format!("{}:{path}", bin_dir.display()))
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .env("RUNNER_TEMP", &self.dir)
            .env("GITHUB_WORKSPACE", &work)
            .env("GITHUB_EVENT_NAME", event_name)
            .env("GITHUB_EVENT_PATH", &event_path)
            .env("GITHUB_REPOSITORY", "acme/app")
            .env("GITHUB_API_URL", &api)
            .env("GITHUB_TOKEN", "token")
            .env("GITHUB_STEP_SUMMARY", &summary_path)
            .env("INPUT_GATE", "true")
            .env("INPUT_BRIEF", "auto")
            .env("INPUT_LLM_API_KEY", "")
            .env("INPUT_LLM_BASE_URL", format!("{api}/v1"))
            .env("INPUT_BYPASS_ROLES", "alice=lead")
            .env("INPUT_DB", "")
            .env("INPUT_PATH", ".")
            .env("INPUT_DRY_RUN", "false")
            .envs(inputs.iter().copied())
            .output()
            .expect("run run.sh");
        let requests = requests.lock().expect("lock").clone();
        ActionRun { output, summary: fs::read_to_string(summary_path).expect("summary"), requests }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn gate_uses_the_policy_of_the_target_branch() {
    let run = Fixture::new().run("pull_request", &[], &[]);
    assert!(run.output.status.success(), "{}", run.text());
    let check = run.check_run().expect("check run");
    // The pull request itself removes the gate; that must not count until it is merged.
    assert_eq!(check["conclusion"], "action_required");
    assert!(run.summary.contains("soft_block (rule: core"), "{}", run.summary);
}

#[test]
fn shallow_checkout_is_completed() {
    let run = Fixture::new().run("pull_request", &["--depth", "1"], &[]);
    assert!(run.output.status.success(), "{}", run.text());
    assert_eq!(run.check_run().expect("check run")["conclusion"], "action_required");
}

#[test]
fn bypass_comment_from_a_lead_opens_the_gate() {
    let fixture = Fixture::new().with_comment("alice", "/fogline bypass hotfix for the outage");
    let run = fixture.run("issue_comment", &[], &[("INPUT_LLM_API_KEY", "key")]);
    assert!(run.output.status.success(), "{}", run.text());
    assert_eq!(run.check_run().expect("check run")["conclusion"], "success");
    // Anyone can comment, so a comment must never spend the LLM budget.
    assert!(run.requests.iter().all(|(call, _)| !call.contains("/v1/")));
}

#[test]
fn bypass_comment_from_anyone_else_does_not() {
    let fixture = Fixture::new().with_comment("mallory", "/fogline bypass trust me");
    let run = fixture.run("issue_comment", &[], &[]);
    assert!(run.output.status.success(), "{}", run.text());
    assert_eq!(run.check_run().expect("check run")["conclusion"], "action_required");
}

#[test]
fn fork_pull_requests_only_get_a_job_summary() {
    let run =
        Fixture::new().opened_from_fork().run("pull_request", &[], &[("INPUT_BRIEF", "true")]);
    assert!(run.output.status.success(), "{}", run.text());
    assert_eq!(run.writes(), 0, "{:?}", run.requests);
    assert!(run.summary.contains("soft_block (rule: core"), "{}", run.summary);
}

#[test]
fn briefing_is_posted_when_a_key_is_given() {
    let run = Fixture::new().run("pull_request", &[], &[("INPUT_LLM_API_KEY", "key")]);
    assert!(run.output.status.success(), "{}", run.text());
    let comment = run
        .requests
        .iter()
        .find(|(call, _)| call == "POST /repos/acme/app/issues/7/comments")
        .expect("briefing comment");
    assert!(comment.1["body"].as_str().expect("body").contains("Changes the core."));
    assert!(run.check_run().is_some());
}

#[test]
fn a_failed_briefing_fails_the_job_but_keeps_the_gate() {
    // Asked for a briefing without giving a key.
    let run = Fixture::new().run("pull_request", &[], &[("INPUT_BRIEF", "true")]);
    assert!(!run.output.status.success(), "{}", run.text());
    assert!(run.text().contains("The briefing could not be written"), "{}", run.text());
    assert!(run.check_run().is_some());
}

#[test]
fn other_events_do_nothing() {
    let mut fixture = Fixture::new();
    fixture.pull_request = Value::Null;
    let run = fixture.run("push", &[], &[]);
    assert!(run.output.status.success(), "{}", run.text());
    assert_eq!(run.requests, []);
}

#[test]
fn action_installs_the_release_of_this_version() {
    let raw = fs::read_to_string(action_dir().join("action.yml")).expect("action.yml");
    let action: Yaml = serde_yaml_ng::from_str(&raw).expect("valid YAML");
    let version = action["inputs"]["version"]["default"].as_str().expect("version default");
    assert_eq!(version, format!("v{}", env!("CARGO_PKG_VERSION")));
    // `${{ }}` inside a script would let a pull request inject commands.
    for step in action["runs"]["steps"].as_sequence().expect("steps") {
        assert!(!step["run"].as_str().expect("run").contains("${{"));
    }
}

/// Runs `install.sh` for `version` with stand-ins for `curl` and `gh`, and returns the calls they got.
fn install_calls(version: &str) -> String {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fogline-install-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for sub in ["tools", "release", "runner"] {
        fs::create_dir_all(dir.join(sub)).expect("mkdir");
    }
    let script = |path: PathBuf, body: &str| {
        fs::write(&path, format!("#!/usr/bin/env bash\n{body}\n")).expect("write script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    };
    script(
        dir.join("tools/curl"),
        "while [ \"$1\" != -o ]; do shift; done\n\
         echo \"curl $3\" >> \"$FAKE/calls\"\ncp \"$FAKE/release/$2\" \"$2\"",
    );
    script(dir.join("tools/gh"), "echo \"gh $*\" >> \"$FAKE/calls\"");
    script(dir.join("release/fogline"), "echo fogline");

    // The script picks its checksum tool by system, so name the one the test runs on.
    let (os, target) = if cfg!(target_os = "macos") {
        ("macOS", "x86_64-apple-darwin")
    } else {
        ("Linux", "x86_64-unknown-linux-musl")
    };
    let archive = format!("fogline-{version}-{target}.tar.gz");
    let packed = Command::new("bash")
        .current_dir(dir.join("release"))
        .args(["-c", "tar -czf \"$0\" fogline && shasum -a 256 \"$0\" > SHA256SUMS.txt", &archive])
        .status()
        .expect("pack release");
    assert!(packed.success());

    let path = std::env::var("PATH").expect("PATH");
    let out = Command::new("bash")
        .arg(action_dir().join("install.sh"))
        .env("PATH", format!("{}:{path}", dir.join("tools").display()))
        .env("FAKE", &dir)
        .env("RUNNER_TEMP", dir.join("runner"))
        .env("RUNNER_OS", os)
        .env("RUNNER_ARCH", "X64")
        .env("GITHUB_SERVER_URL", "https://github.com")
        .env("GITHUB_PATH", dir.join("github-path"))
        .env("INPUT_BINARY", "")
        .env("INPUT_VERSION", version)
        .output()
        .expect("run install.sh");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let calls = fs::read_to_string(dir.join("calls")).expect("calls");
    let _ = fs::remove_dir_all(&dir);
    calls
}

#[test]
fn only_releases_from_before_the_move_may_be_signed_by_the_old_repository() {
    // GitHub finds attestations from before the move only through the old owner.
    let old = "--owner MafdyADaoud --signer-workflow MafdyADaoud/fogline/";
    let new = "--repo fogline-dev/fogline --signer-workflow fogline-dev/fogline/";
    for (version, source) in
        [("v0.1.0", old), ("v0.2.0", old), ("v0.2.1", new), ("v0.2.0-rc.1", new)]
    {
        let calls = install_calls(version);
        assert!(
            calls.contains(&format!("{source}.github/workflows/release.yml")),
            "{version}: {calls}"
        );
        assert!(
            calls.contains(&format!(
                "curl https://github.com/fogline-dev/fogline/releases/download/{version}/"
            )),
            "{version}: {calls}"
        );
    }
}
