//! Integration tests for `fogline` CLI (`scan`, `map --html`, `policy validate|explain`, `demo`).

use std::fmt::Write as _;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fogline_core::{
    CriticalityInputs, MemberSignals, ModuleInput, Policy, Preset, Signal, SignalKind,
    VisibilityLevel, evaluate_repo,
};
use fogline_store::SqliteStore;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join(format!("fogline-cli-{name}-{}-{nanos}-{seq}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fogline_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_fogline"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git").arg("-C").arg(repo).args(args).output().expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn materialize_fixture(name: &str) -> TempDir {
    let fdir = repo_root().join("fixtures").join(name);
    let repo = TempDir::new(name);
    run_git(&repo.path, &["init", "-b", "main"]);
    let stream = File::open(fdir.join("history.fi")).expect("open history.fi");
    let status = Command::new("git")
        .arg("-C")
        .arg(&repo.path)
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::from(stream))
        .status()
        .expect("run git fast-import");
    assert!(status.success(), "git fast-import failed for {name}");
    run_git(&repo.path, &["checkout", "-f", "main", "--quiet"]);
    repo
}

#[test]
fn demo_and_policy_validate_explain_work_on_repo_policy() {
    let root = repo_root();

    let demo = Command::new(fogline_bin()).arg("demo").output().expect("run fogline demo");
    assert!(demo.status.success());
    let demo_out = String::from_utf8_lossy(&demo.stdout);
    assert!(demo_out.contains("Fogline scoring demo"));

    let policy_file = root.join(".fogline.yml");
    let val = Command::new(fogline_bin())
        .args(["policy", "validate", "--file"])
        .arg(&policy_file)
        .output()
        .expect("run policy validate");
    assert!(val.status.success(), "{}", String::from_utf8_lossy(&val.stderr));
    let val_out = String::from_utf8_lossy(&val.stdout);
    assert!(val_out.contains("OK:"));
    assert!(val_out.contains("visibility=Private"));

    let exp = Command::new(fogline_bin())
        .args(["policy", "explain", "crates/fogline-core/src/score.rs", "--file"])
        .arg(&policy_file)
        .output()
        .expect("run policy explain");
    assert!(exp.status.success(), "{}", String::from_utf8_lossy(&exp.stderr));
    let exp_out = String::from_utf8_lossy(&exp.stdout);
    assert!(exp_out.contains("Critical path match: yes"));
    assert!(exp_out.contains("core-soft-gate"));
    assert!(exp_out.contains("[source: repo]"));
    assert!(exp_out.contains("require_consent has no effect yet"), "stdout: {exp_out}");

    let tmp = TempDir::new("bad-policy");
    let bad_file = tmp.path.join(".fogline.yml");
    fs::write(&bad_file, "version: 99\npreset: balanced\n").expect("write bad policy");
    let bad = Command::new(fogline_bin())
        .args(["policy", "validate", "--file"])
        .arg(&bad_file)
        .output()
        .expect("run policy validate on invalid file");
    assert!(!bad.status.success());
}

#[test]
fn policy_validate_reports_out_of_range_values() {
    let tmp = TempDir::new("range-policy");
    let file = tmp.path.join(".fogline.yml");
    fs::write(&file, "version: 1\nscoring:\n  expert_threshold: 1.5\n").expect("write policy");
    let out = Command::new(fogline_bin())
        .args(["policy", "validate", "--file"])
        .arg(&file)
        .output()
        .expect("run policy validate on out-of-range file");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("scoring.expert_threshold"), "stderr: {stderr}");
    assert!(stderr.contains("1.5"), "stderr: {stderr}");
    assert!(stderr.contains("at most 1"), "stderr: {stderr}");
}

#[test]
fn default_scan_database_is_ignored_by_git() {
    // Privacy: the local database holds per-member emails and scores and must never be
    // committed by accident.
    let repo = materialize_fixture("git-ai-notes");
    let out = Command::new(fogline_bin())
        .arg("scan")
        .arg(&repo.path)
        .args(["--months", "0"])
        .output()
        .expect("run fogline scan");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(repo.path.join(".fogline").join("fogline.db").exists());

    let status = Command::new("git")
        .arg("-C")
        .arg(&repo.path)
        .args(["status", "--porcelain", "--untracked-files=all"])
        .output()
        .expect("run git status");
    let untracked = String::from_utf8_lossy(&status.stdout);
    assert!(untracked.trim().is_empty(), "scan left files git would commit: {untracked}");
}

#[test]
fn scan_reports_ai_share_and_is_idempotent_across_reruns() {
    let git_ai_repo = materialize_fixture("git-ai-notes");
    let db_dir = TempDir::new("scan-db");
    let db_path = db_dir.path.join("fogline.db");

    for _ in 0..2 {
        let out = Command::new(fogline_bin())
            .arg("scan")
            .arg(&git_ai_repo.path)
            .args(["--months", "0", "--db"])
            .arg(&db_path)
            .output()
            .expect("run fogline scan");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("AI: 16, Human: 4, Unknown: 10"), "stdout: {stdout}");
        assert!(stdout.contains("AI share: 53.3%"), "stdout: {stdout}");
        assert!(stdout.contains("Critical modules:"), "stdout: {stdout}");
        assert!(stdout.contains("Next: run `fogline map"), "stdout: {stdout}");
        // The hint keeps `--months 0`, so `map` shows the same history window.
        assert!(stdout.contains(" --months 0` to see"), "stdout: {stdout}");
    }

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let store = SqliteStore::open_path(&db_path).await.expect("open db");
        assert_eq!(store.count_rows("repos").await.expect("repos"), 1);
        assert_eq!(store.count_rows("commits").await.expect("commits"), 3);
        // Bob's human lines, two AI commits and Alice's unattributed commit
        // (`authored_unknown`, issue #65).
        assert_eq!(store.count_rows("signals").await.expect("signals"), 4);
    });

    let trailers_repo = materialize_fixture("ai-trailers");
    let trailers_out = Command::new(fogline_bin())
        .arg("scan")
        .arg(&trailers_repo.path)
        .args(["--months", "0", "--no-store"])
        .output()
        .expect("scan ai-trailers");
    assert!(trailers_out.status.success());
    let trailers_stdout = String::from_utf8_lossy(&trailers_out.stdout);
    assert!(trailers_stdout.contains("AI: 15, Human: 0, Unknown: 4"), "stdout: {trailers_stdout}");
    assert!(trailers_stdout.contains("AI share: 78.9%"), "stdout: {trailers_stdout}");
}

#[test]
fn hand_written_history_without_attribution_still_earns_credit() {
    // A repository with no Git AI notes and no AI trailers: every line is unknown.
    // Before issue #65 this produced no signals and every member scored 0.
    let repo = TempDir::new("hand-written");
    run_git(&repo.path, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(repo.path.join("src/billing")).expect("mkdir");
    for (i, (name, email)) in
        [("Ana", "ana@example.com"), ("Ben", "ben@example.com")].iter().cycle().take(6).enumerate()
    {
        let mut body = String::new();
        for line in 0..=i {
            let _ = writeln!(body, "pub fn f{line}() -> u32 {{ {line} }}");
        }
        fs::write(repo.path.join("src/billing/lib.rs"), body).expect("write file");
        run_git(&repo.path, &["add", "-A"]);
        let msg = format!("change {i}");
        run_git(
            &repo.path,
            &[
                "-c",
                &format!("user.name={name}"),
                "-c",
                &format!("user.email={email}"),
                "commit",
                "-q",
                "-m",
                &msg,
            ],
        );
    }

    let db_dir = TempDir::new("hand-written-db");
    let db_path = db_dir.path.join("fogline.db");
    let out = Command::new(fogline_bin())
        .arg("scan")
        .arg(&repo.path)
        .args(["--months", "0", "--db"])
        .arg(&db_path)
        .output()
        .expect("run fogline scan");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Human: 0, Unknown: 6"), "stdout: {stdout}");
    assert!(stdout.contains("AI share: 0.0%"), "stdout: {stdout}");

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let store = SqliteStore::open_path(&db_path).await.expect("open db");
        // One `authored_unknown` signal per commit, and a score row for both authors.
        assert_eq!(store.count_rows("signals").await.expect("signals"), 6);
        assert_eq!(store.count_rows("comprehension_scores").await.expect("scores"), 2);
    });
}

#[test]
fn help_lists_only_commands_that_work() {
    let out = Command::new(fogline_bin()).arg("--help").output().expect("run fogline --help");
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for shown in [
        "scan", "map", "profile", "consent", "brief", "check", "gate", "digest", "report",
        "policy", "mcp", "hook", "incident", "otel", "demo",
    ] {
        assert!(help.contains(&format!("  {shown} ")), "`{shown}` missing from help: {help}");
    }

    // Streamable HTTP MCP refuses to start without an OAuth secret.
    let mcp_http = Command::new(fogline_bin())
        .args(["mcp", "--http"])
        .env_remove("FOGLINE_MCP_OAUTH_SECRET")
        .output()
        .expect("run mcp --http without secret");
    assert!(!mcp_http.status.success());
    assert!(
        String::from_utf8_lossy(&mcp_http.stderr).contains("FOGLINE_MCP_OAUTH_SECRET"),
        "stderr: {}",
        String::from_utf8_lossy(&mcp_http.stderr)
    );
}

#[test]
fn two_repos_with_the_same_folder_name_do_not_collide() {
    let db_dir = TempDir::new("same-name-db");
    let db_path = db_dir.path.join("fogline.db");
    let parents = [TempDir::new("team-a"), TempDir::new("team-b")];
    for (i, parent) in parents.iter().enumerate() {
        let repo = parent.path.join("api");
        fs::create_dir_all(repo.join("src")).expect("mkdir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        fs::write(repo.join("src/lib.rs"), format!("pub fn team() -> u32 {{ {i} }}\n"))
            .expect("write file");
        run_git(&repo, &["add", "-A"]);
        run_git(
            &repo,
            &[
                "-c",
                "user.name=Dev",
                "-c",
                "user.email=dev@example.com",
                "commit",
                "-q",
                "-m",
                "init",
            ],
        );
        let out = Command::new(fogline_bin())
            .arg("scan")
            .arg(&repo)
            .args(["--months", "0", "--db"])
            .arg(&db_path)
            .output()
            .expect("run fogline scan");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let store = SqliteStore::open_path(&db_path).await.expect("open db");
        assert_eq!(store.count_rows("repos").await.expect("repos"), 2);
        assert_eq!(store.count_rows("commits").await.expect("commits"), 2);
    });
}

#[test]
fn scan_and_map_html_report_critical_modules_and_coverage() {
    let repo = materialize_fixture("single-expert-critical");
    let out_dir = TempDir::new("map-out");
    let html_path = out_dir.path.join("map.html");

    let scan = Command::new(fogline_bin())
        .arg("scan")
        .arg(&repo.path)
        .args(["--months", "0", "--no-store"])
        .output()
        .expect("scan single-expert-critical");
    assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));
    let scan_stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(scan_stdout.contains("Critical modules: 2"), "stdout: {scan_stdout}");
    assert!(scan_stdout.contains("src/payments"), "stdout: {scan_stdout}");
    assert!(scan_stdout.contains("src/auth"), "stdout: {scan_stdout}");
    assert!(scan_stdout.contains("0/2"), "stdout: {scan_stdout}");

    let map = Command::new(fogline_bin())
        .arg("map")
        .arg(&repo.path)
        .args(["--html", "--months", "0", "--out"])
        .arg(&html_path)
        .output()
        .expect("run fogline map --html");
    assert!(map.status.success(), "{}", String::from_utf8_lossy(&map.stderr));

    let html = fs::read_to_string(&html_path).expect("read map.html");
    assert!(html.contains("<!doctype html>"));
    assert!(html.contains("src/payments"));
    assert!(html.contains("src/auth"));
    assert!(html.contains("Understanding Coverage"));
    assert!(html.contains("AI Share"));
}

#[test]
fn scan_and_map_show_best_scores_without_names() {
    let repo = materialize_fixture("single-expert-critical");
    let out_dir = TempDir::new("privacy-map-out");
    let html_path = out_dir.path.join("map.html");

    let scan = Command::new(fogline_bin())
        .arg("scan")
        .arg(&repo.path)
        .args(["--months", "0", "--no-store"])
        .output()
        .expect("scan single-expert-critical");
    assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));
    let map = Command::new(fogline_bin())
        .arg("map")
        .arg(&repo.path)
        .args(["--html", "--months", "0", "--out"])
        .arg(&html_path)
        .output()
        .expect("run fogline map --html");
    assert!(map.status.success(), "{}", String::from_utf8_lossy(&map.stderr));

    let scan_stdout = String::from_utf8_lossy(&scan.stdout).into_owned();
    let map_stdout = String::from_utf8_lossy(&map.stdout).into_owned();
    let html = fs::read_to_string(&html_path).expect("read map.html");

    // Each module shows its best score against the expert threshold.
    assert!(scan_stdout.contains("Best score"), "stdout: {scan_stdout}");
    assert!(scan_stdout.contains(" / 0.60"), "stdout: {scan_stdout}");
    assert!(html.contains("Best score"));
    assert!(html.contains(" / 0.60"));

    // Aggregate-only: no author name or email from the fixture history anywhere.
    for (label, text) in
        [("scan stdout", &scan_stdout), ("map stdout", &map_stdout), ("map html", &html)]
    {
        let lower = text.to_lowercase();
        for needle in ["alice", "bob", "@example.com"] {
            assert!(!lower.contains(needle), "{label} leaks `{needle}`:\n{text}");
        }
    }
}

#[test]
fn a_repo_with_no_experts_says_so_plainly() {
    let repo = TempDir::new("no-experts");
    run_git(&repo.path, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(repo.path.join("src/billing")).expect("mkdir");
    fs::write(repo.path.join("src/billing/lib.rs"), "pub fn one() -> u32 { 1 }\n")
        .expect("write file");
    run_git(&repo.path, &["add", "-A"]);
    run_git(
        &repo.path,
        &["-c", "user.name=Ana", "-c", "user.email=ana@example.com", "commit", "-q", "-m", "init"],
    );

    let scan = Command::new(fogline_bin())
        .arg("scan")
        .arg(&repo.path)
        .args(["--months", "0", "--no-store"])
        .output()
        .expect("run fogline scan");
    assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));
    let stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(
        stdout.contains(
            "No verified experts yet. History can't prove understanding on its own; \
             explain-backs arrive in Phase 2."
        ),
        "stdout: {stdout}"
    );
    assert!(!stdout.to_lowercase().contains("ana@example.com"), "stdout: {stdout}");

    let out_dir = TempDir::new("no-experts-map");
    let html_path = out_dir.path.join("map.html");
    let map = Command::new(fogline_bin())
        .arg("map")
        .arg(&repo.path)
        .args(["--html", "--months", "0", "--out"])
        .arg(&html_path)
        .output()
        .expect("run fogline map --html");
    assert!(map.status.success(), "{}", String::from_utf8_lossy(&map.stderr));
    let html = fs::read_to_string(&html_path).expect("read map.html");
    assert!(html.contains("No verified experts yet."), "html: {html}");
}

#[test]
fn scoring_five_thousand_modules_completes_well_under_budget() {
    let config = Policy::from_preset(Preset::Balanced).scoring;
    let inputs: Vec<ModuleInput> = (0..5_000)
        .map(|i| ModuleInput {
            root_path: format!("services/mod-{i}"),
            line_count: 200,
            ai_share: 0.25,
            criticality_inputs: CriticalityInputs {
                churn: 0.4,
                incidents: 0.1,
                fanin: 0.3,
                override_boost: 0.0,
            },
            listed_critical: i % 10 == 0,
            member_signals: vec![MemberSignals {
                member_id: format!("dev-{}@example.com", i % 50),
                signals: vec![
                    Signal {
                        kind: SignalKind::AuthoredHuman,
                        quality: 0.8,
                        age_days: 5.0,
                        lines_changed_since: 10,
                    },
                    Signal {
                        kind: SignalKind::ExplainBack,
                        quality: 0.9,
                        age_days: 2.0,
                        lines_changed_since: 0,
                    },
                ],
            }],
        })
        .collect();

    let start = Instant::now();
    let report = evaluate_repo(&inputs, &config);
    let elapsed = start.elapsed();
    assert_eq!(report.modules.len(), 5_000);
    assert!(elapsed.as_secs_f64() < 5.0, "5,000-module scoring took {elapsed:?}");
}

fn init_two_commit_pay_repo(
    label: &str,
    first: (&str, &str),
    second: (&str, &str),
    mailmap: Option<&str>,
) -> TempDir {
    let dir = TempDir::new(label);
    run_git(&dir.path, &["init", "-q", "-b", "main"]);
    if let Some(body) = mailmap {
        fs::write(dir.path.join(".mailmap"), body).expect("write .mailmap");
    }
    fs::create_dir_all(dir.path.join("src/pay")).expect("mkdir");
    fs::write(
        dir.path.join("src/pay/mod.rs"),
        "pub fn a() -> u32 { 1 }\npub fn b() -> u32 { 2 }\npub fn c() -> u32 { 3 }\n",
    )
    .expect("write v1");
    run_git(&dir.path, &["add", "-A"]);
    run_git(
        &dir.path,
        &[
            "-c",
            &format!("user.name={}", first.0),
            "-c",
            &format!("user.email={}", first.1),
            "commit",
            "-q",
            "-m",
            "first",
        ],
    );

    // Commit 2 modifies lines; without .mailmap it counts as other-author churn fading Commit 1.
    fs::write(
        dir.path.join("src/pay/mod.rs"),
        "pub fn a() -> u32 { 10 }\npub fn b() -> u32 { 20 }\npub fn d() -> u32 { 4 }\n",
    )
    .expect("write v2");
    run_git(&dir.path, &["add", "-A"]);
    run_git(
        &dir.path,
        &[
            "-c",
            &format!("user.name={}", second.0),
            "-c",
            &format!("user.email={}", second.1),
            "commit",
            "-q",
            "-m",
            "second",
        ],
    );
    dir
}

#[test]
fn mailmap_merges_two_emails_into_one_member_without_fading_evidence() {
    let aliased = init_two_commit_pay_repo(
        "mailmap-aliased",
        ("Alice Work", "alice.work@example.com"),
        ("Alice Personal", "alice.personal@example.com"),
        Some(
            "Alice Canonical <alice@example.com> <alice.work@example.com>\n\
             Alice Canonical <alice@example.com> Alice Personal <alice.personal@example.com>\n",
        ),
    );
    let canonical = init_two_commit_pay_repo(
        "mailmap-canonical",
        ("Alice Canonical", "alice@example.com"),
        ("Alice Canonical", "alice@example.com"),
        None,
    );

    let db_dir_a = TempDir::new("mailmap-db-a");
    let db_dir_b = TempDir::new("mailmap-db-b");
    let db_aliased = db_dir_a.path.join("a.db");
    let db_canonical = db_dir_b.path.join("b.db");

    let scan_a = Command::new(fogline_bin())
        .arg("scan")
        .arg(&aliased.path)
        .args(["--months", "0", "--db"])
        .arg(&db_aliased)
        .output()
        .expect("scan aliased repo");
    assert!(scan_a.status.success(), "{}", String::from_utf8_lossy(&scan_a.stderr));

    let scan_b = Command::new(fogline_bin())
        .arg("scan")
        .arg(&canonical.path)
        .args(["--months", "0", "--db"])
        .arg(&db_canonical)
        .output()
        .expect("scan canonical repo");
    assert!(scan_b.status.success(), "{}", String::from_utf8_lossy(&scan_b.stderr));

    let out_a = String::from_utf8_lossy(&scan_a.stdout).into_owned();
    let out_b = String::from_utf8_lossy(&scan_b.stdout).into_owned();
    let pay_line_a =
        out_a.lines().find(|l| l.starts_with("src/pay")).expect("src/pay row in aliased scan");
    let pay_line_b =
        out_b.lines().find(|l| l.starts_with("src/pay")).expect("src/pay row in canonical scan");
    assert_eq!(
        pay_line_a, pay_line_b,
        "mapped emails must score identically:\nA:\n{out_a}\nB:\n{out_b}"
    );

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let store = SqliteStore::open_path(&db_aliased).await.expect("open aliased db");
        assert_eq!(store.count_rows("members").await.expect("members"), 1);
    });

    let html_dir = TempDir::new("mailmap-html");
    let html_path = html_dir.path.join("map.html");
    let map_a = Command::new(fogline_bin())
        .arg("map")
        .arg(&aliased.path)
        .args(["--html", "--months", "0", "--out"])
        .arg(&html_path)
        .output()
        .expect("map aliased repo");
    assert!(map_a.status.success(), "{}", String::from_utf8_lossy(&map_a.stderr));
    let html = fs::read_to_string(&html_path).expect("read map.html");

    for (label, text) in [("scan stdout", &out_a), ("map html", &html)] {
        let lower = text.to_lowercase();
        for needle in ["alice", "alice.work", "alice.personal", "@example.com"] {
            assert!(!lower.contains(needle), "{label} leaks `{needle}`:\n{text}");
        }
    }
}

#[test]
fn brief_skips_small_pr_without_llm_key_and_policy_explains_briefing() {
    let dir = TempDir::new("brief-small-pr");
    let p = &dir.path;
    run_git(p, &["init", "-b", "main"]);
    run_git(p, &["config", "user.name", "Alice"]);
    run_git(p, &["config", "user.email", "alice@example.com"]);
    fs::create_dir_all(p.join("src")).expect("mkdir src");
    fs::write(p.join("src/lib.rs"), "pub fn greet() -> &'static str { \"hi\" }\n").expect("write");
    run_git(p, &["add", "."]);
    run_git(p, &["commit", "-q", "-m", "base"]);
    let base_sha = String::from_utf8_lossy(
        &Command::new("git")
            .arg("-C")
            .arg(p)
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("base sha")
            .stdout,
    )
    .trim()
    .to_string();

    fs::write(p.join("src/lib.rs"), "pub fn greet() -> &'static str { \"hello\" }\n")
        .expect("write head");
    run_git(p, &["add", "."]);
    run_git(p, &["commit", "-q", "-m", "tiny tweak"]);
    let head_sha = String::from_utf8_lossy(
        &Command::new("git")
            .arg("-C")
            .arg(p)
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("head sha")
            .stdout,
    )
    .trim()
    .to_string();

    let event_path = p.join("event.json");
    let event = serde_json::json!({
        "repository": { "full_name": "acme/repo" },
        "pull_request": {
            "number": 12,
            "title": "Tiny tweak",
            "body": "",
            "state": "open",
            "user": { "login": "alice", "id": 1 },
            "base": { "ref": "main", "sha": base_sha },
            "head": { "ref": "tweak", "sha": head_sha },
            "html_url": "https://github.com/acme/repo/pull/12",
            "draft": false,
            "additions": 1,
            "deletions": 1,
            "changed_files": 1
        }
    });
    fs::write(&event_path, event.to_string()).expect("write event");

    let out = Command::new(fogline_bin())
        .args(["brief", "--mode", "action"])
        .arg(p)
        .env("GITHUB_TOKEN", "unused-for-skip")
        .env("GITHUB_EVENT_PATH", &event_path)
        .env("GITHUB_REPOSITORY", "acme/repo")
        .env("GITHUB_WORKSPACE", p)
        .env_remove("FOGLINE_LLM_KEY")
        .output()
        .expect("run fogline brief");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Skipped PR briefing"), "unexpected stdout: {stdout}");
    assert!(stdout.contains("below threshold 50"), "unexpected stdout: {stdout}");

    let policy_path = p.join(".fogline.yml");
    fs::write(&policy_path, "version: 1\nbriefing:\n  enabled: true\n  min_changed_lines: 25\n")
        .expect("write policy");
    let explain = Command::new(fogline_bin())
        .args(["policy", "explain", "--file"])
        .arg(&policy_path)
        .arg("src/lib.rs")
        .output()
        .expect("run policy explain");
    assert!(explain.status.success(), "stderr: {}", String::from_utf8_lossy(&explain.stderr));
    let exp_out = String::from_utf8_lossy(&explain.stdout);
    assert!(exp_out.contains("briefing.enabled"), "{exp_out}");
    assert!(exp_out.contains("briefing.min_changed_lines"), "{exp_out}");
    assert!(exp_out.contains("25"), "{exp_out}");
}

#[test]
fn scan_ignores_untracked_and_gitignored_source_files() {
    let dir = TempDir::new("scan-tracked-only");
    let p = &dir.path;
    run_git(p, &["init", "-b", "main"]);
    run_git(p, &["config", "user.name", "Alice"]);
    run_git(p, &["config", "user.email", "alice@example.com"]);
    fs::write(p.join(".gitignore"), "ignored_mod/\n").expect("write gitignore");
    fs::create_dir_all(p.join("tracked_mod")).expect("mkdir tracked");
    fs::create_dir_all(p.join("untracked_mod")).expect("mkdir untracked");
    fs::create_dir_all(p.join("ignored_mod")).expect("mkdir ignored");
    fs::write(p.join("tracked_mod/lib.rs"), "pub fn real() -> u32 { 1 }\n").expect("write");
    fs::write(p.join("untracked_mod/lib.rs"), "pub fn noise() -> u32 { 2 }\n").expect("write");
    fs::write(p.join("ignored_mod/app.ts"), "export const gen = 3;\n").expect("write");
    run_git(p, &["add", ".gitignore", "tracked_mod/lib.rs"]);
    run_git(p, &["commit", "-q", "-m", "initial"]);

    let out = Command::new(fogline_bin())
        .args(["scan", "--no-store"])
        .arg(p)
        .output()
        .expect("run fogline scan");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("tracked_mod"), "missing tracked_mod:\n{stdout}");
    assert!(!stdout.contains("untracked_mod"), "untracked_mod leaked:\n{stdout}");
    assert!(!stdout.contains("ignored_mod"), "ignored_mod leaked:\n{stdout}");
}

#[test]
fn policy_simulate_reports_aggregate_verdicts_without_author_names() {
    let repo = materialize_fixture("git-ai-notes");
    let policy_dir = TempDir::new("simulate-policy");
    let policy_path = policy_dir.path.join(".fogline.yml");
    fs::write(
        &policy_path,
        "version: 1\npreset: balanced\ngates:\n  - name: ai-hard\n    paths: [\"**\"]\n    when: { ai_share_gte: 0.5 }\n    mode: hard_block\n    bypass: { roles: [lead], reason_required: true }\n",
    )
    .expect("write policy");

    let out = Command::new(fogline_bin())
        .args(["policy", "simulate"])
        .arg(&repo.path)
        .args(["--days", "0", "--file"])
        .arg(&policy_path)
        .output()
        .expect("run fogline policy simulate");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Gate simulation for"), "stdout: {stdout}");
    assert!(stdout.contains("ai-hard"), "stdout: {stdout}");
    assert!(stdout.contains("hard_block:"), "stdout: {stdout}");
    assert!(stdout.contains("pass:"), "stdout: {stdout}");
    let lower = stdout.to_lowercase();
    for needle in ["alice", "bob", "@example.com"] {
        assert!(!lower.contains(needle), "simulate leaked `{needle}`:\n{stdout}");
    }
}

/// Alice writes `src/pay`, Bob writes `src/bob`; both get scores above θ and self-check XP.
fn seed_two_member_profile_repo() -> (TempDir, PathBuf) {
    let dir = TempDir::new("profile");
    let p = &dir.path;
    run_git(p, &["init", "-q", "-b", "main"]);
    for (module, name, email) in
        [("pay", "Alice", "alice@example.com"), ("bob", "Bob Secret", "bob.secret@example.com")]
    {
        fs::create_dir_all(p.join(format!("src/{module}"))).expect("mkdir");
        fs::write(
            p.join(format!("src/{module}/mod.rs")),
            "pub fn a() -> u32 { 1 }\npub fn b() -> u32 { 2 }\n",
        )
        .expect("write");
        run_git(p, &["add", "-A"]);
        run_git(
            p,
            &[
                "-c",
                &format!("user.name={name}"),
                "-c",
                &format!("user.email={email}"),
                "commit",
                "-q",
                "-m",
                module,
            ],
        );
    }
    let scan = Command::new(fogline_bin()).arg("scan").arg(p).args(["--months", "0"]).output();
    let scan = scan.expect("scan");
    assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));
    let db = p.join(".fogline/fogline.db");
    (dir, db)
}

fn profile_cmd(repo: &Path) -> Command {
    let mut cmd = Command::new(fogline_bin());
    cmd.arg("profile")
        .arg(repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    cmd
}

/// Module ID as `fogline scan` builds it (`repo_id_for`: folder name plus FNV-1a of the
/// canonical root).
fn scanned_module_id(repo: &Path, root: &str) -> String {
    let canonical = repo.canonicalize().expect("canonical");
    let name = canonical.file_name().expect("name").to_string_lossy().into_owned();
    let hash = canonical.to_string_lossy().bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("mod:repo:{name}:{hash:016x}:{root}")
}

/// Bob gets lots of self-check XP and a high score; Alice gets one self-check and a score
/// above θ on her own module.
fn seed_bob_heavy_alice_light_activity(repo: &Path, db: &Path) {
    use fogline_store::{ComprehensionScoreRecord, SignalRecord};

    let bob_mod = scanned_module_id(repo, "src/bob");
    let pay_mod = scanned_module_id(repo, "src/pay");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let store = SqliteStore::open_path(db).await.expect("open db");
        for i in 0..30 {
            store
                .record_signal(&SignalRecord {
                    id: format!("sig:bob:{i}"),
                    member_id: "member:bob.secret@example.com".into(),
                    module_id: bob_mod.clone(),
                    kind: SignalKind::ExplainBack,
                    quality: Some(1.0),
                    occurred_at: 1_765_000_000 + i * 86_400,
                    source_ref: format!("selfcheck:bob{i}:src/bob"),
                    evidence_json: "{}".into(),
                })
                .await
                .expect("bob signal");
        }
        for (member, module, score) in [
            ("member:bob.secret@example.com", &bob_mod, 0.95),
            ("member:alice@example.com", &pay_mod, 0.8),
        ] {
            store
                .upsert_score(&ComprehensionScoreRecord {
                    member_id: member.into(),
                    module_id: module.clone(),
                    score,
                    computed_at: 1,
                    signal_count: 2,
                })
                .await
                .expect("score");
        }
        store
            .record_signal(&SignalRecord {
                id: "sig:alice:1".into(),
                member_id: "member:alice@example.com".into(),
                module_id: pay_mod.clone(),
                kind: SignalKind::ExplainBack,
                quality: Some(1.0),
                occurred_at: 1_765_000_000,
                source_ref: "selfcheck:alice1:src/pay".into(),
                evidence_json: "{}".into(),
            })
            .await
            .expect("alice signal");
    });
}

#[test]
fn profile_shows_only_the_git_identitys_own_xp_level_and_modules() {
    let (repo, db) = seed_two_member_profile_repo();
    let p = &repo.path;

    // No git identity: refuse rather than guess.
    let no_identity = profile_cmd(p).output().expect("profile without identity");
    assert!(!no_identity.status.success());
    assert!(String::from_utf8_lossy(&no_identity.stderr).contains("user.email"));

    run_git(p, &["config", "user.email", "ALICE@example.com"]);
    let before = profile_cmd(p).output().expect("profile before bob's activity");
    assert!(before.status.success(), "{}", String::from_utf8_lossy(&before.stderr));
    let before = String::from_utf8_lossy(&before.stdout).into_owned();

    seed_bob_heavy_alice_light_activity(p, &db);

    let out_path = p.join(".fogline/profile.html");
    let after = profile_cmd(p).arg("--html").output().expect("profile after");
    assert!(after.status.success(), "{}", String::from_utf8_lossy(&after.stderr));
    let after = String::from_utf8_lossy(&after.stdout).into_owned();
    let html = fs::read_to_string(&out_path).expect("read profile.html");

    // Bob's 30 self-checks added nothing to Alice's XP: only her own explain_back did (+9).
    let xp = |text: &str| -> u64 {
        let line = text.lines().find(|l| l.starts_with("Level ")).expect("level line");
        line.split(" · ").nth(1).and_then(|s| s.split(' ').next()).expect("xp").parse().expect("n")
    };
    assert_eq!(xp(&after), xp(&before) + 9, "before:\n{before}\nafter:\n{after}");
    assert!(after.contains("src/pay") && after.contains("0.80"), "{after}");
    assert!(html.contains("src/pay") && html.contains("ALICE@example.com"), "{html}");

    for (label, text) in [("stdout", &after), ("html", &html)] {
        let lower = text.to_lowercase();
        for needle in ["bob", "src/bob", "0.95"] {
            assert!(!lower.contains(needle), "{label} leaks `{needle}`:\n{text}");
        }
    }

    // The page lands in the git-ignored state directory, readable only by its owner.
    let ignored = Command::new("git")
        .arg("-C")
        .arg(p)
        .args(["check-ignore", "-q", ".fogline/profile.html"])
        .status()
        .expect("check-ignore");
    assert!(ignored.success(), "profile.html must be git-ignored");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&out_path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

fn consent_cmd(repo: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(fogline_bin())
        .arg("consent")
        .arg(repo)
        .args(extra)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run fogline consent")
}

/// Stored consent of (alice, bob), plus the audit entries for consent changes.
fn stored_consent(
    db: &Path,
) -> (VisibilityLevel, VisibilityLevel, Vec<fogline_store::AuditLogRecord>) {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let store = SqliteStore::open_path(db).await.expect("open db");
        let mut levels = Vec::new();
        for id in ["member:alice@example.com", "member:bob.secret@example.com"] {
            let member = store.get_member(id).await.expect("query").expect("member");
            levels.push(member.consent.max_visibility);
        }
        let audit = store
            .list_audit_logs(Some(fogline_store::CONSENT_AUDIT_TARGET))
            .await
            .expect("audit log");
        (levels[0], levels[1], audit)
    })
}

#[test]
fn consent_changes_only_the_git_identitys_own_row_and_is_audited() {
    let (repo, db) = seed_two_member_profile_repo();
    let p = &repo.path;

    // No git identity: refuse rather than guess.
    let no_identity = consent_cmd(p, &["--set", "public"]);
    assert!(!no_identity.status.success());
    assert!(String::from_utf8_lossy(&no_identity.stderr).contains("user.email"));

    // Showing consent changes nothing, and the default is private.
    run_git(p, &["config", "user.email", "ALICE@example.com"]);
    let shown = consent_cmd(p, &[]);
    assert!(shown.status.success(), "{}", String::from_utf8_lossy(&shown.stderr));
    assert!(String::from_utf8_lossy(&shown.stdout).contains("only you"));
    let (alice, bob, audit) = stored_consent(&db);
    assert_eq!((alice, bob), (VisibilityLevel::Private, VisibilityLevel::Private));
    assert_eq!(audit.len(), 0);

    // Setting it twice writes one change; Bob's row and name never appear.
    for _ in 0..2 {
        let set = consent_cmd(p, &["--set", "lead"]);
        assert!(set.status.success(), "{}", String::from_utf8_lossy(&set.stderr));
        let text = String::from_utf8_lossy(&set.stdout).to_lowercase();
        assert!(text.contains("saved") && !text.contains("bob"), "{text}");
    }
    let (alice, bob, audit) = stored_consent(&db);
    assert_eq!((alice, bob), (VisibilityLevel::Lead, VisibilityLevel::Private));
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].actor_id, "member:alice@example.com");
    assert_eq!(audit[0].before_json.as_deref(), Some(r#"{"max_visibility":"private"}"#));
    assert_eq!(audit[0].after_json.as_deref(), Some(r#"{"max_visibility":"lead"}"#));

    // A re-scan keeps the choice, and it can be taken back.
    let scan = Command::new(fogline_bin()).arg("scan").arg(p).output().expect("scan");
    assert!(scan.status.success());
    assert_eq!(stored_consent(&db).0, VisibilityLevel::Lead);
    assert!(consent_cmd(p, &["--set", "private"]).status.success());
    let (alice, _, audit) = stored_consent(&db);
    assert_eq!((alice, audit.len()), (VisibilityLevel::Private, 2));
}

#[test]
fn consent_cannot_name_another_member_or_create_a_database() {
    let (repo, db) = seed_two_member_profile_repo();
    run_git(&repo.path, &["config", "user.email", "alice@example.com"]);
    let named = consent_cmd(&repo.path, &["--set", "team", "--member", "bob.secret@example.com"]);
    assert!(!named.status.success());
    // An email nobody committed with is an error, not a new member.
    run_git(&repo.path, &["config", "user.email", "stranger@example.com"]);
    let stranger = consent_cmd(&repo.path, &["--set", "team"]);
    assert!(!stranger.status.success());
    let (alice, bob, audit) = stored_consent(&db);
    assert_eq!((alice, bob), (VisibilityLevel::Private, VisibilityLevel::Private));
    assert_eq!(audit.len(), 0);

    let empty = TempDir::new("consent-no-db");
    run_git(&empty.path, &["init", "-q", "-b", "main"]);
    run_git(&empty.path, &["config", "user.email", "alice@example.com"]);
    let out = consent_cmd(&empty.path, &["--set", "lead"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("fogline scan"));
    assert!(!empty.path.join(".fogline/fogline.db").exists());
}

#[test]
fn profile_without_a_scan_database_says_what_to_do() {
    let dir = TempDir::new("profile-no-db");
    run_git(&dir.path, &["init", "-q", "-b", "main"]);
    run_git(&dir.path, &["config", "user.email", "alice@example.com"]);
    let out = profile_cmd(&dir.path).output().expect("profile");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("fogline scan"));
    assert!(!dir.path.join(".fogline/fogline.db").exists(), "profile must not create a database");
}

#[test]
fn hook_install_matches_templates_and_preserves_existing_hooks() {
    let cases = [
        ("claude-code", ".claude/settings.json", "claude-code.settings.json"),
        ("cursor", ".cursor/hooks.json", "cursor.hooks.json"),
        ("copilot", ".github/hooks/fogline.json", "copilot.fogline.json"),
        ("codex", ".codex/hooks.json", "codex.hooks.json"),
    ];

    for (agent, rel_path, template_name) in cases {
        let dir = TempDir::new(&format!("hook-install-{agent}"));
        let target = dir.path.join(rel_path);
        fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
        fs::write(
            &target,
            r#"{"userSetting": 42, "hooks": {"UserHook": [{"command": "echo keep-me"}]}}"#,
        )
        .expect("write existing");

        let first = Command::new(fogline_bin())
            .args(["hook", "install", agent])
            .arg(&dir.path)
            .output()
            .expect("first install");
        assert!(first.status.success(), "{agent}: {}", String::from_utf8_lossy(&first.stderr));
        let first_body = fs::read_to_string(&target).expect("read first");

        let second = Command::new(fogline_bin())
            .args(["hook", "install", agent])
            .arg(&dir.path)
            .output()
            .expect("second install");
        assert!(second.status.success(), "{agent}: {}", String::from_utf8_lossy(&second.stderr));
        let second_body = fs::read_to_string(&target).expect("read second");
        assert_eq!(first_body, second_body, "{agent} install must be idempotent");

        let installed: serde_json::Value = serde_json::from_str(&second_body).expect("parse");
        assert_eq!(installed["userSetting"], 42);
        assert_eq!(installed["hooks"]["UserHook"][0]["command"], "echo keep-me");

        // Fresh install matches the committed reference template verbatim (as JSON).
        let fresh = TempDir::new(&format!("hook-fresh-{agent}"));
        let out = Command::new(fogline_bin())
            .args(["hook", "install", agent])
            .arg(&fresh.path)
            .output()
            .expect("fresh install");
        assert!(out.status.success(), "{agent}: {}", String::from_utf8_lossy(&out.stderr));
        let actual: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(fresh.path.join(rel_path)).expect("read"))
                .expect("parse actual");
        let template_path = repo_root().join("integrations/agent-hooks").join(template_name);
        let expected: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(template_path).expect("read template"))
                .expect("parse template");
        assert_eq!(actual, expected, "{agent} installed config diverged from template");
    }
}

fn run_hook_with_stdin(
    args: &[&str],
    repo: &Path,
    stdin_bytes: &[u8],
    git_ai_installed: &str,
) -> std::process::Output {
    let mut child = Command::new(fogline_bin())
        .args(args)
        .arg(repo)
        .env("FOGLINE_GIT_AI_INSTALLED", git_ai_installed)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fogline hook");
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write as _;
        let _ = stdin.write_all(stdin_bytes);
    }
    child.wait_with_output().expect("wait fogline hook")
}

#[test]
fn hook_post_edit_is_fail_open_skips_git_ai_and_stores_no_snippets() {
    let dir = TempDir::new("hook-post-edit");
    run_git(&dir.path, &["init", "-q", "-b", "main"]);

    // Empty and malformed stdin fail open quickly with exit 0.
    for payload in [&b""[..], &b"{not valid json"[..]] {
        let start = Instant::now();
        let out = run_hook_with_stdin(
            &["hook", "claude-code", "--event", "post-edit"],
            &dir.path,
            payload,
            "0",
        );
        assert!(out.status.success(), "hook must exit 0 on bad stdin");
        assert!(start.elapsed().as_secs() < 5, "hook took too long: {:?}", start.elapsed());
    }

    let edit_payload = serde_json::json!({
        "session_id": "../../escape/sess-42",
        "tool_input": {
            "file_path": "src/feature.rs",
            "old_string": "let token = \"DO_NOT_STORE_OLD\";\n",
            "new_string": "let token = \"DO_NOT_STORE_NEW\";\nlet added = true;\n"
        }
    });
    let edit_bytes = serde_json::to_vec(&edit_payload).expect("encode");

    // Git AI installed -> skip recording.
    let skipped = run_hook_with_stdin(
        &["hook", "claude-code", "--event", "post-edit"],
        &dir.path,
        &edit_bytes,
        "1",
    );
    assert!(skipped.status.success());
    assert!(
        !dir.path.join(".fogline/hooks/sessions").exists(),
        "must not record when Git AI is installed"
    );

    // Git AI absent -> record code-free metadata in git-ignored session log.
    let recorded = run_hook_with_stdin(
        &["hook", "claude-code", "--event", "post-edit"],
        &dir.path,
        &edit_bytes,
        "0",
    );
    assert!(recorded.status.success());
    let log_path = dir.path.join(".fogline/hooks/sessions/escape_sess-42.jsonl");
    let content = fs::read_to_string(&log_path).expect("read session log");
    assert!(!content.contains("DO_NOT_STORE"), "session log must not store source code: {content}");
    assert!(content.contains("\"file\":\"src/feature.rs\""), "{content}");
    assert!(content.contains("\"changed_lines\":3"), "{content}");

    let ignored = Command::new("git")
        .arg("-C")
        .arg(&dir.path)
        .args(["check-ignore", "-q", ".fogline/hooks/sessions/escape_sess-42.jsonl"])
        .status()
        .expect("check-ignore");
    assert!(ignored.success(), "hook session logs must be git-ignored");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&log_path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn hook_stop_offers_teach_back_only_above_threshold_or_on_critical_module() {
    let dir = TempDir::new("hook-stop");
    run_git(&dir.path, &["init", "-q", "-b", "main"]);

    // Default threshold is 150 lines: 149 lines stays silent, +1 line offers teach-back.
    let p149 = serde_json::json!({
        "session_id": "default-thr",
        "file_path": "src/util.rs",
        "changed_lines": 149
    });
    assert!(
        run_hook_with_stdin(
            &["hook", "cursor", "--event", "post-edit"],
            &dir.path,
            &serde_json::to_vec(&p149).expect("json"),
            "0",
        )
        .status
        .success()
    );
    let silent = run_hook_with_stdin(
        &["hook", "cursor", "--event", "stop"],
        &dir.path,
        br#"{"session_id":"default-thr"}"#,
        "0",
    );
    assert!(silent.status.success());
    assert!(
        String::from_utf8_lossy(&silent.stdout).trim().is_empty(),
        "149 lines should stay silent, got: {}",
        String::from_utf8_lossy(&silent.stdout)
    );

    let p1 = serde_json::json!({
        "session_id": "default-thr",
        "file_path": "src/util.rs",
        "changed_lines": 1
    });
    assert!(
        run_hook_with_stdin(
            &["hook", "cursor", "--event", "post-edit"],
            &dir.path,
            &serde_json::to_vec(&p1).expect("json"),
            "0",
        )
        .status
        .success()
    );
    let offer = run_hook_with_stdin(
        &["hook", "cursor", "--event", "stop"],
        &dir.path,
        br#"{"session_id":"default-thr"}"#,
        "0",
    );
    assert!(offer.status.success(), "stop hook must never block");
    let offer_out = String::from_utf8_lossy(&offer.stdout);
    assert!(offer_out.contains("150 changed lines"), "{offer_out}");
    assert!(offer_out.contains("fogline check"), "{offer_out}");
    assert!(offer_out.contains("MCP `teach_back`"), "{offer_out}");
    assert!(offer_out.contains("Skipping is always allowed"), "{offer_out}");

    // Critical module detected from local scan DB even below line threshold.
    let crit_repo = materialize_fixture("single-expert-critical");
    let scan = Command::new(fogline_bin())
        .arg("scan")
        .arg(&crit_repo.path)
        .args(["--months", "0"])
        .output()
        .expect("scan single-expert-critical");
    assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));

    let crit_edit = serde_json::json!({
        "session_id": "crit-db",
        "file_path": "src/payments/charge.rs",
        "changed_lines": 1
    });
    assert!(
        run_hook_with_stdin(
            &["hook", "copilot", "--event", "post-edit"],
            &crit_repo.path,
            &serde_json::to_vec(&crit_edit).expect("json"),
            "0",
        )
        .status
        .success()
    );
    let crit_offer = run_hook_with_stdin(
        &["hook", "copilot", "--event", "stop"],
        &crit_repo.path,
        br#"{"session_id":"crit-db"}"#,
        "0",
    );
    assert!(crit_offer.status.success());
    let crit_out = String::from_utf8_lossy(&crit_offer.stdout);
    assert!(crit_out.contains("critical module touched"), "{crit_out}");
    assert!(crit_out.contains("src/payments/charge.rs"), "{crit_out}");
}

#[test]
fn hook_stop_for_claude_code_is_a_json_notice_offered_once_per_session() {
    let dir = TempDir::new("hook-stop-json");
    run_git(&dir.path, &["init", "-q", "-b", "main"]);
    let edit = serde_json::json!({
        "session_id": "cc-1",
        "tool_input": { "file_path": "src/big.rs", "content": "x\n".repeat(200) }
    });
    let rec = run_hook_with_stdin(
        &["hook", "claude-code", "--event", "post-edit"],
        &dir.path,
        &serde_json::to_vec(&edit).expect("json"),
        "0",
    );
    assert!(rec.status.success());

    let first = run_hook_with_stdin(
        &["hook", "claude-code", "--event", "stop"],
        &dir.path,
        br#"{"session_id":"cc-1"}"#,
        "0",
    );
    assert!(first.status.success());
    let notice: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("Stop output must be JSON");
    let message = notice["systemMessage"].as_str().expect("systemMessage");
    assert!(message.contains("200 changed lines"), "{message}");
    assert!(notice.get("decision").is_none(), "must never ask the agent to continue");

    // `Stop` fires every turn; the offer is made once.
    let second = run_hook_with_stdin(
        &["hook", "claude-code", "--event", "stop"],
        &dir.path,
        br#"{"session_id":"cc-1"}"#,
        "0",
    );
    assert!(second.status.success());
    assert!(second.stdout.is_empty(), "{}", String::from_utf8_lossy(&second.stdout));
}

#[test]
fn scan_ide_snapshot_is_git_ignored_and_contains_only_local_users_signals() {
    let (repo, db) = seed_two_member_profile_repo();
    let p = &repo.path;
    seed_bob_heavy_alice_light_activity(p, &db);
    // Use a real empty file instead of `/dev/null` so `gix` can open it on Windows too.
    let empty_cfg = TempDir::new("empty-gitconfig");
    let empty_cfg_path = empty_cfg.path.join("gitconfig");
    fs::write(&empty_cfg_path, "").expect("write empty gitconfig");

    let scan_snapshot = |repo_path: &Path| {
        Command::new(fogline_bin())
            .arg("scan")
            .arg(repo_path)
            .args(["--months", "0", "--ide-snapshot"])
            .env("GIT_CONFIG_GLOBAL", &empty_cfg_path)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("fogline scan --ide-snapshot")
    };

    let snap_path = p.join(".fogline/ide-snapshot.json");

    // 1. With no git user.email set, emit empty personal signals rather than guessing or leaking.
    let out_no_email = scan_snapshot(p);
    assert!(out_no_email.status.success(), "{}", String::from_utf8_lossy(&out_no_email.stderr));
    let raw_no_email = fs::read_to_string(&snap_path).expect("read ide-snapshot.json");
    let json_no_email: serde_json::Value =
        serde_json::from_str(&raw_no_email).expect("valid snapshot JSON");
    assert_eq!(json_no_email["schema_version"], 1);
    let mods_no_email = json_no_email["modules"].as_array().expect("modules array");
    assert_eq!(mods_no_email.len(), 2);
    for m in mods_no_email {
        assert_eq!(
            m["my_signals"].as_array().expect("my_signals array").len(),
            0,
            "unset user.email must emit empty my_signals for {}",
            m["root_path"]
        );
    }
    let lower_no_email = raw_no_email.to_lowercase();
    for needle in ["alice@example.com", "bob.secret", "bob secret", "pub fn a()"] {
        assert!(!lower_no_email.contains(needle), "snapshot leaked `{needle}`:\n{raw_no_email}");
    }

    // 2. With user.email set to ALICE@example.com (different case), include only Alice's signals.
    run_git(p, &["config", "user.email", "ALICE@example.com"]);
    let out_alice = scan_snapshot(p);
    assert!(out_alice.status.success(), "{}", String::from_utf8_lossy(&out_alice.stderr));
    let raw_alice = fs::read_to_string(&snap_path).expect("read alice ide-snapshot.json");
    let json_alice: serde_json::Value =
        serde_json::from_str(&raw_alice).expect("valid alice snapshot JSON");
    assert!(json_alice.get("scoring_config").is_some());
    assert!(json_alice.get("repo_name").is_some());

    let mods_alice = json_alice["modules"].as_array().expect("modules array");
    let pay = mods_alice.iter().find(|m| m["root_path"] == "src/pay").expect("src/pay module");
    let bob = mods_alice.iter().find(|m| m["root_path"] == "src/bob").expect("src/bob module");

    let pay_signals = pay["my_signals"].as_array().expect("pay my_signals");
    assert!(!pay_signals.is_empty(), "Alice must receive her own signals on src/pay");
    assert!(
        pay_signals.iter().any(|s| s["kind"] == "explain_back"),
        "expected Alice's explain_back signal on src/pay: {pay_signals:?}"
    );
    assert_eq!(
        bob["my_signals"].as_array().expect("bob my_signals").len(),
        0,
        "Alice must have zero signals on Bob's module"
    );

    // Aggregate metadata fields are present without exposing teammate scores or signals.
    for key in [
        "root_path",
        "files",
        "line_count",
        "ai_share",
        "fan_in",
        "criticality_inputs",
        "listed_critical",
        "experts",
        "min_experts",
        "expert_threshold",
        "my_signals",
    ] {
        assert!(pay.get(key).is_some(), "missing field `{key}` in module snapshot");
    }

    let lower_alice = raw_alice.to_lowercase();
    for needle in [
        "bob.secret",
        "bob secret",
        "member_scores",
        "member_signals",
        "best_score",
        "0.95",
        "pub fn a()",
        "alice@example.com",
    ] {
        assert!(!lower_alice.contains(needle), "snapshot leaked `{needle}`:\n{raw_alice}");
    }

    // The snapshot lives in git-ignored `.fogline/`, owner-readable only on Unix.
    let ignored = Command::new("git")
        .arg("-C")
        .arg(p)
        .args(["check-ignore", "-q", ".fogline/ide-snapshot.json"])
        .status()
        .expect("check-ignore");
    assert!(ignored.success(), "ide-snapshot.json must be git-ignored");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&snap_path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

fn verify_pdf_xref(bytes: &[u8]) -> usize {
    assert!(bytes.starts_with(b"%PDF-1.4\n"), "missing PDF 1.4 header");
    let text = String::from_utf8_lossy(bytes);
    assert!(text.ends_with("%%EOF\n"), "missing %%EOF");
    let startxref_pos = text.rfind("startxref\n").expect("startxref");
    let xref_offset: usize = text[startxref_pos + "startxref\n".len()..]
        .lines()
        .next()
        .expect("xref offset line")
        .parse()
        .expect("numeric xref offset");
    let xref_text = std::str::from_utf8(&bytes[xref_offset..]).expect("utf8 xref");
    let mut lines = xref_text.lines();
    assert_eq!(lines.next(), Some("xref"));
    let total: usize =
        lines.next().expect("count line").split_whitespace().nth(1).expect("n").parse().expect("u");
    assert_eq!(lines.next(), Some("0000000000 65535 f "));
    for id in 1..total {
        let entry = lines.next().expect("xref entry");
        assert!(entry.ends_with(" 00000 n "), "bad xref entry: {entry}");
        let offset: usize = entry[0..10].parse().expect("offset");
        let expected = format!("{id} 0 obj\n");
        assert!(
            bytes[offset..].starts_with(expected.as_bytes()),
            "object {id} offset mismatch at {offset}"
        );
    }
    text.matches("/Type /Page ").count()
}

#[test]
#[allow(clippy::too_many_lines)]
fn report_exports_csv_and_pdf_with_period_filtering_and_privacy_guarantees() {
    use fogline_store::{
        AuditLogRecord, CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord,
        MemberRole, ModuleRecord, NewSelfCheck, RepoRecord, SelfCheckSubmission, SignalRecord,
    };

    let dir = TempDir::new("compliance-report");
    let repo_dir = dir.path.join("acme-api");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    let db_path = dir.path.join("fogline.db");
    let csv_path = dir.path.join("out").join("compliance.csv");
    let pdf_path = dir.path.join("out").join("compliance.pdf");

    let canonical = repo_dir.canonicalize().expect("canonicalize").to_string_lossy().into_owned();
    let repo_id = "repo:acme-api:test01";

    // Fixed timestamps:
    //   in window:  2026-12-01..=2026-12-10
    //   outside:    2026-11-15
    let ts_old = 1_794_700_800_i64; // 2026-11-15T00:00:00Z
    let ts_in = 1_796_428_800_i64; // 2026-12-05T00:00:00Z

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let store = SqliteStore::open_path(&db_path).await.expect("open db");
        store
            .upsert_repo(&RepoRecord {
                id: repo_id.to_string(),
                root_path: canonical.clone(),
                name: "acme-api".to_string(),
                default_branch: "main".to_string(),
                deployment_mode: "ci_only".to_string(),
            })
            .await
            .expect("upsert repo");

        for (id, name, email) in [
            ("mem-alice", "Alice Secret", "alice.secret@example.com"),
            ("mem-bob", "Bob Secret", "bob.secret@example.com"),
        ] {
            store
                .upsert_member(&MemberRecord {
                    id: id.to_string(),
                    display_name: name.to_string(),
                    role: MemberRole::Member,
                    email: email.to_string(),
                    identities_json: "{}".to_string(),
                    consent: MemberConsent::default(),
                    timezone: "UTC".to_string(),
                    working_week_json: "[\"mon\",\"tue\",\"wed\",\"thu\",\"fri\"]".to_string(),
                })
                .await
                .expect("upsert member");
        }

        store
            .upsert_module(&ModuleRecord {
                id: "mod-pay".to_string(),
                repo_id: repo_id.to_string(),
                root_path: "src/payments".to_string(),
                name: "payments".to_string(),
                language: "rust".to_string(),
                criticality: 0.85,
                criticality_inputs_json: "{}".to_string(),
                line_count: 600,
                fan_in: 4,
            })
            .await
            .expect("upsert module");

        store
            .upsert_score(&ComprehensionScoreRecord {
                member_id: "mem-alice".to_string(),
                module_id: "mod-pay".to_string(),
                score: 0.95,
                computed_at: ts_in,
                signal_count: 4,
            })
            .await
            .expect("score alice");
        store
            .upsert_score(&ComprehensionScoreRecord {
                member_id: "mem-bob".to_string(),
                module_id: "mod-pay".to_string(),
                score: 0.12,
                computed_at: ts_in,
                signal_count: 1,
            })
            .await
            .expect("score bob");

        // One old commit (must be excluded), one in-period commit (must be counted).
        store
            .upsert_commit(&CommitRecord {
                repo_id: repo_id.to_string(),
                sha: "sha-old".to_string(),
                author_member_id: Some("mem-bob".to_string()),
                committed_at: ts_old,
                ai_lines: 999,
                human_lines: 0,
                unknown_lines: 0,
                attribution_source: "git_ai".to_string(),
            })
            .await
            .expect("old commit");
        store
            .upsert_commit(&CommitRecord {
                repo_id: repo_id.to_string(),
                sha: "sha-in".to_string(),
                author_member_id: Some("mem-alice".to_string()),
                committed_at: ts_in,
                ai_lines: 40,
                human_lines: 40,
                unknown_lines: 20,
                attribution_source: "git_ai".to_string(),
            })
            .await
            .expect("in commit");

        for (id, kind, at) in [
            ("sig-old", SignalKind::ApproveOnly, ts_old),
            ("sig-rev", SignalKind::ReviewSubstantive, ts_in),
            ("sig-exp", SignalKind::ExplainBack, ts_in + 60),
        ] {
            store
                .record_signal(&SignalRecord {
                    id: id.to_string(),
                    member_id: "mem-alice".to_string(),
                    module_id: "mod-pay".to_string(),
                    kind,
                    quality: Some(0.9),
                    occurred_at: at,
                    source_ref: format!("cli-test:{id}"),
                    evidence_json: r#"{"snippet":"fn leaked_secret_snippet() {}"}"#.to_string(),
                })
                .await
                .expect("signal");
        }

        store
            .create_self_check(&NewSelfCheck {
                id: "sc-priv".to_string(),
                repo_id: repo_id.to_string(),
                pr_or_session_ref: "pr:7".to_string(),
                member_id: "mem-alice".to_string(),
                module_ids: vec!["mod-pay".to_string()],
                questions_json: "[]".to_string(),
                token_nonce_hash: "hash7".to_string(),
                token_expires_at: ts_in + 86_400,
                created_at: ts_in,
            })
            .await
            .expect("create sc");
        let enc_key = fogline_store::OrgEncryptionKey::from_secret("cli-test-compliance-key")
            .expect("encryption key");
        store
            .complete_self_check(
                &SelfCheckSubmission {
                    self_check_id: "sc-priv".to_string(),
                    expected_nonce_hash: "hash7".to_string(),
                    answers_json: r#"["SUPER_PRIVATE_SELF_CHECK_ANSWER"]"#.to_string(),
                    feedback_json: r#"["PRIVATE_FEEDBACK"]"#.to_string(),
                    grade: 0.91,
                    seconds_spent: 90,
                    completed_at: ts_in + 120,
                },
                &enc_key,
            )
            .await
            .expect("complete sc");

        store
            .record_audit_log(&AuditLogRecord {
                id: "audit-bypass-1".to_string(),
                actor_id: "bob.secret@example.com".to_string(),
                action: "gate_bypass".to_string(),
                target: "acme/api#7".to_string(),
                before_json: Some(r#"{"mode":"hard_block","verdict":"hard_block"}"#.to_string()),
                after_json: Some(
                    r#"{"actor_role":"lead","bypass_accepted":true,"reason":"fn leaked_secret_snippet() {} Alice Secret"}"#
                        .to_string(),
                ),
                at: ts_in + 300,
            })
            .await
            .expect("audit bypass");
    });

    // Inverted period must fail.
    let bad = Command::new(fogline_bin())
        .arg("report")
        .arg(&repo_dir)
        .args(["--format", "csv", "--out"])
        .arg(&csv_path)
        .args(["--db"])
        .arg(&db_path)
        .args(["--since", "2026-12-10", "--until", "2026-12-01"])
        .output()
        .expect("run report bad period");
    assert!(!bad.status.success());

    let csv_out = Command::new(fogline_bin())
        .arg("report")
        .arg(&repo_dir)
        .args(["--format", "csv", "--out"])
        .arg(&csv_path)
        .args(["--db"])
        .arg(&db_path)
        .args(["--since", "2026-12-01", "--until", "2026-12-10", "--repo", "acme/api"])
        .output()
        .expect("run report csv");
    assert!(csv_out.status.success(), "{}", String::from_utf8_lossy(&csv_out.stderr));

    let pdf_out = Command::new(fogline_bin())
        .arg("report")
        .arg(&repo_dir)
        .args(["--format", "pdf", "--out"])
        .arg(&pdf_path)
        .args(["--db"])
        .arg(&db_path)
        .args(["--since", "2026-12-01", "--until", "2026-12-10", "--repo", "acme/api"])
        .output()
        .expect("run report pdf");
    assert!(pdf_out.status.success(), "{}", String::from_utf8_lossy(&pdf_out.stderr));

    let csv = fs::read_to_string(&csv_path).expect("read csv");
    assert!(csv.contains("summary,acme-api"));
    assert!(csv.contains("ai_lines,ai_lines,40"));
    assert!(csv.contains("human_lines,human_lines,40"));
    assert!(csv.contains("unknown_lines,unknown_lines,20"));
    assert!(csv.contains("gate_bypasses_accepted,gate_bypasses_accepted,1"));
    assert!(csv.contains("self_checks_completed,self_checks_completed,1"));
    assert!(csv.contains("src/payments"));
    assert!(csv.contains("actor:"));
    assert!(!csv.contains("999"), "out-of-period commit leaked into CSV");

    let pdf_bytes = fs::read(&pdf_path).expect("read pdf");
    let page_count = verify_pdf_xref(&pdf_bytes);
    assert_eq!(page_count, 1);
    let pdf_text = String::from_utf8_lossy(&pdf_bytes);
    assert!(pdf_text.contains("src/payments"));
    assert!(pdf_text.contains("gate_bypass"));
    assert!(pdf_text.contains("actor:"));

    // Extract all rendered PDF text literals `(...) Tj` so graphics RGB floats (like `0.950 rg`)
    // do not false-positive while any rendered individual score is still caught.
    let mut pdf_rendered_text = String::new();
    let mut rest = pdf_text.as_ref();
    while let Some(tj_idx) = rest.find(") Tj") {
        let before = &rest[..tj_idx];
        if let Some(open_idx) = before.rfind('(') {
            pdf_rendered_text.push_str(&before[open_idx + 1..]);
            pdf_rendered_text.push('\n');
        }
        rest = &rest[tj_idx + 4..];
    }

    // Non-negotiable privacy check: neither CSV nor PDF leaks names, emails, individual scores,
    // self-check answers, or source code snippets.
    for (label, content) in
        [("csv", csv.as_str()), ("pdf rendered text", pdf_rendered_text.as_str())]
    {
        let lower = content.to_lowercase();
        for needle in [
            "alice secret",
            "bob secret",
            "alice.secret@example.com",
            "bob.secret@example.com",
            "mem-alice",
            "mem-bob",
            "0.95",
            "0.12",
            "best_score",
            "super_private_self_check_answer",
            "private_feedback",
            "leaked_secret_snippet",
        ] {
            assert!(!lower.contains(needle), "{label} leaked `{needle}`");
        }
    }
    let pdf_raw_lower = pdf_text.to_lowercase();
    for needle in [
        "alice secret",
        "bob secret",
        "alice.secret@example.com",
        "bob.secret@example.com",
        "mem-alice",
        "mem-bob",
        "best_score",
        "super_private_self_check_answer",
        "private_feedback",
        "leaked_secret_snippet",
    ] {
        assert!(!pdf_raw_lower.contains(needle), "pdf raw bytes leaked `{needle}`");
    }
}

#[test]
fn report_pdf_paginates_more_than_fifty_modules_with_valid_xref() {
    use fogline_store::{ModuleRecord, RepoRecord};

    let dir = TempDir::new("compliance-multipage");
    let repo_dir = dir.path.join("big-repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    let db_path = dir.path.join("fogline.db");
    let pdf_path = dir.path.join("big.pdf");
    let canonical = repo_dir.canonicalize().expect("canonicalize").to_string_lossy().into_owned();
    let repo_id = "repo:big-repo:mp01";

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let store = SqliteStore::open_path(&db_path).await.expect("open db");
        store
            .upsert_repo(&RepoRecord {
                id: repo_id.to_string(),
                root_path: canonical,
                name: "big-repo".to_string(),
                default_branch: "main".to_string(),
                deployment_mode: "ci_only".to_string(),
            })
            .await
            .expect("repo");
        for i in 0..55_u32 {
            store
                .upsert_module(&ModuleRecord {
                    id: format!("mod-{i:03}"),
                    repo_id: repo_id.to_string(),
                    root_path: format!("services/svc-{i:03}"),
                    name: format!("svc-{i:03}"),
                    language: "rust".to_string(),
                    criticality: if i % 3 == 0 { 0.7 } else { 0.2 },
                    criticality_inputs_json: "{}".to_string(),
                    line_count: 100,
                    fan_in: 1,
                })
                .await
                .expect("module");
        }
    });

    let out = Command::new(fogline_bin())
        .arg("report")
        .arg(&repo_dir)
        .args(["--format", "pdf", "--out"])
        .arg(&pdf_path)
        .args(["--db"])
        .arg(&db_path)
        .args(["--days", "30"])
        .output()
        .expect("run report pdf");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let pdf_bytes = fs::read(&pdf_path).expect("read pdf");
    let pages = verify_pdf_xref(&pdf_bytes);
    assert!(pages >= 2, "expected multi-page PDF for 55 modules, got {pages}");
    let text = String::from_utf8_lossy(&pdf_bytes);
    assert!(text.contains("services/svc-054"));
}

#[test]
fn incident_webhook_verify_and_airgap_sync() {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let tmp = TempDir::new("incident-cli-wh");
    let empty_gitconfig = tmp.path.join("empty-gitconfig");
    fs::write(&empty_gitconfig, "").expect("write empty gitconfig");

    let payload_path = tmp.path.join("pd-webhook.json");
    let payload_bytes = br#"{"event":{"event_type":"incident.resolved","id":"PINC-1"}}"#;
    fs::write(&payload_path, payload_bytes).expect("write payload");

    let secret = "pd-cli-test-secret";
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac");
    mac.update(payload_bytes);
    let good_hex = hex::encode(mac.finalize().into_bytes());
    let mut bad_mac = Hmac::<Sha256>::new_from_slice(b"other-secret").expect("hmac");
    bad_mac.update(payload_bytes);
    let bad_hex = hex::encode(bad_mac.finalize().into_bytes());

    let ok_pd = Command::new(fogline_bin())
        .args(["incident", "webhook-verify", "--provider", "pagerduty", "--signature"])
        .arg(format!("v1={bad_hex},v1={good_hex}"))
        .arg("--payload-file")
        .arg(&payload_path)
        .env("FOGLINE_PAGERDUTY_WEBHOOK_SECRET", secret)
        .output()
        .expect("run webhook-verify");
    assert!(ok_pd.status.success(), "{}", String::from_utf8_lossy(&ok_pd.stderr));

    let bad_pd = Command::new(fogline_bin())
        .args(["incident", "webhook-verify", "--provider", "pagerduty", "--signature"])
        .arg(format!("v1={bad_hex}"))
        .arg("--payload-file")
        .arg(&payload_path)
        .env("FOGLINE_PAGERDUTY_WEBHOOK_SECRET", secret)
        .output()
        .expect("run bad webhook-verify");
    assert!(!bad_pd.status.success());

    let ok_og = Command::new(fogline_bin())
        .args(["incident", "webhook-verify", "--provider", "opsgenie", "--signature"])
        .arg(&good_hex)
        .arg("--payload-file")
        .arg(&payload_path)
        .env("FOGLINE_OPSGENIE_WEBHOOK_SECRET", secret)
        .output()
        .expect("run opsgenie webhook-verify");
    assert!(ok_og.status.success(), "{}", String::from_utf8_lossy(&ok_og.stderr));

    let airgap_pd = Command::new(fogline_bin())
        .args(["incident", "sync"])
        .arg(&tmp.path)
        .args(["--provider", "pagerduty"])
        .env("FOGLINE_AIRGAPPED", "1")
        .env("GIT_CONFIG_GLOBAL", &empty_gitconfig)
        .env_remove("FOGLINE_PAGERDUTY_TOKEN")
        .output()
        .expect("run airgapped pd sync");
    assert!(!airgap_pd.status.success());
    let airgap_stderr = String::from_utf8_lossy(&airgap_pd.stderr);
    assert!(airgap_stderr.contains("air-gapped"), "stderr: {airgap_stderr}");
}

#[test]
fn digest_counts_an_expert_only_after_they_consent() {
    use fogline_store::SignalRecord;

    let (repo, db) = seed_two_member_profile_repo();
    let p = &repo.path;
    fs::write(
        p.join(".fogline.yml"),
        "version: 1\nscoring:\n  critical_paths_add: [\"src/pay/**\"]\n",
    )
    .expect("policy");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs();
    let now = i64::try_from(now).expect("fits");
    let module_id = scanned_module_id(p, "src/pay");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let store = SqliteStore::open_path(&db).await.expect("open db");
        for i in 0..5 {
            store
                .record_signal(&SignalRecord {
                    id: format!("sig:alice:digest:{i}"),
                    member_id: "member:alice@example.com".into(),
                    module_id: module_id.clone(),
                    kind: SignalKind::ExplainBack,
                    quality: Some(1.0),
                    occurred_at: now - i * 60,
                    source_ref: format!("selfcheck:digest{i}:src/pay"),
                    evidence_json: "{}".into(),
                })
                .await
                .expect("signal");
        }
    });

    let digest = || {
        let out = Command::new(fogline_bin())
            .arg("digest")
            .arg(p)
            .args(["--months", "0", "--channel", "slack", "--dry-run", "--force"])
            .output()
            .expect("run digest");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let before = digest();
    assert!(before.contains("`src/pay` — experts 0/2"), "{before}");
    assert!(before.contains("fogline consent"), "the digest says who is counted: {before}");

    // The scan on Alice's own machine still counts her.
    let scan = Command::new(fogline_bin()).arg("scan").arg(p).args(["--months", "0"]).output();
    let scan = String::from_utf8_lossy(&scan.expect("scan").stdout).into_owned();
    assert!(scan.lines().any(|l| l.contains("src/pay") && l.contains("1/2")), "{scan}");

    run_git(p, &["config", "user.email", "alice@example.com"]);
    assert!(consent_cmd(p, &["--set", "lead"]).status.success());
    let after = digest();
    assert!(after.contains("`src/pay` — experts 1/2"), "{after}");
    assert!(!after.to_lowercase().contains("alice"), "{after}");
}

#[test]
fn digest_is_refused_in_airgapped_mode_without_printing_the_webhook() {
    let repo = materialize_fixture("single-expert-critical");
    let digest = |extra: &[&str]| {
        Command::new(fogline_bin())
            .arg("digest")
            .arg(&repo.path)
            .args(["--force", "--channel", "slack"])
            .args(extra)
            .env("FOGLINE_AIRGAPPED", "1")
            .env("FOGLINE_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/hook-secret")
            .output()
            .expect("run digest")
    };
    let refused = digest(&[]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("air-gapped mode"), "stderr: {stderr}");
    assert!(!stderr.contains("hook-secret"), "leaked webhook: {stderr}");
    assert!(digest(&["--dry-run"]).status.success(), "previews stay available");
}

#[test]
fn rescan_keeps_the_incident_rate_and_listed_flag_from_the_last_sync() {
    let repo = materialize_fixture("single-expert-critical");
    let db_dir = TempDir::new("rescan-incidents");
    let db_path = db_dir.path.join("fogline.db");
    let scan = || {
        let out = Command::new(fogline_bin())
            .arg("scan")
            .arg(&repo.path)
            .args(["--months", "0", "--db"])
            .arg(&db_path)
            .output()
            .expect("run fogline scan");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    let root = repo.path.canonicalize().expect("canon").to_string_lossy().into_owned();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    let inputs = |edit: Option<f64>| -> Vec<serde_json::Value> {
        rt.block_on(async {
            let store = SqliteStore::open_path(&db_path).await.expect("open db");
            let repo_id = store.get_repo_by_root_path(&root).await.expect("repo").expect("repo").id;
            let modules = store.list_repo_modules(&repo_id).await.expect("modules");
            let mut out = Vec::new();
            for m in modules {
                let mut doc: serde_json::Value =
                    serde_json::from_str(&m.criticality_inputs_json).expect("inputs");
                if let Some(rate) = edit {
                    doc["incidents"] = rate.into();
                    store
                        .update_module_criticality(&m.id, m.criticality, &doc.to_string())
                        .await
                        .expect("update");
                }
                out.push(doc);
            }
            out
        })
    };

    scan();
    let synced = inputs(Some(0.75));
    assert!(synced.iter().any(|d| d["listed_critical"] == true), "{synced:?}");
    scan();
    assert_eq!(inputs(None), synced);
}

async fn seed_incident_brief_fixture(
    db_path: &Path,
    canonical_str: String,
    now_secs: i64,
    know_secret: &str,
) {
    use fogline_store::{
        ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole, ModuleRecord,
        NewKnowledgeEntry, OrgEncryptionKey, RepoRecord,
    };

    let enc_key = OrgEncryptionKey::from_secret(know_secret).expect("key");
    let store = SqliteStore::open_path(db_path).await.expect("open db");
    store
        .upsert_repo(&RepoRecord {
            id: "repo:inc-cli".into(),
            root_path: canonical_str,
            name: "inc-cli".into(),
            default_branch: "main".into(),
            deployment_mode: "ci_only".into(),
        })
        .await
        .expect("repo");
    for (id, name, email, role) in [
        ("member:alice", "Alice Secret", "alice.secret@example.com", MemberRole::Lead),
        ("member:bob", "Bob Secret", "bob.secret@example.com", MemberRole::Member),
    ] {
        store
            .upsert_member(&MemberRecord {
                id: id.into(),
                display_name: name.into(),
                role,
                email: email.into(),
                identities_json: "{}".into(),
                consent: MemberConsent::default(),
                timezone: "UTC".into(),
                working_week_json: "[]".into(),
            })
            .await
            .expect("member");
    }
    store
        .upsert_module(&ModuleRecord {
            id: "mod:auth".into(),
            repo_id: "repo:inc-cli".into(),
            root_path: "src/auth".into(),
            name: "auth".into(),
            language: "rust".into(),
            criticality: 0.8,
            criticality_inputs_json:
                r#"{"churn":0.5,"incidents":1.0,"fanin":0.2,"override_boost":0.0}"#.into(),
            line_count: 500,
            fan_in: 3,
        })
        .await
        .expect("mod");
    for (member, score_val, count) in [("member:alice", 0.95, 3), ("member:bob", 0.12, 1)] {
        store
            .upsert_score(&ComprehensionScoreRecord {
                member_id: member.into(),
                module_id: "mod:auth".into(),
                score: score_val,
                computed_at: now_secs,
                signal_count: count,
            })
            .await
            .expect("score");
    }
    store
        .replace_module_incidents(
            "repo:inc-cli",
            &[fogline_store::IncidentMatch {
                incident_ref: "pagerduty:PINC-1".into(),
                occurred_at: now_secs - 3_600,
                module_ids: vec!["mod:auth".into()],
            }],
        )
        .await
        .expect("incident");
    store
        .record_knowledge(
            &NewKnowledgeEntry {
                id: "k:bob:priv".into(),
                repo_id: "repo:inc-cli".into(),
                module_id: "mod:auth".into(),
                member_id: "member:bob".into(),
                kind: "decision".into(),
                text: "BOBS_PRIVATE_NOTE_NEVER_SHOW fn leaked_fn() {}".into(),
                visibility: fogline_core::VisibilityLevel::Private,
                created_at: now_secs,
            },
            &enc_key,
        )
        .await
        .expect("knowledge");
}

#[test]
fn incident_brief_hides_individual_and_private_data() {
    let tmp = TempDir::new("incident-cli-brief");
    let empty_gitconfig = tmp.path.join("empty-gitconfig");
    fs::write(&empty_gitconfig, "").expect("write empty gitconfig");

    let repo_dir = tmp.path.join("repo");
    fs::create_dir_all(repo_dir.join("src/auth")).expect("mkdir");
    run_git(&repo_dir, &["init", "-q", "-b", "main"]);
    let db_path = repo_dir.join(".fogline").join("fogline.db");
    fs::create_dir_all(db_path.parent().expect("parent")).expect("mkdir .fogline");
    let policy_path = repo_dir.join(".fogline.yml");
    fs::write(&policy_path, "version: 1\nvisibility:\n  individual: team\n").expect("write policy");

    let canonical_str = repo_dir.canonicalize().expect("canon").to_string_lossy().into_owned();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let know_secret = "cli-brief-knowledge-secret";
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(seed_incident_brief_fixture(&db_path, canonical_str, now_secs, know_secret));

    for fmt in ["text", "markdown", "json"] {
        let out = Command::new(fogline_bin())
            .args(["incident", "brief"])
            .arg(&repo_dir)
            .args(["--days", "30", "--format", fmt, "--db"])
            .arg(&db_path)
            .arg("--policy")
            .arg(&policy_path)
            .env("GIT_CONFIG_GLOBAL", &empty_gitconfig)
            .env("FOGLINE_KNOWLEDGE_SECRET", know_secret)
            .output()
            .expect("run incident brief");
        assert!(out.status.success(), "{fmt} stderr: {}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("src/auth"), "{fmt} missing module: {stdout}");
        assert!(stdout.contains("1 incident(s) in last 30 day(s)"), "{fmt}: {stdout}");
        for forbidden in [
            "Alice Secret",
            "Bob Secret",
            "alice.secret@example.com",
            "bob.secret@example.com",
            "0.95",
            "0.12",
            "best_score",
            "BOBS_PRIVATE_NOTE_NEVER_SHOW",
            "leaked_fn",
        ] {
            assert!(!stdout.contains(forbidden), "{fmt} brief leaked `{forbidden}`:\n{stdout}");
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn seed_otel_privacy_fixture(db_path: &Path, repo_root_str: String, now_secs: i64) {
    use fogline_store::{
        CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole,
        ModuleRecord, NewSelfCheck, RepoRecord, SelfCheckSubmission, SignalRecord,
    };

    let store = SqliteStore::open_path(db_path).await.expect("open db");
    let enc_key = fogline_store::OrgEncryptionKey::from_secret("otel-test-key").expect("enc key");
    store
        .upsert_repo(&RepoRecord {
            id: "repo:otel-cli".into(),
            root_path: repo_root_str,
            name: "otel-demo".into(),
            default_branch: "main".into(),
            deployment_mode: "ci_only".into(),
        })
        .await
        .expect("repo");
    for (id, name, email, role) in [
        ("member:alice-secret", "Alice Secret", "alice.secret@example.com", MemberRole::Lead),
        ("member:bob-secret", "Bob Secret", "bob.secret@example.com", MemberRole::Member),
    ] {
        store
            .upsert_member(&MemberRecord {
                id: id.into(),
                display_name: name.into(),
                role,
                email: email.into(),
                identities_json: "{}".into(),
                consent: MemberConsent::default(),
                timezone: "UTC".into(),
                working_week_json: "[]".into(),
            })
            .await
            .expect("member");
    }
    store
        .upsert_module(&ModuleRecord {
            id: "mod:pay".into(),
            repo_id: "repo:otel-cli".into(),
            root_path: "src/payments".into(),
            name: "payments".into(),
            language: "rust".into(),
            criticality: 0.8,
            criticality_inputs_json:
                r#"{"churn":0.8,"incidents":0.5,"fanin":0.5,"override_boost":0.0}"#.into(),
            line_count: 420,
            fan_in: 4,
        })
        .await
        .expect("mod");
    store
        .upsert_commit(&CommitRecord {
            repo_id: "repo:otel-cli".into(),
            sha: "deadbeef01".into(),
            author_member_id: Some("member:alice-secret".into()),
            committed_at: now_secs - 3_600,
            ai_lines: 40,
            human_lines: 60,
            unknown_lines: 0,
            attribution_source: "git_ai".into(),
        })
        .await
        .expect("commit");
    for (member, score_val, count) in
        [("member:alice-secret", 0.95, 3), ("member:bob-secret", 0.12, 1)]
    {
        store
            .upsert_score(&ComprehensionScoreRecord {
                member_id: member.into(),
                module_id: "mod:pay".into(),
                score: score_val,
                computed_at: now_secs,
                signal_count: count,
            })
            .await
            .expect("score");
    }
    store
        .record_signal(&SignalRecord {
            id: "sig:otel:1".into(),
            member_id: "member:alice-secret".into(),
            module_id: "mod:pay".into(),
            kind: SignalKind::ExplainBack,
            quality: Some(1.0),
            occurred_at: now_secs - 1_800,
            source_ref: "check:otel:1".into(),
            evidence_json: r#"{"snippet":"fn secret_source_snippet() {}"}"#.into(),
        })
        .await
        .expect("signal");
    let nonce_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    store
        .create_self_check(&NewSelfCheck {
            id: "sc:otel:1".into(),
            repo_id: "repo:otel-cli".into(),
            pr_or_session_ref: "pr:42".into(),
            member_id: "member:bob-secret".into(),
            module_ids: vec!["mod:pay".into()],
            questions_json: r#"[{"q":"Explain charge"}]"#.into(),
            token_nonce_hash: nonce_hash.into(),
            token_expires_at: now_secs + 3_600,
            created_at: now_secs - 600,
        })
        .await
        .expect("create self check");
    let completed = store
        .complete_self_check(
            &SelfCheckSubmission {
                self_check_id: "sc:otel:1".into(),
                expected_nonce_hash: nonce_hash.into(),
                answers_json: r#"["SUPER_SECRET_SELF_CHECK_ANSWER fn leaked_charge_impl() {}"]"#
                    .into(),
                feedback_json: r#"{"note":"PRIVATE_FEEDBACK"}"#.into(),
                grade: 0.75,
                seconds_spent: 45,
                completed_at: now_secs - 300,
            },
            &enc_key,
        )
        .await
        .expect("complete self check");
    assert!(completed);
}

#[test]
fn otel_dry_run_exports_valid_otlp_json_with_zero_pii_leakage() {
    let tmp = TempDir::new("otel-cli-privacy");
    let empty_gitconfig = tmp.path.join("empty-gitconfig");
    fs::write(&empty_gitconfig, "").expect("write empty gitconfig");

    let repo_dir = tmp.path.join("repo");
    fs::create_dir_all(repo_dir.join("src/payments")).expect("mkdir");
    run_git(&repo_dir, &["init", "-q", "-b", "main"]);
    let db_path = repo_dir.join(".fogline").join("fogline.db");
    fs::create_dir_all(db_path.parent().expect("parent")).expect("mkdir .fogline");
    let out_path = tmp.path.join("metrics.otlp.json");

    let canonical_str = repo_dir.canonicalize().expect("canon").to_string_lossy().into_owned();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(seed_otel_privacy_fixture(&db_path, canonical_str, now_secs));

    let out = Command::new(fogline_bin())
        .arg("otel")
        .arg(&repo_dir)
        .args(["--dry-run", "--days", "30", "--service-name", "fogline-svc", "--db"])
        .arg(&db_path)
        .args(["--out"])
        .arg(&out_path)
        .env("GIT_CONFIG_GLOBAL", &empty_gitconfig)
        .output()
        .expect("run fogline otel");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    let raw = fs::read_to_string(&out_path).expect("read otlp json");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
    let metrics =
        doc["resourceMetrics"][0]["scopeMetrics"][0]["metrics"].as_array().expect("metrics array");
    let names: Vec<&str> = metrics.iter().filter_map(|m| m["name"].as_str()).collect();
    for expected in [
        "fogline.repo.understanding_coverage",
        "fogline.repo.ai_share",
        "fogline.repo.critical_modules",
        "fogline.repo.covered_critical_modules",
        "fogline.repo.uncovered_critical_modules",
        "fogline.repo.total_modules",
        "fogline.repo.comprehension_debt_total",
        "fogline.repo.commits_total",
        "fogline.module.criticality",
        "fogline.module.experts",
        "fogline.module.min_experts",
        "fogline.module.comprehension_debt",
        "fogline.module.line_count",
    ] {
        assert!(names.contains(&expected), "missing metric `{expected}` in {names:?}");
    }

    for forbidden in [
        "Alice Secret",
        "Bob Secret",
        "alice.secret@example.com",
        "bob.secret@example.com",
        "member:alice-secret",
        "member:bob-secret",
        "0.95",
        "0.12",
        "best_score",
        "SUPER_SECRET_SELF_CHECK_ANSWER",
        "PRIVATE_FEEDBACK",
        "secret_source_snippet",
        "leaked_charge_impl",
    ] {
        assert!(!raw.contains(forbidden), "OTLP payload leaked `{forbidden}`:\n{raw}");
    }
}
