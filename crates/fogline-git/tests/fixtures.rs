//! Integration tests verifying that every repository fixture in `fixtures/`
//! materializes cleanly via `git fast-import` and matches its expected shape.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fogline_git::{
    AttributionSource, LineAttribution, NoteAdapter, WalkOptions, list_tracked_files, walk_history,
    walk_history_with_adapters, walk_range,
};
use serde_json::Value;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join(format!("fogline-fixture-{name}-{}-{nanos}-{seq}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).expect("create temp fixture dir");
        Self { path: dir }
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("fixtures").join(name)
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git").arg("-C").arg(repo).args(args).output().expect("run git command");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn materialize_fixture(name: &str) -> TempRepo {
    let fdir = fixture_dir(name);
    assert!(fdir.join("README.md").is_file(), "missing README.md in {name}");
    let expected = fs::read_to_string(fdir.join("expected.json")).expect("read expected.json");
    assert!(!expected.trim().is_empty(), "empty expected.json in {name}");

    let repo = TempRepo::new(name);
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
fn git_ai_notes_fixture_has_notes_and_unannotated_commit() {
    let repo = materialize_fixture("git-ai-notes");
    let log = run_git(&repo.path, &["rev-list", "--reverse", "main"]);
    let shas: Vec<&str> = log.lines().collect();
    assert_eq!(shas.len(), 3);

    // First commit has no Git AI note (lines stay unknown).
    let note1 = Command::new("git")
        .arg("-C")
        .arg(&repo.path)
        .args(["notes", "--ref=ai", "show", shas[0]])
        .output()
        .expect("check git note on commit 1");
    assert!(!note1.status.success(), "commit 1 should not have a refs/notes/ai note");

    // Second commit has mixed AI + human authorship/3.0.0 note.
    let note2 = run_git(&repo.path, &["notes", "--ref=ai", "show", shas[1]]);
    assert!(note2.contains("src/calc.rs"));
    assert!(note2.contains("authorship/3.0.0"));
    assert!(note2.contains("1-8"));
    assert!(note2.contains("9-12"));

    // Third commit has AI-only authorship/3.0.0 note.
    let note3 = run_git(&repo.path, &["notes", "--ref=ai", "show", shas[2]]);
    assert!(note3.contains("src/fmt.rs"));
    assert!(note3.contains("authorship/3.0.0"));

    let calc = fs::read_to_string(repo.path.join("src/calc.rs")).expect("read calc.rs");
    assert_eq!(calc.lines().count(), 12);
    let fmt = fs::read_to_string(repo.path.join("src/fmt.rs")).expect("read fmt.rs");
    assert_eq!(fmt.lines().count(), 8);
}

#[test]
fn ai_trailers_fixture_has_expected_trailers() {
    let repo = materialize_fixture("ai-trailers");
    let log = run_git(&repo.path, &["log", "--reverse", "--format=%B---END---", "main"]);
    let bodies: Vec<&str> = log.split("---END---").filter(|s| !s.trim().is_empty()).collect();
    assert_eq!(bodies.len(), 3);

    assert!(!bodies[0].contains("Co-authored-by:"));
    assert!(bodies[1].contains("Co-authored-by: Claude <noreply@anthropic.com>"));
    assert!(bodies[2].contains("Co-authored-by: GitHub Copilot <copilot@github.com>"));
}

#[test]
fn single_expert_critical_fixture_has_policy_and_modules() {
    let repo = materialize_fixture("single-expert-critical");
    let log = run_git(&repo.path, &["rev-list", "--count", "main"]);
    assert_eq!(log.trim(), "4");

    let policy = fs::read_to_string(repo.path.join(".fogline.yml")).expect("read .fogline.yml");
    assert!(policy.contains("src/payments/**"));
    assert!(policy.contains("src/auth/**"));

    for path in ["src/payments/mod.rs", "src/auth/mod.rs", "src/app/mod.rs", "src/util/mod.rs"] {
        assert!(repo.path.join(path).is_file(), "missing {path}");
    }
}

#[test]
fn multi_language_fixture_has_all_six_languages() {
    let repo = materialize_fixture("multi-language");
    let log = run_git(&repo.path, &["rev-list", "--count", "main"]);
    assert_eq!(log.trim(), "2");

    for path in [
        "services/billing/Cargo.toml",
        "services/billing/src/lib.rs",
        "apps/web/src/index.ts",
        "apps/web/src/types.ts",
        "ml/ranker/__init__.py",
        "ml/ranker/features.py",
        "ml/ranker/model.py",
        "cmd/gateway/go.mod",
        "cmd/gateway/main.go",
        "services/ledger/src/main/java/com/acme/Ledger.java",
        "services/notify/Notify.csproj",
        "services/notify/Notifier.cs",
    ] {
        assert!(repo.path.join(path).is_file(), "missing {path}");
    }
}

fn load_expected(name: &str) -> Value {
    let raw =
        fs::read_to_string(fixture_dir(name).join("expected.json")).expect("read expected.json");
    serde_json::from_str(&raw).expect("parse expected.json")
}

fn parse_expected_source(label: &str) -> AttributionSource {
    match label {
        "git_ai" => AttributionSource::GitAi,
        "trailer" => AttributionSource::Trailer,
        "none" => AttributionSource::None,
        other => panic!("unexpected attribution_source {other}"),
    }
}

#[test]
fn walk_history_matches_git_ai_notes_expected_json() {
    let repo = materialize_fixture("git-ai-notes");
    let expected = load_expected("git-ai-notes");

    let mut commits = walk_history(&repo.path, &WalkOptions::default()).expect("walk git-ai-notes");
    commits.reverse(); // chronological order matching expected.json

    let exp_commits = expected["commits"].as_array().expect("expected commits array");
    assert_eq!(commits.len(), exp_commits.len());

    for (actual, exp) in commits.iter().zip(exp_commits) {
        assert_eq!(
            actual.attribution_source,
            parse_expected_source(exp["attribution_source"].as_str().expect("source"))
        );
        assert_eq!(actual.ai_lines, exp["ai_lines"].as_u64().expect("ai_lines"));
        assert_eq!(actual.human_lines, exp["human_lines"].as_u64().expect("human_lines"));
        assert_eq!(actual.unknown_lines, exp["unknown_lines"].as_u64().expect("unknown_lines"));
    }

    assert_eq!(
        commits.iter().map(|c| c.ai_lines).sum::<u64>(),
        expected["totals"]["ai_lines"].as_u64().expect("total ai")
    );
    assert_eq!(
        commits.iter().map(|c| c.human_lines).sum::<u64>(),
        expected["totals"]["human_lines"].as_u64().expect("total human")
    );
    assert_eq!(
        commits.iter().map(|c| c.unknown_lines).sum::<u64>(),
        expected["totals"]["unknown_lines"].as_u64().expect("total unknown")
    );
}

#[test]
fn walk_history_matches_ai_trailers_expected_json() {
    let repo = materialize_fixture("ai-trailers");
    let expected = load_expected("ai-trailers");

    let mut commits = walk_history(&repo.path, &WalkOptions::default()).expect("walk ai-trailers");
    commits.reverse();

    let exp_commits = expected["commits"].as_array().expect("expected commits array");
    assert_eq!(commits.len(), exp_commits.len());

    for (actual, exp) in commits.iter().zip(exp_commits) {
        assert_eq!(
            actual.attribution_source,
            parse_expected_source(exp["attribution_source"].as_str().expect("source"))
        );
        assert_eq!(actual.trailer_agent.as_deref(), exp["trailer_agent"].as_str());
        assert_eq!(actual.ai_lines, exp["ai_lines"].as_u64().expect("ai_lines"));
        assert_eq!(actual.human_lines, exp["human_lines"].as_u64().expect("human_lines"));
        assert_eq!(actual.unknown_lines, exp["unknown_lines"].as_u64().expect("unknown_lines"));
    }
}

#[test]
fn walk_history_keeps_unattributed_commits_as_unknown_on_other_fixtures() {
    for (name, expected_len) in [("single-expert-critical", 4), ("multi-language", 2)] {
        let repo = materialize_fixture(name);
        let commits = walk_history(&repo.path, &WalkOptions::default()).expect("walk fixture");
        assert_eq!(commits.len(), expected_len);
        for c in &commits {
            assert_eq!(c.attribution_source, AttributionSource::None);
            assert_eq!(c.ai_lines, 0);
            assert_eq!(c.human_lines, 0);
            let total_added: u64 = c.files.iter().map(|f| f.lines_added).sum();
            assert!(total_added > 0);
            assert_eq!(c.unknown_lines, total_added);
        }
    }

    // Verify `since_unix_secs` filtering works on `single-expert-critical`.
    let repo = materialize_fixture("single-expert-critical");
    let recent = walk_history(
        &repo.path,
        &WalkOptions { rev: "main".to_string(), since_unix_secs: Some(1_765_172_800) },
    )
    .expect("walk since timestamp");
    assert_eq!(recent.len(), 2);
}

struct CustomNoteAdapter;

impl NoteAdapter for CustomNoteAdapter {
    fn name(&self) -> &'static str {
        "custom_ai"
    }

    fn parse(&self, note_body: &str) -> Option<BTreeMap<String, LineAttribution>> {
        let rest = note_body.strip_prefix("CUSTOM_AI:")?;
        let (path, count_str) = rest.trim().split_once('=')?;
        let ai_lines: u64 = count_str.parse().ok()?;
        Some(BTreeMap::from([(path.to_string(), LineAttribution { ai_lines, human_lines: 0 })]))
    }
}

#[test]
fn custom_note_adapter_attributes_when_git_ai_note_does_not_match() {
    let repo = TempRepo::new("custom-adapter");
    run_git(&repo.path, &["init", "-b", "main"]);
    run_git(&repo.path, &["config", "user.name", "Alice"]);
    run_git(&repo.path, &["config", "user.email", "alice@example.com"]);
    fs::write(repo.path.join("app.rs"), "fn a() {}\nfn b() {}\nfn c() {}\n").expect("write file");
    run_git(&repo.path, &["add", "app.rs"]);
    run_git(&repo.path, &["commit", "-m", "feat: custom note"]);
    run_git(&repo.path, &["notes", "--ref=ai", "add", "-m", "CUSTOM_AI:app.rs=2", "HEAD"]);

    let commits =
        walk_history_with_adapters(&repo.path, &WalkOptions::default(), &[&CustomNoteAdapter])
            .expect("walk with custom adapter");
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].attribution_source, AttributionSource::NoteAdapter);
    assert_eq!(commits[0].ai_lines, 2);
    assert_eq!(commits[0].human_lines, 0);
    assert_eq!(commits[0].unknown_lines, 1);
}

#[test]
fn merge_commits_do_not_double_count_branch_lines() {
    let repo = TempRepo::new("merge-commit");
    let p = &repo.path;
    run_git(p, &["init", "-b", "main", "--quiet"]);
    let git = |args: &[&str]| {
        let mut full = vec!["-c", "user.name=Ana", "-c", "user.email=ana@example.com"];
        full.extend_from_slice(args);
        run_git(p, &full)
    };
    fs::write(p.join("a.txt"), "one\ntwo\n").expect("write a.txt");
    git(&["add", "."]);
    git(&["commit", "--quiet", "-m", "base"]);
    git(&["checkout", "--quiet", "-b", "feature"]);
    fs::write(p.join("b.txt"), "x\ny\nz\n").expect("write b.txt");
    git(&["add", "."]);
    git(&["commit", "--quiet", "-m", "feature work"]);
    git(&["checkout", "--quiet", "main"]);
    fs::write(p.join("c.txt"), "main\n").expect("write c.txt");
    git(&["add", "."]);
    git(&["commit", "--quiet", "-m", "main work"]);
    git(&["merge", "--quiet", "--no-ff", "-m", "merge feature", "feature"]);

    let commits = walk_history(p, &WalkOptions::default()).expect("walk history");
    assert_eq!(commits.len(), 4, "base, feature, main and merge commits");

    let merge = commits.iter().find(|c| c.message.starts_with("merge feature")).expect("merge");
    assert!(merge.files.is_empty(), "merge commit must not re-count branch changes");
    assert_eq!(merge.unknown_lines + merge.ai_lines + merge.human_lines, 0);

    let total: u64 = commits.iter().map(|c| c.unknown_lines + c.ai_lines + c.human_lines).sum();
    assert_eq!(total, 2 + 3 + 1, "every added line counted exactly once");
}

#[test]
fn mailmap_resolves_author_name_and_email_across_aliases() {
    let repo = TempRepo::new("mailmap");
    let p = &repo.path;
    run_git(p, &["init", "-b", "main", "--quiet"]);

    fs::write(
        p.join(".mailmap"),
        "Alice Canonical <alice@example.com> <alice.work@example.com>\n\
         Alice Canonical <alice@example.com> Alice Personal <alice.personal@example.com>\n",
    )
    .expect("write .mailmap");
    run_git(p, &["add", ".mailmap"]);
    run_git(
        p,
        &[
            "-c",
            "user.name=Alice Work",
            "-c",
            "user.email=alice.work@example.com",
            "commit",
            "--quiet",
            "-m",
            "add mailmap",
        ],
    );

    fs::write(p.join("lib.rs"), "pub fn one() -> u32 { 1 }\n").expect("write lib.rs");
    run_git(p, &["add", "lib.rs"]);
    run_git(
        p,
        &[
            "-c",
            "user.name=Alice Personal",
            "-c",
            "user.email=alice.personal@example.com",
            "commit",
            "--quiet",
            "-m",
            "add lib under second email",
        ],
    );

    fs::write(p.join("bob.rs"), "pub fn two() -> u32 { 2 }\n").expect("write bob.rs");
    run_git(p, &["add", "bob.rs"]);
    run_git(
        p,
        &[
            "-c",
            "user.name=Bob Unmapped",
            "-c",
            "user.email=bob@example.com",
            "commit",
            "--quiet",
            "-m",
            "bob commit",
        ],
    );

    let commits = walk_history(p, &WalkOptions::default()).expect("walk history");
    assert_eq!(commits.len(), 3);
    assert_eq!(commits[0].author_name, "Bob Unmapped");
    assert_eq!(commits[0].author_email, "bob@example.com");
    assert_eq!(commits[1].author_name, "Alice Canonical");
    assert_eq!(commits[1].author_email, "alice@example.com");
    assert_eq!(commits[2].author_name, "Alice Canonical");
    assert_eq!(commits[2].author_email, "alice@example.com");
}

#[test]
fn list_tracked_files_excludes_untracked_and_ignored_files() {
    let repo = TempRepo::new("tracked-files");
    let p = &repo.path;
    run_git(p, &["init", "-b", "main"]);
    fs::write(p.join(".gitignore"), "target/\n*.local.rs\n").expect("write .gitignore");
    fs::create_dir_all(p.join("src")).expect("create src");
    fs::create_dir_all(p.join("target")).expect("create target");
    fs::write(p.join("src/lib.rs"), "pub fn tracked() {}\n").expect("write tracked");
    fs::write(p.join("src/scratch.rs"), "pub fn untracked() {}\n").expect("write untracked");
    fs::write(p.join("src/dev.local.rs"), "pub fn ignored() {}\n").expect("write ignored");
    fs::write(p.join("target/gen.rs"), "pub fn build_out() {}\n").expect("write build out");
    #[cfg(unix)]
    std::os::unix::fs::symlink(p.join("src/lib.rs"), p.join("src/link.rs"))
        .expect("create symlink");
    #[cfg(unix)]
    run_git(p, &["add", ".gitignore", "src/lib.rs", "src/link.rs"]);
    #[cfg(not(unix))]
    run_git(p, &["add", ".gitignore", "src/lib.rs"]);

    let tracked = list_tracked_files(p).expect("list tracked files");
    assert_eq!(tracked, vec![".gitignore", "src/lib.rs"]);
}

#[test]
fn human_edit_of_two_lines_in_100_line_ai_file_is_not_credited_to_ai() {
    let repo = TempRepo::new("git-ai-hunk-ranges");
    let p = &repo.path;
    run_git(p, &["init", "-b", "main", "--quiet"]);
    run_git(p, &["config", "user.name", "Alice"]);
    run_git(p, &["config", "user.email", "alice@example.com"]);

    let make_lines = |overrides: &[(usize, &str)], count: usize| -> String {
        (1..=count)
            .map(|n| {
                overrides
                    .iter()
                    .find(|(idx, _)| *idx == n)
                    .map_or_else(|| format!("let line_{n} = {n};"), |(_, s)| (*s).to_string())
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    };
    let commit_with_note = |content: String, msg: &str, note: &str| {
        fs::write(p.join("big.rs"), content).expect("write big.rs");
        run_git(p, &["add", "big.rs"]);
        run_git(p, &["commit", "--quiet", "-m", msg]);
        run_git(p, &["notes", "--ref=ai", "add", "-m", note, "HEAD"]);
    };

    let human_edit = [(50, "let line_50 = 500; // human"), (51, "let line_51 = 510; // human")];
    let both_edits = [
        (50, "let line_50 = 500; // human"),
        (51, "let line_51 = 510; // human"),
        (80, "let line_80 = 800; // unannotated"),
        (81, "let line_81 = 810; // unannotated"),
    ];

    // Commit 1: 100-line file wholly AI-annotated.
    commit_with_note(
        make_lines(&[], 100),
        "feat: add 100-line ai file",
        "big.rs s_sess1::t_1 1-100\n---\n\
         {\"schema_version\":\"authorship/3.0.0\",\"humans\":{},\"sessions\":{\"s_sess1\":{}}}",
    );
    // Commit 2: human edits lines 50-51; note marks 50-51 human and untouched 98 lines AI.
    commit_with_note(
        make_lines(&human_edit, 100),
        "fix: human edits two lines",
        "big.rs s_sess1::t_1 1-49,52-100\nh_alice 50-51\n---\n\
         {\"schema_version\":\"authorship/3.0.0\",\"humans\":{\"h_alice\":{}},\"sessions\":{\"s_sess1\":{}}}",
    );
    // Commit 3: human edits lines 80-81; note marks untouched 98 lines AI and omits 80-81.
    commit_with_note(
        make_lines(&both_edits, 100),
        "fix: unannotated edit of two lines",
        "big.rs s_sess1::t_1 1-79,82-100\n---\n\
         {\"schema_version\":\"authorship/3.0.0\",\"humans\":{},\"sessions\":{\"s_sess1\":{}}}",
    );
    // Commit 4: deletion-only edit on an AI-annotated file attributes 0 lines.
    commit_with_note(
        make_lines(&both_edits, 98),
        "chore: delete last two lines",
        "big.rs s_sess1::t_1 1-98\n---\n\
         {\"schema_version\":\"authorship/3.0.0\",\"humans\":{},\"sessions\":{\"s_sess1\":{}}}",
    );

    let mut commits = walk_history(p, &WalkOptions::default()).expect("walk hunk-range repo");
    commits.reverse();
    let expected = [
        (100, 0, 100, 0, 0), // added 100 AI lines
        (2, 2, 0, 2, 0),     // 2 human-edited lines, 0 AI lines (old clamping credited 2 AI)
        (2, 2, 0, 0, 2),     // 2 unannotated edited lines stay unknown, 0 AI lines
        (0, 2, 0, 0, 0),     // deletion-only commit credits 0 lines
    ];
    assert_eq!(commits.len(), expected.len());
    for (c, (added, deleted, ai, human, unknown)) in commits.iter().zip(expected) {
        assert_eq!(c.attribution_source, AttributionSource::GitAi);
        assert_eq!(c.files[0].lines_added, added);
        assert_eq!(c.files[0].lines_deleted, deleted);
        assert_eq!(c.ai_lines, ai);
        assert_eq!(c.human_lines, human);
        assert_eq!(c.unknown_lines, unknown);
        assert_eq!(c.ai_lines + c.human_lines + c.unknown_lines, added);
    }
}

#[test]
fn a_range_holds_only_what_the_branch_adds() {
    let repo = TempRepo::new("range");
    let p = &repo.path;
    let commit = |file: &str, message: &str| {
        fs::write(p.join(file), "one\ntwo\n").expect("write file");
        run_git(p, &["add", "."]);
        run_git(p, &["commit", "--quiet", "-m", message]);
    };
    run_git(p, &["init", "-b", "main"]);
    run_git(p, &["config", "user.name", "Alice"]);
    run_git(p, &["config", "user.email", "alice@example.com"]);
    commit("start.rs", "start");
    run_git(p, &["checkout", "--quiet", "-b", "feature"]);
    commit("first.rs", "first");
    run_git(p, &["checkout", "--quiet", "main"]);
    commit("elsewhere.rs", "someone else's work");
    run_git(p, &["checkout", "--quiet", "feature"]);
    run_git(p, &["merge", "--quiet", "--no-edit", "main"]);
    commit("second.rs", "second");

    let range = walk_range(p, "main", "feature").expect("walk range");
    let mut files: Vec<_> =
        range.iter().flat_map(|c| &c.files).map(|f| (f.path.as_str(), f.lines_added)).collect();
    files.sort_unstable();
    assert_eq!(files, [("first.rs", 2), ("second.rs", 2)]);

    assert_eq!(walk_range(p, "feature", "main").expect("nothing new").len(), 0);
    assert!(walk_range(p, "missing", "feature").is_err());
    assert!(walk_range(p, "main", "missing").is_err());
}

#[cfg(unix)]
#[test]
fn a_range_does_not_need_files_whose_content_stays_the_same() {
    let repo = TempRepo::new("partial");
    let p = &repo.path;
    run_git(p, &["init", "-b", "main"]);
    run_git(p, &["config", "user.name", "Alice"]);
    run_git(p, &["config", "user.email", "alice@example.com"]);
    fs::write(p.join("run.sh"), "true\n").expect("write file");
    run_git(p, &["add", "."]);
    run_git(p, &["commit", "--quiet", "-m", "start"]);
    run_git(p, &["update-index", "--chmod=+x", "run.sh"]);
    run_git(p, &["commit", "--quiet", "-m", "make it a program"]);

    // As in a partial clone, where only changed files are fetched.
    let id = run_git(p, &["rev-parse", "HEAD:run.sh"]);
    let id = id.trim();
    fs::remove_file(p.join(".git/objects").join(&id[..2]).join(&id[2..])).expect("remove blob");

    let range = walk_range(p, "HEAD~1", "HEAD").expect("walk range");
    assert_eq!((range[0].files[0].path.as_str(), range[0].files[0].lines_added), ("run.sh", 0));
}
