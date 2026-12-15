//! Integration tests verifying that every repository fixture in `fixtures/`
//! materializes cleanly via `git fast-import` and matches its expected shape.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir()
            .join(format!("fogline-fixture-{name}-{}-{nanos}", std::process::id()));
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
