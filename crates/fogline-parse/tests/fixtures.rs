//! Integration tests verifying `fogline_parse::scan_modules` against the
//! `multi-language` and `single-expert-critical` repository fixtures.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use fogline_parse::{ModuleInfo, scan_modules};
use serde_json::Value;

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir()
            .join(format!("fogline-parse-{name}-{}-{nanos}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).expect("create temp dir");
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

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git").arg("-C").arg(repo).args(args).output().expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn materialize_fixture(name: &str) -> (TempRepo, Value) {
    let fdir = fixture_dir(name);
    let expected: Value = serde_json::from_str(
        &fs::read_to_string(fdir.join("expected.json")).expect("read expected.json"),
    )
    .expect("parse expected.json");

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

    (repo, expected)
}

#[test]
fn multi_language_fixture_modules_match_expected_json() {
    let (repo, expected) = materialize_fixture("multi-language");
    let modules = scan_modules(&repo.path).expect("scan multi-language modules");
    let by_root: BTreeMap<&str, &ModuleInfo> =
        modules.iter().map(|m| (m.root_path.as_str(), m)).collect();

    let exp_modules = expected["modules"].as_array().expect("expected modules");
    assert_eq!(modules.len(), exp_modules.len());

    for exp in exp_modules {
        let root = exp["root_path"].as_str().expect("root_path");
        let actual = by_root.get(root).unwrap_or_else(|| panic!("missing module {root}"));
        assert_eq!(actual.language.as_str(), exp["language"].as_str().expect("language"));

        let mut exp_files: Vec<String> = exp["files"]
            .as_array()
            .expect("files")
            .iter()
            .map(|v| v.as_str().expect("file str").to_string())
            .collect();
        exp_files.sort();
        assert_eq!(actual.files, exp_files, "file mismatch for {root}");

        let mut exp_imports: Vec<String> = exp["imports"]
            .as_array()
            .expect("imports")
            .iter()
            .map(|v| v.as_str().expect("import str").to_string())
            .collect();
        exp_imports.sort();
        assert_eq!(actual.imports, exp_imports, "import mismatch for {root}");
    }
}

#[test]
fn single_expert_critical_fixture_modules_and_fan_in_match_expected_json() {
    let (repo, expected) = materialize_fixture("single-expert-critical");
    let modules = scan_modules(&repo.path).expect("scan single-expert-critical modules");
    let by_root: BTreeMap<&str, &ModuleInfo> =
        modules.iter().map(|m| (m.root_path.as_str(), m)).collect();

    let exp_modules = expected["modules"].as_array().expect("expected modules");
    assert_eq!(modules.len(), exp_modules.len());

    for exp in exp_modules {
        let root = exp["root_path"].as_str().expect("root_path");
        let actual = by_root.get(root).unwrap_or_else(|| panic!("missing module {root}"));
        assert_eq!(actual.language.as_str(), exp["language"].as_str().expect("language"));

        if let Some(arr) = exp["imported_by"].as_array() {
            let mut exp_importers: Vec<String> =
                arr.iter().map(|v| v.as_str().expect("importer str").to_string()).collect();
            exp_importers.sort();
            assert_eq!(actual.imported_by, exp_importers);
            assert_eq!(actual.fan_in, u32::try_from(exp_importers.len()).expect("u32"));
        }
        if let Some(arr) = exp["imports"].as_array() {
            let mut exp_deps: Vec<String> =
                arr.iter().map(|v| v.as_str().expect("dep str").to_string()).collect();
            exp_deps.sort();
            assert_eq!(actual.depends_on, exp_deps);
        }
    }
}

#[test]
fn non_utf8_files_and_build_output_do_not_break_the_scan() {
    let dir = std::env::temp_dir().join(format!("fogline-parse-robust-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("App/obj")).expect("create dirs");
    std::fs::write(dir.join("App/App.csproj"), "<Project />").expect("write csproj");
    // "Café" encoded as Latin-1: invalid UTF-8.
    std::fs::write(dir.join("App/Legacy.cs"), b"// Caf\xe9\nclass Legacy {}\n").expect("write cs");
    std::fs::write(dir.join("App/obj/Generated.cs"), "class Generated {}\n").expect("write obj");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&dir, dir.join("App/loop")).expect("create symlink loop");

    let modules = fogline_parse::scan_modules(&dir).expect("scan must not fail");
    let _ = std::fs::remove_dir_all(&dir);

    let files: Vec<&str> =
        modules.iter().flat_map(|m| m.files.iter().map(String::as_str)).collect();
    assert!(files.contains(&"App/Legacy.cs"), "non-UTF-8 file is still scanned: {files:?}");
    assert!(!files.iter().any(|f| f.contains("/obj/")), "build output is skipped: {files:?}");
    assert!(!files.iter().any(|f| f.contains("loop")), "symlinks are not followed: {files:?}");
}
