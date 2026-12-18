//! Module boundary detection and cross-module import fan-in calculation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ParseError;
use crate::extract::{ParsedFile, parse_source};
use crate::lang::Language;
use crate::resolve::{ModuleMeta, compute_fan_in, populate_manifest_meta};

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    ".next",
    "obj",
    "vendor",
    "coverage",
];

/// A detected logical module inside a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleInfo {
    /// Repository-relative module root directory using forward slashes (for example `"src/auth"`).
    pub root_path: String,
    /// Human-readable module name (last segment or package name).
    pub name: String,
    /// Primary programming language of the module.
    pub language: Language,
    /// Repository-relative files belonging to this module (sorted).
    pub files: Vec<String>,
    /// Total source lines across files in this module.
    pub line_count: u64,
    /// Deduplicated symbols declared in this module.
    pub symbols: Vec<String>,
    /// Deduplicated raw import specifiers referenced by this module.
    pub imports: Vec<String>,
    /// Other internal module `root_path`s imported by this module.
    pub depends_on: Vec<String>,
    /// Internal module `root_path`s that import this module.
    pub imported_by: Vec<String>,
    /// Number of distinct internal modules importing this module (`imported_by.len()`).
    pub fan_in: u32,
}

#[derive(Default)]
struct ModuleBuilder {
    language: Option<Language>,
    files: BTreeSet<String>,
    line_count: u64,
    symbols: BTreeSet<String>,
    imports: BTreeSet<String>,
    meta: ModuleMeta,
}

struct RepoFiles {
    all_files: BTreeSet<String>,
    parsed: Vec<ParsedFile>,
}

/// Scan `repo_root`, parse supported source files, detect module boundaries, and compute
/// cross-module import fan-in.
///
/// Walks the filesystem skipping common build/output directories. Prefer
/// [`scan_modules_from_files`] when a git-tracked file list is available.
///
/// # Errors
///
/// Returns [`ParseError`] if reading directories/files fails or `tree-sitter` fails to parse a
/// source file.
pub fn scan_modules(repo_root: &Path) -> Result<Vec<ModuleInfo>, ParseError> {
    let repo_files = collect_and_parse(repo_root)?;
    Ok(build_modules(repo_root, &repo_files))
}

/// Scan only the repository-relative `tracked_files` inside `repo_root` (for example from
/// `fogline_git::list_tracked_files`), so untracked and ignored files never become modules.
///
/// Missing files, directories, symlinks, and paths escaping `repo_root` are skipped safely.
///
/// # Errors
///
/// Returns [`ParseError`] if reading a tracked source file fails or `tree-sitter` fails to parse
/// it.
pub fn scan_modules_from_files<S: AsRef<str>>(
    repo_root: &Path,
    tracked_files: &[S],
) -> Result<Vec<ModuleInfo>, ParseError> {
    let repo_files = collect_and_parse_files(repo_root, tracked_files)?;
    Ok(build_modules(repo_root, &repo_files))
}

fn build_modules(repo_root: &Path, repo_files: &RepoFiles) -> Vec<ModuleInfo> {
    let rust_crates_with_submods = detect_rust_crates_with_submodules(repo_files);

    let mut builders: BTreeMap<String, ModuleBuilder> = BTreeMap::new();

    for pf in &repo_files.parsed {
        let Some(root_path) = detect_module_root(
            &pf.path,
            pf.language,
            &repo_files.all_files,
            &rust_crates_with_submods,
            pf,
        ) else {
            continue;
        };
        let entry = builders.entry(root_path).or_default();
        entry.language.get_or_insert(pf.language);
        entry.files.insert(pf.path.clone());
        entry.line_count += pf.line_count;
        entry.symbols.extend(pf.symbols.iter().cloned());
        entry.imports.extend(pf.imports.iter().cloned());
        entry.meta.file_imports.push((pf.path.clone(), pf.imports.clone()));
        match pf.language {
            Language::Java => entry.meta.java_packages.extend(pf.namespaces.iter().cloned()),
            Language::CSharp => entry.meta.csharp_namespaces.extend(pf.namespaces.iter().cloned()),
            _ => {}
        }
    }

    attach_manifest_files(&repo_files.all_files, &mut builders);

    let mut modules = Vec::with_capacity(builders.len());
    let mut metas = Vec::with_capacity(builders.len());
    for (root_path, b) in builders {
        let Some(language) = b.language else {
            continue;
        };
        let name = root_path.rsplit('/').next().unwrap_or(&root_path).to_string();
        modules.push(ModuleInfo {
            root_path,
            name,
            language,
            files: b.files.into_iter().collect(),
            line_count: b.line_count,
            symbols: b.symbols.into_iter().collect(),
            imports: b.imports.into_iter().collect(),
            depends_on: Vec::new(),
            imported_by: Vec::new(),
            fan_in: 0,
        });
        metas.push(b.meta);
    }

    populate_manifest_meta(repo_root, &repo_files.all_files, &modules, &mut metas);
    compute_fan_in(&mut modules, &metas);
    modules
}

fn collect_and_parse_files<S: AsRef<str>>(
    repo_root: &Path,
    tracked_files: &[S],
) -> Result<RepoFiles, ParseError> {
    let mut all_files = BTreeSet::new();
    let mut parsed = Vec::new();

    for raw in tracked_files {
        let Some(rel_str) = normalize_rel_path(raw.as_ref()) else {
            continue;
        };
        let full_path = repo_root.join(&rel_str);
        let Ok(meta) = fs::symlink_metadata(&full_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        all_files.insert(rel_str.clone());
        if let Some(language) = Language::from_path(&full_path) {
            let bytes = fs::read(&full_path)
                .map_err(|e| ParseError::Io { path: full_path, detail: e.to_string() })?;
            let source = String::from_utf8_lossy(&bytes);
            parsed.push(parse_source(&rel_str, language, &source)?);
        }
    }

    Ok(RepoFiles { all_files, parsed })
}

fn normalize_rel_path(raw: &str) -> Option<String> {
    let unified = raw.replace('\\', "/");
    let trimmed = unified.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => return None,
            other => {
                // Reject Windows drive-letter prefixes such as `C:`.
                if parts.is_empty() && other.contains(':') {
                    return None;
                }
                parts.push(other);
            }
        }
    }
    if parts.is_empty() { None } else { Some(parts.join("/")) }
}

fn collect_and_parse(repo_root: &Path) -> Result<RepoFiles, ParseError> {
    let mut all_files = BTreeSet::new();
    let mut parsed = Vec::new();
    walk_dir(repo_root, repo_root, &mut all_files, &mut parsed)?;
    Ok(RepoFiles { all_files, parsed })
}

fn walk_dir(
    repo_root: &Path,
    dir: &Path,
    all_files: &mut BTreeSet<String>,
    parsed: &mut Vec<ParsedFile>,
) -> Result<(), ParseError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| ParseError::Io { path: dir.to_path_buf(), detail: e.to_string() })?;
    let mut paths: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // Never follow symlinks: a link back to an ancestor would recurse forever, and linked
        // files usually live outside the repository.
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if SKIP_DIRS.contains(&name) {
                continue;
            }
            walk_dir(repo_root, &path, all_files, parsed)?;
            continue;
        }
        let Ok(rel) = path.strip_prefix(repo_root) else {
            continue;
        };
        let rel_str = to_slash(rel);
        all_files.insert(rel_str.clone());

        if let Some(language) = Language::from_path(&path) {
            let bytes = fs::read(&path)
                .map_err(|e| ParseError::Io { path: path.clone(), detail: e.to_string() })?;
            // Older codebases often contain non-UTF-8 files (for example Latin-1 C#); decode
            // lossily instead of failing the whole scan.
            let source = String::from_utf8_lossy(&bytes);
            parsed.push(parse_source(&rel_str, language, &source)?);
        }
    }

    Ok(())
}

fn to_slash(path: &Path) -> String {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

pub(crate) fn parent_dir(rel_path: &str) -> &str {
    rel_path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

pub(crate) fn find_nearest_ancestor(
    start_dir: &str,
    mut predicate: impl FnMut(&str) -> bool,
) -> Option<&str> {
    let mut cur = start_dir;
    loop {
        if predicate(cur) {
            return Some(cur);
        }
        if cur.is_empty() {
            return None;
        }
        cur = parent_dir(cur);
    }
}

pub(crate) fn join_rel(dir: &str, suffix: &str) -> String {
    if dir.is_empty() { suffix.to_string() } else { format!("{dir}/{suffix}") }
}

fn manifest_exists(all_files: &BTreeSet<String>, dir: &str, filename: &str) -> bool {
    all_files.contains(&join_rel(dir, filename))
}

fn has_csproj_in_dir(all_files: &BTreeSet<String>, dir: &str) -> bool {
    all_files.iter().any(|f| parent_dir(f) == dir && f.ends_with(".csproj"))
}

fn detect_rust_crates_with_submodules(repo_files: &RepoFiles) -> BTreeSet<String> {
    let mut crates = BTreeSet::new();
    for pf in &repo_files.parsed {
        if pf.language != Language::Rust {
            continue;
        }
        let dir = parent_dir(&pf.path);
        let crate_dir =
            find_nearest_ancestor(dir, |d| manifest_exists(&repo_files.all_files, d, "Cargo.toml"))
                .unwrap_or("");
        let rel = if crate_dir.is_empty() {
            pf.path.as_str()
        } else {
            pf.path.strip_prefix(&format!("{crate_dir}/")).unwrap_or(pf.path.as_str())
        };
        if let Some(after_src) = rel.strip_prefix("src/")
            && after_src.contains('/')
        {
            crates.insert(crate_dir.to_string());
        }
    }
    crates
}

fn detect_module_root(
    rel_path: &str,
    language: Language,
    all_files: &BTreeSet<String>,
    rust_crates_with_submods: &BTreeSet<String>,
    parsed: &ParsedFile,
) -> Option<String> {
    let dir = parent_dir(rel_path);
    match language {
        Language::Rust => {
            let crate_dir =
                find_nearest_ancestor(dir, |d| manifest_exists(all_files, d, "Cargo.toml"))
                    .unwrap_or("");
            let rel = if crate_dir.is_empty() {
                rel_path
            } else {
                rel_path.strip_prefix(&format!("{crate_dir}/")).unwrap_or(rel_path)
            };
            if let Some(after_src) = rel.strip_prefix("src/")
                && let Some((submod, _)) = after_src.split_once('/')
            {
                return Some(join_rel(crate_dir, &format!("src/{submod}")));
            }
            let is_glue_entrypoint = (rel == "src/lib.rs" || rel == "src/main.rs")
                && rust_crates_with_submods.contains(crate_dir)
                && parsed.symbols.is_empty();
            if is_glue_entrypoint {
                return None;
            }
            if !crate_dir.is_empty() {
                return Some(crate_dir.to_string());
            }
            Some(if dir.is_empty() { ".".to_string() } else { dir.to_string() })
        }
        Language::TypeScript | Language::JavaScript => {
            if let Some(root) =
                find_nearest_ancestor(dir, |d| manifest_exists(all_files, d, "package.json"))
                && !root.is_empty()
            {
                return Some(root.to_string());
            }
            if let Some(before_src) = dir.strip_suffix("/src") {
                return Some(before_src.to_string());
            }
            if let Some((before, _)) = dir.split_once("/src/") {
                return Some(before.to_string());
            }
            Some(if dir.is_empty() { ".".to_string() } else { dir.to_string() })
        }
        Language::Python => {
            let pkg = find_nearest_ancestor(dir, |d| manifest_exists(all_files, d, "__init__.py"))
                .filter(|d| !d.is_empty());
            Some(pkg.unwrap_or(if dir.is_empty() { "." } else { dir }).to_string())
        }
        Language::Go => {
            let mod_dir = find_nearest_ancestor(dir, |d| manifest_exists(all_files, d, "go.mod"))
                .filter(|d| !d.is_empty());
            Some(mod_dir.unwrap_or(if dir.is_empty() { "." } else { dir }).to_string())
        }
        Language::Java => {
            for marker in ["/src/main/java", "/src/test/java"] {
                if let Some((prefix, _)) = dir.split_once(marker) {
                    return Some(prefix.to_string());
                }
                if let Some(prefix) = dir.strip_suffix(marker) {
                    return Some(prefix.to_string());
                }
            }
            Some(if dir.is_empty() { ".".to_string() } else { dir.to_string() })
        }
        Language::CSharp => {
            let proj = find_nearest_ancestor(dir, |d| has_csproj_in_dir(all_files, d))
                .filter(|d| !d.is_empty());
            Some(proj.unwrap_or(if dir.is_empty() { "." } else { dir }).to_string())
        }
    }
}

fn attach_manifest_files(
    all_files: &BTreeSet<String>,
    builders: &mut BTreeMap<String, ModuleBuilder>,
) {
    for file in all_files {
        let dir = parent_dir(file);
        if dir.is_empty() {
            continue;
        }
        let Some(builder) = builders.get_mut(dir) else {
            continue;
        };
        let fname = file.rsplit('/').next().unwrap_or(file);
        let is_manifest =
            matches!(fname, "Cargo.toml" | "go.mod" | "package.json") || fname.ends_with(".csproj");
        if is_manifest {
            builder.files.insert(file.clone());
        }
    }
}
