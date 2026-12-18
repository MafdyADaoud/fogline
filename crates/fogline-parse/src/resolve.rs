//! Exact per-language cross-module import resolution (no substring matching).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::lang::Language;
use crate::modules::{ModuleInfo, find_nearest_ancestor, join_rel, parent_dir};

const JS_TS_EXTENSIONS: &[&str] = &[".tsx", ".ts", ".jsx", ".js", ".mts", ".cts", ".mjs", ".cjs"];

/// Resolution metadata collected per module during `build_modules`.
#[derive(Default)]
pub(crate) struct ModuleMeta {
    pub(crate) file_imports: Vec<(String, Vec<String>)>,
    pub(crate) java_packages: BTreeSet<String>,
    pub(crate) csharp_namespaces: BTreeSet<String>,
    pub(crate) go_import_paths: BTreeSet<String>,
    pub(crate) ts_package_name: Option<String>,
    pub(crate) rust_crate_names: BTreeSet<String>,
    pub(crate) ts_file_stems: BTreeSet<String>,
}

/// Populate manifest-derived metadata (`go.mod`, `package.json`, `Cargo.toml`) for every module.
pub(crate) fn populate_manifest_meta(
    repo_root: &Path,
    all_files: &BTreeSet<String>,
    modules: &[ModuleInfo],
    metas: &mut [ModuleMeta],
) {
    let go_modules = read_go_modules(repo_root, all_files);

    for (module, meta) in modules.iter().zip(metas.iter_mut()) {
        match module.language {
            Language::Go => {
                if let Some(mod_dir) =
                    find_nearest_ancestor(&module.root_path, |d| go_modules.contains_key(d))
                {
                    let mod_path = &go_modules[mod_dir];
                    let full = if module.root_path == "." || module.root_path == mod_dir {
                        mod_path.clone()
                    } else if mod_dir.is_empty() {
                        format!("{mod_path}/{}", module.root_path)
                    } else if let Some(sub) = module.root_path.strip_prefix(&format!("{mod_dir}/"))
                    {
                        format!("{mod_path}/{sub}")
                    } else {
                        mod_path.clone()
                    };
                    meta.go_import_paths.insert(full);
                }
            }
            Language::TypeScript | Language::JavaScript => {
                let pkg_rel = join_rel(dir_or_empty(&module.root_path), "package.json");
                if all_files.contains(&pkg_rel)
                    && let Ok(raw) = fs::read_to_string(repo_root.join(&pkg_rel))
                    && let Some(name) = parse_package_json_name(&raw)
                {
                    meta.ts_package_name = Some(name);
                }
                for file in &module.files {
                    meta.ts_file_stems.insert(file.clone());
                    meta.ts_file_stems.insert(strip_js_ts_ext(file).to_string());
                }
            }
            Language::Rust => {
                meta.rust_crate_names.insert(module.name.replace('-', "_"));
                let cargo_rel = join_rel(dir_or_empty(&module.root_path), "Cargo.toml");
                if all_files.contains(&cargo_rel)
                    && let Ok(raw) = fs::read_to_string(repo_root.join(&cargo_rel))
                    && let Some(name) = parse_cargo_package_name(&raw)
                {
                    meta.rust_crate_names.insert(name.replace('-', "_"));
                }
            }
            Language::Python | Language::Java | Language::CSharp => {}
        }
    }
}

/// Compute `depends_on`, `imported_by`, and `fan_in` across `modules` using exact import rules.
pub(crate) fn compute_fan_in(modules: &mut [ModuleInfo], metas: &[ModuleMeta]) {
    let mut deps_by_idx: Vec<BTreeSet<String>> = vec![BTreeSet::new(); modules.len()];

    for (idx, module) in modules.iter().enumerate() {
        for (other_idx, other) in modules.iter().enumerate() {
            if idx == other_idx {
                continue;
            }
            if module_imports_target(module, &metas[idx], other, &metas[other_idx]) {
                deps_by_idx[idx].insert(other.root_path.clone());
            }
        }
    }

    let mut imported_by: Vec<BTreeSet<String>> = vec![BTreeSet::new(); modules.len()];
    let root_to_idx: BTreeMap<&str, usize> =
        modules.iter().enumerate().map(|(i, m)| (m.root_path.as_str(), i)).collect();

    for (src_idx, deps) in deps_by_idx.iter().enumerate() {
        for target_root in deps {
            if let Some(&target_idx) = root_to_idx.get(target_root.as_str()) {
                imported_by[target_idx].insert(modules[src_idx].root_path.clone());
            }
        }
    }

    for (idx, module) in modules.iter_mut().enumerate() {
        module.depends_on = deps_by_idx[idx].iter().cloned().collect();
        module.imported_by = imported_by[idx].iter().cloned().collect();
        #[allow(clippy::cast_possible_truncation)]
        {
            module.fan_in = module.imported_by.len() as u32;
        }
    }
}

fn module_imports_target(
    source: &ModuleInfo,
    source_meta: &ModuleMeta,
    target: &ModuleInfo,
    target_meta: &ModuleMeta,
) -> bool {
    match source.language {
        Language::Rust => rust_imports_target(source, target, target_meta),
        Language::TypeScript | Language::JavaScript => {
            ts_js_imports_target(source_meta, target, target_meta)
        }
        Language::Python => {
            let target_dot = target.root_path.replace('/', ".");
            let prefix = format!("{target_dot}.");
            source.imports.iter().any(|imp| imp == &target_dot || imp.starts_with(&prefix))
        }
        Language::Go => go_imports_target(source, target, target_meta),
        Language::Java => java_imports_target(source, target_meta),
        Language::CSharp => csharp_imports_target(source, target_meta),
    }
}

fn rust_imports_target(source: &ModuleInfo, target: &ModuleInfo, target_meta: &ModuleMeta) -> bool {
    let target_name = target.name.as_str();
    let crate_exact = format!("crate::{target_name}");
    let crate_prefix = format!("crate::{target_name}::");
    source.imports.iter().any(|imp| {
        if imp == &crate_exact || imp.starts_with(&crate_prefix) {
            return true;
        }
        target_meta.rust_crate_names.iter().any(|c| imp == c || imp.starts_with(&format!("{c}::")))
    })
}

fn ts_js_imports_target(
    source_meta: &ModuleMeta,
    target: &ModuleInfo,
    target_meta: &ModuleMeta,
) -> bool {
    let target_prefix = format!("{}/", target.root_path);
    for (file_path, imports) in &source_meta.file_imports {
        let base_dir = parent_dir(file_path);
        for imp in imports {
            if imp.starts_with("./") || imp.starts_with("../") {
                let Some(resolved) = resolve_relative_import(base_dir, imp) else {
                    continue;
                };
                let stripped = strip_js_ts_ext(&resolved);
                if target.root_path == "." {
                    let index_path = format!("{stripped}/index");
                    if target_meta.ts_file_stems.contains(&resolved)
                        || target_meta.ts_file_stems.contains(stripped)
                        || target_meta.ts_file_stems.contains(&index_path)
                    {
                        return true;
                    }
                } else if resolved == target.root_path
                    || stripped == target.root_path
                    || resolved.starts_with(&target_prefix)
                    || stripped.starts_with(&target_prefix)
                {
                    return true;
                }
            } else if let Some(pkg) = &target_meta.ts_package_name
                && (imp == pkg || imp.starts_with(&format!("{pkg}/")))
            {
                return true;
            }
        }
    }
    false
}

fn go_imports_target(source: &ModuleInfo, target: &ModuleInfo, target_meta: &ModuleMeta) -> bool {
    if target_meta.go_import_paths.is_empty() {
        return source.imports.iter().any(|imp| imp == &target.root_path);
    }
    source.imports.iter().any(|imp| {
        target_meta
            .go_import_paths
            .iter()
            .any(|path| imp == path || imp.starts_with(&format!("{path}/")))
    })
}

fn java_imports_target(source: &ModuleInfo, target_meta: &ModuleMeta) -> bool {
    if target_meta.java_packages.is_empty() {
        return false;
    }
    source.imports.iter().any(|imp| {
        target_meta
            .java_packages
            .iter()
            .any(|pkg| imp == pkg || imp.starts_with(&format!("{pkg}.")))
    })
}

fn csharp_imports_target(source: &ModuleInfo, target_meta: &ModuleMeta) -> bool {
    if target_meta.csharp_namespaces.is_empty() {
        return false;
    }
    source.imports.iter().any(|imp| {
        target_meta
            .csharp_namespaces
            .iter()
            .any(|ns| imp == ns || imp.starts_with(&format!("{ns}.")))
    })
}

fn dir_or_empty(root_path: &str) -> &str {
    if root_path == "." { "" } else { root_path }
}

fn strip_js_ts_ext(path: &str) -> &str {
    for ext in JS_TS_EXTENSIONS {
        if let Some(stem) = path.strip_suffix(ext) {
            return stem;
        }
    }
    path
}

fn resolve_relative_import(base_dir: &str, specifier: &str) -> Option<String> {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|p| !p.is_empty()).collect()
    };
    for seg in specifier.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() { None } else { Some(parts.join("/")) }
}

fn read_go_modules(repo_root: &Path, all_files: &BTreeSet<String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for rel in all_files {
        let is_go_mod = rel == "go.mod" || rel.ends_with("/go.mod");
        if !is_go_mod {
            continue;
        }
        let Ok(raw) = fs::read_to_string(repo_root.join(rel)) else {
            continue;
        };
        if let Some(mod_path) = parse_go_mod_path(&raw) {
            out.insert(parent_dir(rel).to_string(), mod_path);
        }
    }
    out
}

fn parse_go_mod_path(content: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.split_once("//").map_or(raw_line, |(code, _)| code).trim();
        let Some(rest) = line.strip_prefix("module") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let raw_path = rest.split_whitespace().next()?;
        let unquoted = raw_path
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| raw_path.strip_prefix('`').and_then(|s| s.strip_suffix('`')))
            .unwrap_or(raw_path);
        if !unquoted.is_empty() {
            return Some(unquoted.to_string());
        }
    }
    None
}

fn parse_package_json_name(content: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(content).ok()?;
    value
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn parse_cargo_package_name(content: &str) -> Option<String> {
    let mut in_package = false;
    for raw_line in content.lines() {
        let line = raw_line.split_once('#').map_or(raw_line, |(code, _)| code).trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line.trim_matches(|c| c == '[' || c == ']').trim() == "package";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        if key.trim() == "name" {
            let trimmed = val.trim();
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}
