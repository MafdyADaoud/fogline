//! Module detection over a local checkout.

use std::collections::BTreeSet;
use std::path::Path;

use fogline_git::list_tracked_files;
use fogline_parse::{ModuleInfo, scan_modules, scan_modules_from_files};
use fogline_store::{ModuleRecord, Store};

use crate::error::{FlowError, ResultExt as _};

/// Scan repository modules using Git's tracked file index when available, falling back to a
/// filesystem walk for non-Git directories.
///
/// # Errors
///
/// Returns an error if module parsing fails.
pub fn scan_repo_modules(repo_path: &Path) -> Result<Vec<ModuleInfo>, FlowError> {
    match list_tracked_files(repo_path) {
        Ok(tracked) => scan_modules_from_files(repo_path, &tracked).with_context(|| {
            format!("failed to parse tracked modules in `{}`", repo_path.display())
        }),
        Err(_) => scan_modules(repo_path)
            .with_context(|| format!("failed to parse modules in `{}`", repo_path.display())),
    }
}

/// Root path of the module that `file` belongs to. A file outside every known module, such as a
/// deleted one, counts for its folder.
pub(crate) fn module_of(file: &str, modules: &[ModuleInfo]) -> String {
    let exact = modules.iter().find(|m| m.files.iter().any(|f| f == file));
    let enclosing = || {
        modules
            .iter()
            .filter(|m| m.root_path != "." && file.starts_with(&format!("{}/", m.root_path)))
            .max_by_key(|m| m.root_path.len())
    };
    exact.or_else(enclosing).map_or_else(
        || file.rsplit_once('/').map_or(".", |(folder, _)| folder).to_string(),
        |module| module.root_path.clone(),
    )
}

/// The modules a change touches, as a self-check needs them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedModules {
    /// Their IDs in the store.
    pub ids: Vec<String>,
    /// One line about each, for the model.
    pub context: String,
}

/// Save the modules that `changed_files` belong to, so that a self-check can count for them.
///
/// `modules` comes from [`scan_repo_modules`].
///
/// # Errors
///
/// Returns an error if the store can't save a module.
pub async fn record_touched_modules<S: Store>(
    store: &S,
    repo_id: &str,
    modules: &[ModuleInfo],
    changed_files: &[String],
) -> Result<TouchedModules, FlowError> {
    let roots: BTreeSet<String> =
        changed_files.iter().map(|file| module_of(file, modules)).collect();
    let mut ids = Vec::new();
    let mut lines = Vec::new();
    for root in roots {
        let known = modules.iter().find(|m| m.root_path == root);
        let language = known.map_or("unknown", |m| m.language.as_str());
        let line_count = known.map_or(1, |m| m.line_count.max(1));
        lines.push(format!("{root} ({language}, {line_count} lines)"));
        ids.push(
            store
                .upsert_module(&ModuleRecord {
                    id: format!("mod:{repo_id}:{root}"),
                    repo_id: repo_id.to_string(),
                    name: root.rsplit('/').next().unwrap_or(&root).to_string(),
                    language: language.to_string(),
                    criticality: 0.0,
                    criticality_inputs_json: "{}".to_string(),
                    line_count,
                    fan_in: known.map_or(0, |m| m.fan_in),
                    root_path: root,
                })
                .await?,
        );
    }
    Ok(TouchedModules { ids, context: lines.join("\n") })
}
