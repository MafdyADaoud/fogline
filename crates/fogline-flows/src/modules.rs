//! Module detection over a local checkout.

use std::path::Path;

use fogline_git::list_tracked_files;
use fogline_parse::{ModuleInfo, scan_modules, scan_modules_from_files};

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
