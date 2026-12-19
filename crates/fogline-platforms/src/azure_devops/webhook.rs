//! Azure DevOps service hook shared secret verification.

use crate::http_common::constant_time_eq_secret;

/// Verify an Azure DevOps service hook secret against `expected` in constant time.
///
/// Returns `false` if `expected` or `provided` is empty, or if the values do not match.
#[must_use]
pub fn verify_azure_devops_webhook_secret(expected: &str, provided: &str) -> bool {
    constant_time_eq_secret(expected.as_bytes(), provided.as_bytes())
}
