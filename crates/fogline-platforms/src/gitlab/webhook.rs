//! GitLab `X-Gitlab-Token` webhook secret verification.

use crate::http_common::constant_time_eq_secret;

/// Verify a GitLab `X-Gitlab-Token` header against `secret` in constant time.
///
/// Returns `false` if `secret` or `header_token` is empty, or if the values do not match.
#[must_use]
pub fn verify_gitlab_webhook_token(secret: &str, header_token: &str) -> bool {
    constant_time_eq_secret(secret.as_bytes(), header_token.as_bytes())
}
