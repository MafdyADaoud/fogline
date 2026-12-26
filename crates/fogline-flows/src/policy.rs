//! Reading a repository's `.fogline.yml`.

use fogline_core::{
    PolicyError, PolicyLayer, PolicySource, Preset, ResolvedPolicy, resolve_policy,
};
use fogline_platforms::{CodePlatform, PullRequest, RepoRef};
use thiserror::Error;

use crate::error::{FlowError, ResultExt as _};

/// Name of the policy file at the root of a repository.
pub const POLICY_FILE: &str = ".fogline.yml";

/// Reasons a policy file can't be used.
#[derive(Debug, Error)]
pub enum PolicyFileError {
    /// The file is not YAML, or a value has the wrong type.
    #[error("invalid policy YAML")]
    Yaml(#[source] serde_yaml_ng::Error),
    /// The file doesn't say which version of the format it uses.
    #[error("missing required `version: 1`")]
    MissingVersion,
    /// A value is out of range or the version is not supported.
    #[error(transparent)]
    Invalid(#[from] PolicyError),
}

/// Parse the text of a policy file and resolve it on top of its preset.
///
/// # Errors
///
/// Returns an error if the text is not a valid policy.
pub fn parse_policy_file(raw: &str) -> Result<(PolicyLayer, ResolvedPolicy), PolicyFileError> {
    let layer: PolicyLayer = serde_yaml_ng::from_str(raw).map_err(PolicyFileError::Yaml)?;
    if layer.version.is_none() {
        return Err(PolicyFileError::MissingVersion);
    }
    let preset = layer.preset.unwrap_or(Preset::Balanced);
    let resolved = resolve_policy(preset, &[(PolicySource::Repo, layer.clone())], None)?;
    Ok((layer, resolved))
}

/// Read the policy that applies to `pr` through the platform's API, without a checkout.
///
/// The file comes from the target branch, never from the pull request, which could otherwise
/// switch off the gate that judges it. A repository without the file gets [`Preset::Balanced`].
///
/// # Errors
///
/// Returns an error if the platform can't be reached or the file is not a valid policy. Callers
/// must not fall back to a default policy then: that could be weaker than the one intended.
pub async fn fetch_target_policy<P: CodePlatform>(
    platform: &P,
    repo: &RepoRef,
    pr: &PullRequest,
) -> Result<ResolvedPolicy, FlowError> {
    let context = || format!("failed to read `{POLICY_FILE}` from `{}`", pr.base_ref);
    let raw =
        platform.get_file_content(repo, &pr.base_sha, POLICY_FILE).await.with_context(context)?;
    match raw {
        Some(raw) => Ok(parse_policy_file(&raw).with_context(context)?.1),
        None => resolve_policy(Preset::Balanced, &[], None)
            .map_err(PolicyFileError::from)
            .with_context(context),
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use fogline_platforms::github::{GitHubAppAdapter, GitHubAppConfig};
    use fogline_platforms::transport::{HttpRequest, HttpResponse, HttpTransport, TransportFuture};
    use fogline_platforms::{PlatformUser, PrState};
    use serde_json::json;

    use super::*;

    /// Serves one policy file on the target branch and a looser one on the pull request.
    struct GitHub {
        status: u16,
        target: &'static str,
    }

    impl HttpTransport for GitHub {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            let text = match req.url.as_str() {
                "https://api.github.com/repos/acme/app/contents/.fogline.yml?ref=base-sha" => {
                    self.target
                }
                _ => "version: 1\nbriefing:\n  min_changed_lines: 9999\n",
            };
            let body = json!({ "encoding": "base64", "content": STANDARD.encode(text) });
            let status = self.status;
            Box::pin(async move {
                Ok(HttpResponse { status, headers: Vec::new(), body: body.to_string() })
            })
        }
    }

    async fn fetch(status: u16, target: &'static str) -> Result<ResolvedPolicy, FlowError> {
        let platform = GitHubAppAdapter::with_transport(
            GitHubAppConfig::new("token"),
            GitHub { status, target },
        );
        let pr = PullRequest {
            number: 1,
            title: String::new(),
            body: String::new(),
            state: PrState::Open,
            author: PlatformUser { login: "alice".into(), id: "1".into(), email: None },
            base_ref: "main".into(),
            head_ref: "feat".into(),
            base_sha: "base-sha".into(),
            head_sha: "head-sha".into(),
            html_url: String::new(),
            draft: false,
            additions: 1,
            deletions: 0,
            changed_files: 1,
        };
        let repo = RepoRef::new("acme", "app").expect("repo");
        fetch_target_policy(&platform, &repo, &pr).await
    }

    #[tokio::test]
    async fn policy_comes_from_the_target_branch() {
        let resolved =
            fetch(200, "version: 1\nbriefing:\n  min_changed_lines: 7\n").await.expect("policy");
        assert_eq!(resolved.policy.briefing.min_changed_lines, 7);
    }

    #[tokio::test]
    async fn missing_file_means_the_balanced_preset() {
        let resolved = fetch(404, "").await.expect("default");
        assert_eq!(resolved.policy.preset, Preset::Balanced);
    }

    #[tokio::test]
    async fn unreadable_or_broken_policy_is_an_error_not_a_default() {
        let refused = fetch(403, "version: 1\n").await.expect_err("refused");
        assert_eq!(refused.to_string(), "failed to read `.fogline.yml` from `main`");
        for broken in ["gates: [", "preset: regulated\n", "version: 2\n"] {
            fetch(200, broken).await.expect_err(broken);
        }
    }
}
