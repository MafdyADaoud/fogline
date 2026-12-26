//! Checks the GitHub App login and policy reading against the real GitHub. Run it with:
//!
//! ```text
//! FOGLINE_TEST_APP_CLIENT_ID=… FOGLINE_TEST_APP_KEY_FILE=key.pem \
//! FOGLINE_TEST_APP_INSTALLATION=… FOGLINE_TEST_REPO=owner/name FOGLINE_TEST_REPO_ID=… \
//! FOGLINE_TEST_PR=… cargo test -p fogline-flows --test live_github_app -- --ignored
//! ```

use std::env;
use std::time::{SystemTime, UNIX_EPOCH};

use fogline_flows::policy::fetch_target_policy;
use fogline_platforms::github::{
    DEFAULT_API_BASE_URL, GitHubAppAdapter, GitHubAppConfig, GitHubAppCredentials,
    create_installation_token,
};
use fogline_platforms::transport::ReqwestTransport;
use fogline_platforms::{CodePlatform as _, PullRequestRef, RepoRef};

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

fn number(name: &str) -> u64 {
    var(name).parse().unwrap_or_else(|_| panic!("{name} must be a number"))
}

#[tokio::test]
#[ignore = "needs a GitHub App and network access"]
async fn app_gets_a_token_and_reads_the_policy() {
    let key = std::fs::read_to_string(var("FOGLINE_TEST_APP_KEY_FILE")).expect("key file");
    let app = GitHubAppCredentials::from_pem(var("FOGLINE_TEST_APP_CLIENT_ID"), &key).expect("key");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs();
    let token = create_installation_token(
        &ReqwestTransport::new().expect("transport"),
        DEFAULT_API_BASE_URL,
        &app,
        number("FOGLINE_TEST_APP_INSTALLATION"),
        number("FOGLINE_TEST_REPO_ID"),
        i64::try_from(now).expect("time"),
    )
    .await
    .expect("token");

    let github = GitHubAppAdapter::new(GitHubAppConfig::new(token.token)).expect("adapter");
    let repo = RepoRef::parse(&var("FOGLINE_TEST_REPO")).expect("repo");
    let pr_ref = PullRequestRef { repo: repo.clone(), number: number("FOGLINE_TEST_PR") };
    let pr = github.get_pull_request(&pr_ref).await.expect("pull request");
    let resolved = fetch_target_policy(&github, &repo, &pr).await.expect("policy");
    println!("preset {:?}, {} gate(s)", resolved.policy.preset, resolved.policy.gates.len());
}
