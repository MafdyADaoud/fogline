//! GitHub App login: app token signing and installation token requests.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use fogline_platforms::PlatformError;
use fogline_platforms::github::{GitHubAppConfig, GitHubAppCredentials, create_installation_token};
use fogline_platforms::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, TransportFuture,
};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaKeyPair, UnparsedPublicKey};
use serde_json::{Value, json};

const PKCS1: &str = include_str!("fixtures/app-key-pkcs1.b64");
const PKCS8: &str = include_str!("fixtures/app-key-pkcs8.b64");
const NOW: i64 = 1_800_000_000;
// GitHub's newer installation tokens are far longer than 40 characters and contain dots.
const TOKEN: &str = "ghs_12345_eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJpbnN0YWxsYXRpb24ifQ.c2lnbmF0dXJl";

fn pem(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}-----END {label}-----\n")
}

#[derive(Clone)]
struct GitHub {
    status: u16,
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

impl GitHub {
    fn answering(status: u16) -> Self {
        Self { status, requests: Arc::default() }
    }
}

impl HttpTransport for GitHub {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        self.requests.lock().expect("lock").push(req);
        let body = if self.status == 201 {
            json!({ "token": TOKEN, "expires_at": "2027-01-15T09:00:00Z" })
        } else {
            json!({ "message": "Not Found" })
        };
        let status = self.status;
        Box::pin(
            async move { Ok(HttpResponse { status, headers: Vec::new(), body: body.to_string() }) },
        )
    }
}

fn decode_json(part: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("json")
}

#[tokio::test]
async fn app_token_is_signed_and_installation_token_is_scoped_to_one_repository() {
    for key in [pem("RSA PRIVATE KEY", PKCS1), pem("PRIVATE KEY", PKCS8)] {
        let github = GitHub::answering(201);
        let app = GitHubAppCredentials::from_pem("Iv23liTest", &key).expect("key");
        let base = "https://api.github.example/";
        let token =
            create_installation_token(&github, base, &app, 77, 4242, NOW).await.expect("token");
        assert_eq!(token.token, TOKEN);
        assert_eq!(token.expires_at, "2027-01-15T09:00:00Z");

        let requests = github.requests.lock().expect("lock").clone();
        assert_eq!(requests.len(), 1);
        let req = &requests[0];
        assert_eq!(req.method, HttpMethod::Post);
        assert_eq!(req.url, "https://api.github.example/app/installations/77/access_tokens");
        let body: Value = serde_json::from_str(req.body.as_deref().expect("body")).expect("json");
        assert_eq!(
            body,
            json!({
                "repository_ids": [4242],
                "permissions": {
                    "contents": "read",
                    "pull_requests": "write",
                    "checks": "write",
                    "metadata": "read"
                }
            })
        );

        let (_, auth) = req.headers.iter().find(|(k, _)| k == "Authorization").expect("auth");
        let jwt = auth.strip_prefix("Bearer ").expect("bearer");
        let (signed, signature) = jwt.rsplit_once('.').expect("signature");
        let (header, claims) = signed.split_once('.').expect("claims");
        assert_eq!(decode_json(header), json!({ "alg": "RS256", "typ": "JWT" }));
        assert_eq!(
            decode_json(claims),
            json!({ "iat": NOW - 60, "exp": NOW + 540, "iss": "Iv23liTest" })
        );

        let der = STANDARD.decode(PKCS1.replace('\n', "")).expect("fixture");
        let public = RsaKeyPair::from_der(&der).expect("fixture key").public().as_ref().to_vec();
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public)
            .verify(signed.as_bytes(), &URL_SAFE_NO_PAD.decode(signature).expect("base64url"))
            .expect("signature verifies with the app's public key");
    }
}

#[tokio::test]
async fn refused_login_reports_the_status() {
    let app =
        GitHubAppCredentials::from_pem("Iv23liTest", &pem("RSA PRIVATE KEY", PKCS1)).expect("key");
    let refused = create_installation_token(
        &GitHub::answering(404),
        "https://api.github.example",
        &app,
        77,
        4242,
        NOW,
    )
    .await;
    assert!(matches!(refused, Err(PlatformError::HttpStatus { status: 404, .. })));
}

#[test]
fn broken_keys_are_rejected_without_echoing_them() {
    let good = pem("RSA PRIVATE KEY", PKCS1);
    let cut_off = &good[..good.len() / 2];
    for bad in [
        "",
        "not a key",
        cut_off,
        &pem("RSA PRIVATE KEY", "!!secret!!\n"),
        &pem("PRIVATE KEY", PKCS1),
    ] {
        let err = GitHubAppCredentials::from_pem("Iv23liTest", bad).expect_err("rejected");
        assert!(matches!(err, PlatformError::AppPrivateKey(_)), "{err}");
        assert!(!err.to_string().contains("secret!"), "{err}");
    }
}

#[tokio::test]
async fn debug_output_never_contains_secrets() {
    let app =
        GitHubAppCredentials::from_pem("Iv23liTest", &pem("PRIVATE KEY", PKCS8)).expect("key");
    assert_eq!(format!("{app:?}"), r#"GitHubAppCredentials { client_id: "Iv23liTest", .. }"#);
    let github = GitHub::answering(201);
    let token = create_installation_token(&github, "https://api.github.example", &app, 1, 2, NOW)
        .await
        .expect("token");
    assert!(!format!("{token:?}").contains("ghs_"));
    assert!(!format!("{:?}", GitHubAppConfig::new(token.token)).contains("ghs_"));
}
