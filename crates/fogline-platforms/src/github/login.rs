//! GitHub App login: a signed app token is exchanged for a short-lived installation token.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde::{Deserialize, Serialize};

use super::GitHubAppPermissions;
use super::api::send_json_req;
use crate::PlatformError;
use crate::http_common::{parse_json, trim_slash};
use crate::transport::{HttpMethod, HttpTransport, json_body};

/// GitHub recommends an issue time 60 seconds in the past, in case clocks differ.
const ISSUED_AT_SKEW_SECS: i64 = 60;

/// GitHub rejects app tokens that expire more than 10 minutes ahead. One minute less leaves room
/// for clock differences.
const APP_TOKEN_LIFETIME_SECS: i64 = 9 * 60;

/// Identity and private key of a GitHub App.
pub struct GitHubAppCredentials {
    client_id: String,
    key: RsaKeyPair,
}

/// Leaves the key out, so logging the credentials can't leak it.
impl fmt::Debug for GitHubAppCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubAppCredentials")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl GitHubAppCredentials {
    /// Read the private key downloaded from the app's GitHub settings page.
    ///
    /// `client_id` is the app's client ID; GitHub also accepts the older numeric app ID. Both
    /// `RSA PRIVATE KEY` (what GitHub gives out) and `PRIVATE KEY` (PKCS#8) files work.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::AppPrivateKey`] if `private_key_pem` is not a usable RSA key.
    pub fn from_pem(
        client_id: impl Into<String>,
        private_key_pem: &str,
    ) -> Result<Self, PlatformError> {
        let key = if let Some(der) = pem_body(private_key_pem, "RSA PRIVATE KEY")? {
            RsaKeyPair::from_der(&der)
        } else if let Some(der) = pem_body(private_key_pem, "PRIVATE KEY")? {
            RsaKeyPair::from_pkcs8(&der)
        } else {
            return Err(PlatformError::AppPrivateKey("no private key block found".to_string()));
        }
        .map_err(|e| PlatformError::AppPrivateKey(e.to_string()))?;
        Ok(Self { client_id: client_id.into(), key })
    }

    /// Sign the token that proves to GitHub that the caller is this app.
    pub(super) fn app_token(&self, now_secs: i64) -> Result<String, PlatformError> {
        let claims = json_body(&AppTokenClaims {
            iat: now_secs - ISSUED_AT_SKEW_SECS,
            exp: now_secs + APP_TOKEN_LIFETIME_SECS,
            iss: &self.client_id,
        })?;
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let mut signature = vec![0_u8; self.key.public().modulus_len()];
        self.key
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), signed.as_bytes(), &mut signature)
            .map_err(|_| PlatformError::AppPrivateKey("signing failed".to_string()))?;
        Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

/// Access token for one repository of one installation. GitHub expires it after an hour.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct InstallationToken {
    /// The secret to pass to [`GitHubAppConfig::new`](super::GitHubAppConfig::new).
    pub token: String,
    /// When GitHub stops accepting it (RFC 3339, UTC).
    pub expires_at: String,
}

/// Leaves the token out, so logging it can't leak it.
impl fmt::Debug for InstallationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallationToken")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Ask GitHub for an access token that works on a single repository.
///
/// The request always names the repository and the permissions in
/// [`GitHubAppPermissions::least_privilege`], so a token can't reach the installation's other
/// repositories, or do more than Fogline needs if the app is ever granted more.
///
/// # Errors
///
/// Returns [`PlatformError::HttpStatus`] if GitHub refuses, for example because the app was
/// uninstalled or can't see the repository, and [`PlatformError::AppPrivateKey`] if signing fails.
pub async fn create_installation_token<T: HttpTransport>(
    transport: &T,
    api_base_url: &str,
    credentials: &GitHubAppCredentials,
    installation_id: u64,
    repository_id: u64,
    now_secs: i64,
) -> Result<InstallationToken, PlatformError> {
    let app_token = credentials.app_token(now_secs)?;
    let url =
        format!("{}/app/installations/{installation_id}/access_tokens", trim_slash(api_base_url));
    let body = json_body(&TokenRequest {
        repository_ids: [repository_id],
        permissions: GitHubAppPermissions::least_privilege(),
    })?;
    let resp = send_json_req(transport, HttpMethod::Post, &url, &app_token, Some(body)).await?;
    parse_json(&resp)
}

#[derive(Serialize)]
struct AppTokenClaims<'a> {
    iat: i64,
    exp: i64,
    iss: &'a str,
}

#[derive(Serialize)]
struct TokenRequest {
    repository_ids: [u64; 1],
    permissions: GitHubAppPermissions,
}

/// Decode the `label` block of a PEM file, or return `None` when it has no such block.
fn pem_body(pem: &str, label: &str) -> Result<Option<Vec<u8>>, PlatformError> {
    let Some((_, rest)) = pem.split_once(&format!("-----BEGIN {label}-----")) else {
        return Ok(None);
    };
    let Some((body, _)) = rest.split_once(&format!("-----END {label}-----")) else {
        return Err(PlatformError::AppPrivateKey("the key file is cut off".to_string()));
    };
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(compact)
        .map(Some)
        .map_err(|_| PlatformError::AppPrivateKey("the key file is not valid base64".to_string()))
}
