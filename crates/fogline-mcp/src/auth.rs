//! OAuth bearer JWT verification (`HS256`) and RFC 9728 protected-resource metadata for the
//! Streamable HTTP MCP transport (`P3-06`).

use std::collections::BTreeSet;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fogline_store::{MemberRole, ViewerContext};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::error::McpError;

type HmacSha256 = Hmac<Sha256>;

/// Default OAuth scope required to call read-only MCP endpoints.
pub const DEFAULT_REQUIRED_SCOPE: &str = "mcp:read";

/// Default OAuth scope required to invoke state-changing MCP write tools (`record_decision`,
/// `teach_back`).
pub const DEFAULT_WRITE_SCOPE: &str = "mcp:write";

/// Configuration for verifying OAuth bearer access tokens on Streamable HTTP.
#[derive(Clone)]
pub struct OAuthConfig {
    /// Expected authorization server issuer (`iss` claim and RFC 9728 `authorization_servers`).
    pub issuer: String,
    /// Expected token audience (`aud` claim).
    pub audience: String,
    /// Protected resource URL advertised in RFC 9728 metadata (for example `http://127.0.0.1:8787/mcp`).
    pub resource_url: String,
    /// Shared secret used to verify `HS256` JWT signatures (redacted in `Debug`).
    pub hs256_secret: String,
    /// Required OAuth scope string (defaults to [`DEFAULT_REQUIRED_SCOPE`]).
    pub required_scope: String,
}

impl fmt::Debug for OAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthConfig")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("resource_url", &self.resource_url)
            .field("hs256_secret", &"[REDACTED]")
            .field("required_scope", &self.required_scope)
            .finish()
    }
}

impl OAuthConfig {
    /// Validate that the OAuth configuration has a non-empty signing secret and required fields.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::Config`] if `hs256_secret` or `required_scope` is blank.
    pub fn validate(&self) -> Result<(), McpError> {
        if self.hs256_secret.trim().is_empty() {
            return Err(McpError::Config(
                "OAuth HS256 secret is required for Streamable HTTP mode".into(),
            ));
        }
        if self.required_scope.trim().is_empty() {
            return Err(McpError::Config("OAuth required_scope cannot be blank".into()));
        }
        Ok(())
    }
}

/// JWT `aud` claim accepting either a single string or an array of strings per RFC 7519.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JwtAudience {
    /// Single audience string.
    One(String),
    /// Multiple audience strings.
    Many(Vec<String>),
}

impl JwtAudience {
    /// Return `true` if `expected` matches this audience claim.
    #[must_use]
    pub fn matches(&self, expected: &str) -> bool {
        match self {
            Self::One(s) => s == expected,
            Self::Many(list) => list.iter().any(|s| s == expected),
        }
    }
}

/// Verified OAuth access token claims mapped to a [`ViewerContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClaims {
    /// Subject (`member_id`) of the authenticated caller.
    pub sub: String,
    /// Role name (`"member"`, `"lead"`, or `"admin"`).
    #[serde(default = "default_role")]
    pub role: String,
    /// Member IDs belonging to the caller's team (used for `lead` and `team` visibility levels).
    #[serde(default)]
    pub team: Vec<String>,
    /// Space-delimited OAuth scopes (RFC 6749).
    #[serde(default)]
    pub scope: String,
    /// Token issuer.
    #[serde(default)]
    pub iss: String,
    /// Token audience.
    pub aud: JwtAudience,
    /// Expiration timestamp in Unix seconds (UTC).
    pub exp: i64,
    /// Optional not-before timestamp in Unix seconds (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
}

fn default_role() -> String {
    "member".to_string()
}

impl OAuthClaims {
    /// Check whether the space-separated `scope` claim includes `required`.
    #[must_use]
    pub fn has_scope(&self, required: &str) -> bool {
        self.scope.split_whitespace().any(|s| s == required)
    }

    /// Derive the authenticated [`ViewerContext`] strictly from verified JWT claims.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Unauthorized`] if `sub` is blank or `role` is unrecognized.
    pub fn to_viewer_context(&self) -> Result<ViewerContext, AuthError> {
        let member_id = self.sub.trim();
        if member_id.is_empty() {
            return Err(AuthError::Unauthorized("token missing non-empty `sub` claim"));
        }
        let role = MemberRole::parse(self.role.trim())
            .ok_or(AuthError::Unauthorized("token contains invalid `role` claim"))?;
        let team_member_ids: BTreeSet<String> = self
            .team
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Ok(ViewerContext { member_id: member_id.to_string(), role, team_member_ids })
    }
}

/// Authentication/authorization failure mapped to HTTP `401` or `403`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// Missing, malformed, forged, expired, or wrong-issuer/audience token (`401 Unauthorized`).
    Unauthorized(&'static str),
    /// Valid token lacking the required OAuth scope (`403 Forbidden`).
    Forbidden(&'static str),
}

impl AuthError {
    /// Human-readable error message.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Unauthorized(m) | Self::Forbidden(m) => m,
        }
    }
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn compute_hs256(signing_input: &str, secret: &str) -> Result<Vec<u8>, McpError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| McpError::Auth("failed to initialize HMAC-SHA256".into()))?;
    mac.update(signing_input.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Sign an `HS256` JWT carrying `claims` with `secret` (useful for tests and local OAuth issuers).
///
/// # Errors
///
/// Returns [`McpError`] if JSON serialization or HMAC computation fails.
pub fn sign_hs256_jwt(claims: &OAuthClaims, secret: &str) -> Result<String, McpError> {
    if secret.trim().is_empty() {
        return Err(McpError::Auth("JWT signing secret cannot be empty".into()));
    }
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_json = serde_json::to_vec(claims)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = compute_hs256(&signing_input, secret)?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verify an OAuth `HS256` bearer JWT against `cfg` at Unix timestamp `now_secs`.
///
/// Signature validation uses constant-time HMAC-SHA256 comparison before checking `exp`, `nbf`,
/// `iss`, `aud`, `role`, and `scope`.
///
/// # Errors
///
/// Returns [`AuthError::Unauthorized`] for invalid/expired/mismatched tokens, or
/// [`AuthError::Forbidden`] when the token is valid but lacks `cfg.required_scope`.
pub fn verify_bearer_jwt(
    token: &str,
    cfg: &OAuthConfig,
    now_secs: i64,
) -> Result<(OAuthClaims, ViewerContext), AuthError> {
    let mut parts = token.trim().split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthError::Unauthorized("malformed JWT"));
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(AuthError::Unauthorized("malformed JWT segment"));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| AuthError::Unauthorized("bad JWT header"))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| AuthError::Unauthorized("bad JWT header"))?;
    if header.alg != "HS256" {
        return Err(AuthError::Unauthorized("unsupported JWT algorithm"));
    }

    let presented_sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AuthError::Unauthorized("bad JWT signature"))?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let expected_sig = compute_hs256(&signing_input, &cfg.hs256_secret)
        .map_err(|_| AuthError::Unauthorized("signature check unavailable"))?;
    if !ct_eq(&expected_sig, &presented_sig) {
        return Err(AuthError::Unauthorized("invalid JWT signature"));
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| AuthError::Unauthorized("bad JWT payload"))?;
    let claims: OAuthClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AuthError::Unauthorized("invalid JWT claims"))?;

    if claims.exp <= now_secs {
        return Err(AuthError::Unauthorized("JWT expired"));
    }
    if let Some(nbf) = claims.nbf
        && now_secs < nbf
    {
        return Err(AuthError::Unauthorized("JWT not yet valid"));
    }
    if !cfg.issuer.trim().is_empty() && claims.iss != cfg.issuer {
        return Err(AuthError::Unauthorized("JWT issuer mismatch"));
    }
    if !cfg.audience.trim().is_empty() && !claims.aud.matches(&cfg.audience) {
        return Err(AuthError::Unauthorized("JWT audience mismatch"));
    }

    let viewer = claims.to_viewer_context()?;
    if !claims.has_scope(&cfg.required_scope) {
        return Err(AuthError::Forbidden("insufficient OAuth scope"));
    }
    Ok((claims, viewer))
}

/// Build the RFC 9728 OAuth 2.0 Protected Resource Metadata document for
/// `GET /.well-known/oauth-protected-resource`.
#[must_use]
pub fn protected_resource_metadata(cfg: &OAuthConfig) -> Value {
    let auth_servers: Vec<&str> =
        if cfg.issuer.trim().is_empty() { Vec::new() } else { vec![cfg.issuer.as_str()] };
    let mut scopes = vec![cfg.required_scope.as_str()];
    if cfg.required_scope != DEFAULT_WRITE_SCOPE {
        scopes.push(DEFAULT_WRITE_SCOPE);
    }
    json!({
        "resource": cfg.resource_url,
        "authorization_servers": auth_servers,
        "scopes_supported": scopes,
        "bearer_methods_supported": ["header"],
    })
}
