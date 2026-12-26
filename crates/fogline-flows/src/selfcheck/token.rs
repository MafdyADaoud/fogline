//! Signed HMAC-SHA256 one-time links for account-free self-checks (`P2-04`).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::FlowError;

const TOKEN_VERSION: u8 = 1;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 16;
const HKDF_SALT: &[u8] = b"fogline-org-key-v1";
const HKDF_INFO: &[&[u8]] = &[b"self_checks.link_token"];
const SIGNING_DOMAIN: &[u8] = b"fogline:selfcheck:link:v1:";

type HmacSha256 = Hmac<Sha256>;

struct KeyBytesLen;

impl KeyType for KeyBytesLen {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

/// 256-bit HMAC signing key for one-time self-check links (domain-separated from encryption key).
#[derive(Clone)]
pub struct LinkSigningKey([u8; KEY_LEN]);

impl fmt::Debug for LinkSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkSigningKey([REDACTED])")
    }
}

impl LinkSigningKey {
    /// Derive a domain-separated signing key from a non-empty secret string via HKDF-SHA256.
    ///
    /// # Errors
    ///
    /// Returns an error if `secret` is blank or HKDF derivation fails.
    pub fn from_secret(secret: &str) -> Result<Self, FlowError> {
        if secret.trim().is_empty() {
            return Err(FlowError::Crypto("self-check signing secret cannot be empty"));
        }
        let salt = Salt::new(HKDF_SHA256, HKDF_SALT);
        let prk = salt.extract(secret.as_bytes());
        let okm = prk
            .expand(HKDF_INFO, KeyBytesLen)
            .map_err(|_| FlowError::Crypto("HKDF expand failed"))?;
        let mut bytes = [0_u8; KEY_LEN];
        okm.fill(&mut bytes).map_err(|_| FlowError::Crypto("HKDF fill failed"))?;
        Ok(Self(bytes))
    }

    /// Generate a fresh random signing key from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns an error if random generation fails.
    pub fn generate() -> Result<Self, FlowError> {
        let mut bytes = [0_u8; KEY_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| FlowError::Crypto("failed to draw random signing key bytes"))?;
        Ok(Self(bytes))
    }
}

/// Errors produced when verifying a signed one-time link token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// Missing, malformed, wrong version, or invalid signature.
    Invalid,
    /// Valid signature, but the token has expired.
    Expired,
}

/// Verified token claims extracted after constant-time HMAC validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLinkToken {
    /// Target self-check session ID.
    pub self_check_id: String,
    /// SHA-256 hex digest of the link nonce, compared against `self_checks.token_nonce_hash`.
    pub nonce_hash: String,
    /// Expiry Unix timestamp (seconds).
    pub expires_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct TokenClaims {
    v: u8,
    cid: String,
    n: String,
    exp: i64,
}

/// Compute SHA-256 lowercase hex digest for a nonce or secret string.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)
}

/// Generate `n` random bytes encoded as lowercase hex.
///
/// # Errors
///
/// Returns an error if the OS CSPRNG fails.
pub fn random_hex<const N: usize>() -> Result<String, FlowError> {
    let mut bytes = [0_u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| FlowError::Crypto("failed to draw random bytes"))?;
    Ok(hex::encode(bytes))
}

/// Issue a signed one-time link token and the SHA-256 hash of its nonce to persist in `SQLite`.
///
/// Contains NO email, answers, or source code — only version, session ID, random nonce, and expiry.
///
/// # Errors
///
/// Returns an error if random generation, JSON encoding, or HMAC setup fails.
pub fn issue_one_time_token(
    key: &LinkSigningKey,
    self_check_id: &str,
    expires_at: i64,
) -> Result<(String, String), FlowError> {
    let nonce = random_hex::<NONCE_LEN>()?;
    let nonce_hash = sha256_hex(&nonce);
    let claims =
        TokenClaims { v: TOKEN_VERSION, cid: self_check_id.to_string(), n: nonce, exp: expires_at };
    let payload_json = serde_json::to_vec(&claims)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);

    let mut mac = HmacSha256::new_from_slice(&key.0)
        .map_err(|_| FlowError::Crypto("invalid HMAC signing key"))?;
    mac.update(SIGNING_DOMAIN);
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    Ok((format!("{payload_b64}.{sig_b64}"), nonce_hash))
}

/// Verify a signed one-time link token in constant time and check expiration.
///
/// # Errors
///
/// Returns [`TokenError::Invalid`] for malformed or tampered tokens, or [`TokenError::Expired`]
/// when `now_secs > exp`.
pub fn verify_one_time_token(
    key: &LinkSigningKey,
    token: &str,
    now_secs: i64,
) -> Result<VerifiedLinkToken, TokenError> {
    let (payload_b64, sig_b64) = token.split_once('.').ok_or(TokenError::Invalid)?;
    if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
        return Err(TokenError::Invalid);
    }
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).map_err(|_| TokenError::Invalid)?;
    let mut mac = HmacSha256::new_from_slice(&key.0).map_err(|_| TokenError::Invalid)?;
    mac.update(SIGNING_DOMAIN);
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&sig_bytes).map_err(|_| TokenError::Invalid)?;

    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).map_err(|_| TokenError::Invalid)?;
    let claims: TokenClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| TokenError::Invalid)?;
    if claims.v != TOKEN_VERSION || claims.cid.trim().is_empty() || claims.n.len() != NONCE_LEN * 2
    {
        return Err(TokenError::Invalid);
    }
    if now_secs > claims.exp {
        return Err(TokenError::Expired);
    }

    Ok(VerifiedLinkToken {
        self_check_id: claims.cid,
        nonce_hash: sha256_hex(&claims.n),
        expires_at: claims.exp,
    })
}

/// Build the full self-check link URL with the URL-encoded token query parameter.
#[must_use]
pub fn build_self_check_url(base_url: &str, token: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("token", token);
    format!("{trimmed}/self-check?{}", serializer.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_reject_tampering_wrong_key_and_expiry() {
        let key = LinkSigningKey::from_secret("shared-secret-value").expect("key");
        let other = LinkSigningKey::from_secret("other-secret-value").expect("other key");
        assert!(!format!("{key:?}").contains("shared-secret"));

        let (token, nonce_hash) = issue_one_time_token(&key, "sc_123", 1_500).expect("issue");
        assert_eq!(nonce_hash.len(), 64);

        let verified = verify_one_time_token(&key, &token, 1_500).expect("verify at boundary");
        assert_eq!(verified.self_check_id, "sc_123");
        assert_eq!(verified.nonce_hash, nonce_hash);
        assert_eq!(verified.expires_at, 1_500);

        // Expired by 1 second.
        assert_eq!(verify_one_time_token(&key, &token, 1_501), Err(TokenError::Expired));

        // Wrong key.
        assert_eq!(verify_one_time_token(&other, &token, 1_200), Err(TokenError::Invalid));

        // Tampered payload.
        let (p, s) = token.split_once('.').expect("dot");
        let mut fake_claims = URL_SAFE_NO_PAD.decode(p).expect("b64");
        fake_claims.push(b' ');
        let tampered_payload = format!("{}.{s}", URL_SAFE_NO_PAD.encode(fake_claims));
        assert_eq!(verify_one_time_token(&key, &tampered_payload, 1_200), Err(TokenError::Invalid));

        // Tampered signature.
        let flipped = if s.starts_with('A') { "B" } else { "A" };
        let tampered_sig = format!("{p}.{flipped}{}", &s[1..]);
        assert_eq!(verify_one_time_token(&key, &tampered_sig, 1_200), Err(TokenError::Invalid));

        // Malformed formats.
        for bad in ["", "no-dot", "a.b.c", ".sig", "payload."] {
            assert_eq!(verify_one_time_token(&key, bad, 1_200), Err(TokenError::Invalid));
        }

        let url = build_self_check_url("http://127.0.0.1:4321/", &token);
        assert!(url.starts_with("http://127.0.0.1:4321/self-check?token="));
    }
}
