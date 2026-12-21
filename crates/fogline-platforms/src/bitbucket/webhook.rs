//! Bitbucket `X-Hub-Signature` webhook HMAC-SHA256 verification.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::PlatformError;

type HmacSha256 = Hmac<Sha256>;

/// Verify a Bitbucket `X-Hub-Signature` header (`"sha256=<hex>"`) against `payload`.
///
/// Uses HMAC-SHA256 with branchless constant-time comparison.
///
/// # Errors
///
/// Returns [`PlatformError::WebhookSignature`] if `secret` is empty, the header is missing the
/// `sha256=` prefix, contains invalid hex, has the wrong digest length, or does not match.
pub fn verify_bitbucket_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    signature_header: &str,
) -> Result<(), PlatformError> {
    if secret.is_empty() {
        return Err(PlatformError::WebhookSignature);
    }
    let hex_sig =
        signature_header.strip_prefix("sha256=").ok_or(PlatformError::WebhookSignature)?;
    let provided = hex::decode(hex_sig).map_err(|_| PlatformError::WebhookSignature)?;

    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| PlatformError::WebhookSignature)?;
    mac.update(payload);
    let expected = mac.finalize().into_bytes();

    if provided.len() != expected.len() {
        return Err(PlatformError::WebhookSignature);
    }
    let mut diff = 0_u8;
    for (&a, &b) in expected.iter().zip(provided.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 { Ok(()) } else { Err(PlatformError::WebhookSignature) }
}
