//! GitHub `X-Hub-Signature-256` webhook HMAC-SHA256 verification.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::PlatformError;

type HmacSha256 = Hmac<Sha256>;

/// Verify a GitHub `X-Hub-Signature-256` header (`"sha256=<hex>"`) against `payload`.
///
/// # Errors
///
/// Returns [`PlatformError::WebhookSignature`] if the header is missing the `sha256=` prefix, has
/// invalid hex, or fails constant-time HMAC-SHA256 verification.
pub fn verify_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    signature_header: &str,
) -> Result<(), PlatformError> {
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
    for (&a, &b) in provided.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 { Ok(()) } else { Err(PlatformError::WebhookSignature) }
}
