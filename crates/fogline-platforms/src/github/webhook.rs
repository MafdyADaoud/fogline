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
/// invalid hex, or fails constant-time HMAC-SHA256 verification, and always when `secret` is
/// empty.
pub fn verify_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    signature_header: &str,
) -> Result<(), PlatformError> {
    // An empty secret would make any payload signed with an empty key verify.
    if secret.is_empty() {
        return Err(PlatformError::WebhookSignature);
    }
    let hex_sig =
        signature_header.strip_prefix("sha256=").ok_or(PlatformError::WebhookSignature)?;
    let provided = hex::decode(hex_sig).map_err(|_| PlatformError::WebhookSignature)?;

    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| PlatformError::WebhookSignature)?;
    mac.update(payload);
    // `verify_slice` compares in constant time.
    mac.verify_slice(&provided).map_err(|_| PlatformError::WebhookSignature)
}
