//! Authenticated encryption at rest (AES-256-GCM) for sensitive `SQLite` columns such as
//! `self_checks.answers_encrypted` and `self_checks.feedback_encrypted`.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};

use crate::StoreError;

const ENVELOPE_VERSION: &str = "v1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HKDF_SALT: &[u8] = b"fogline-org-key-v1";
const HKDF_INFO: &[&[u8]] = &[b"self_checks.answers"];

struct KeyBytesLen;

impl KeyType for KeyBytesLen {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

/// 256-bit symmetric key protecting encrypted columns at rest (redacted in `Debug` output).
#[derive(Clone)]
pub struct OrgEncryptionKey([u8; KEY_LEN]);

impl fmt::Debug for OrgEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OrgEncryptionKey([REDACTED])")
    }
}

impl OrgEncryptionKey {
    /// Wrap raw 32-byte key material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Derive a domain-separated 256-bit encryption key from a non-empty secret string via
    /// HKDF-SHA256.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if `secret` is blank or key derivation fails.
    pub fn from_secret(secret: &str) -> Result<Self, StoreError> {
        if secret.trim().is_empty() {
            return Err(StoreError::Crypto("encryption secret cannot be empty".into()));
        }
        let salt = Salt::new(HKDF_SALT_ALG, HKDF_SALT);
        let prk = salt.extract(secret.as_bytes());
        let okm = prk
            .expand(HKDF_INFO, KeyBytesLen)
            .map_err(|_| StoreError::Crypto("HKDF expand failed".into()))?;
        let mut bytes = [0_u8; KEY_LEN];
        okm.fill(&mut bytes).map_err(|_| StoreError::Crypto("HKDF fill failed".into()))?;
        Ok(Self(bytes))
    }

    /// Generate a fresh random 256-bit key using the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if random generation fails.
    pub fn generate() -> Result<Self, StoreError> {
        let mut bytes = [0_u8; KEY_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| StoreError::Crypto("failed to draw random key bytes".into()))?;
        Ok(Self(bytes))
    }

    fn less_safe_key(&self) -> Result<LessSafeKey, StoreError> {
        let unbound = UnboundKey::new(&AES_256_GCM, &self.0)
            .map_err(|_| StoreError::Crypto("invalid AES-256-GCM key".into()))?;
        Ok(LessSafeKey::new(unbound))
    }
}

const HKDF_SALT_ALG: ring::hkdf::Algorithm = HKDF_SHA256;

/// Encrypt `plaintext` with AES-256-GCM bound to `aad`, returning a versioned envelope string
/// `"v1:<nonce_b64url>:<ciphertext_and_tag_b64url>"`.
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] if nonce generation or sealing fails.
pub fn encrypt_at_rest(
    key: &OrgEncryptionKey,
    aad: &str,
    plaintext: &str,
) -> Result<String, StoreError> {
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| StoreError::Crypto("failed to draw random nonce".into()))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let sealing_key = key.less_safe_key()?;
    let mut in_out = plaintext.as_bytes().to_vec();
    sealing_key
        .seal_in_place_append_tag(nonce, Aad::from(aad.as_bytes()), &mut in_out)
        .map_err(|_| StoreError::Crypto("AES-256-GCM seal failed".into()))?;
    Ok(format!(
        "{ENVELOPE_VERSION}:{}:{}",
        URL_SAFE_NO_PAD.encode(nonce_bytes),
        URL_SAFE_NO_PAD.encode(&in_out)
    ))
}

/// Decrypt an envelope produced by [`encrypt_at_rest`], verifying integrity and `aad`.
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] if the envelope format is invalid, authentication fails, or the
/// decrypted bytes are not valid UTF-8.
pub fn decrypt_at_rest(
    key: &OrgEncryptionKey,
    aad: &str,
    encoded: &str,
) -> Result<String, StoreError> {
    let mut parts = encoded.split(':');
    let (Some(version), Some(nonce_b64), Some(ct_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(StoreError::Crypto("malformed ciphertext envelope".into()));
    };
    if version != ENVELOPE_VERSION {
        return Err(StoreError::Crypto(format!("unsupported envelope version `{version}`")));
    }
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(nonce_b64)
        .map_err(|e| StoreError::Crypto(format!("invalid nonce base64: {e}")))?;
    let nonce_bytes: [u8; NONCE_LEN] =
        nonce_vec.try_into().map_err(|_| StoreError::Crypto("invalid nonce length".into()))?;
    let mut ciphertext = URL_SAFE_NO_PAD
        .decode(ct_b64)
        .map_err(|e| StoreError::Crypto(format!("invalid ciphertext base64: {e}")))?;

    let opening_key = key.less_safe_key()?;
    let plaintext = opening_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad.as_bytes()),
            &mut ciphertext,
        )
        .map_err(|_| StoreError::Crypto("decryption authentication failed".into()))?;
    String::from_utf8(plaintext.to_vec())
        .map_err(|e| StoreError::Crypto(format!("decrypted plaintext is not UTF-8: {e}")))
}
