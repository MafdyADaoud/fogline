//! Deterministic response caching keyed on `(feature, content hash, policy hash, model)`.

use std::collections::BTreeMap;
use std::sync::RwLock;

use sha2::{Digest, Sha256};

use crate::LlmFeature;

/// Compute lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Deterministic cache key per `docs/PLAN.md` (`feature`, `content_hash`, `policy_hash`, `model`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheKey(String);

impl CacheKey {
    /// Compute a collision-resistant SHA-256 cache key over all four components.
    #[must_use]
    pub fn compute(
        feature: LlmFeature,
        content_hash: &str,
        policy_hash: &str,
        model: &str,
    ) -> Self {
        let mut hasher = Sha256::new();
        for part in [feature.as_str(), content_hash, policy_hash, model] {
            let len = part.len() as u64;
            hasher.update(len.to_le_bytes());
            hasher.update(part.as_bytes());
        }
        Self(hex::encode(hasher.finalize()))
    }

    /// Borrow the underlying hex digest string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Cache storage interface for validated LLM JSON responses.
pub trait LlmCache: Send + Sync {
    /// Look up a cached JSON response by [`CacheKey`].
    fn get(&self, key: &CacheKey) -> Option<String>;

    /// Store a validated JSON response under [`CacheKey`].
    fn put(&self, key: CacheKey, value: String);
}

/// Thread-safe in-memory [`LlmCache`] backed by a `BTreeMap`.
#[derive(Debug, Default)]
pub struct InMemoryCache {
    entries: RwLock<BTreeMap<CacheKey, String>>,
}

impl InMemoryCache {
    /// Construct an empty [`InMemoryCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.read().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }

    /// Return `true` when the cache has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl LlmCache for InMemoryCache {
    fn get(&self, key: &CacheKey) -> Option<String> {
        self.entries.read().unwrap_or_else(std::sync::PoisonError::into_inner).get(key).cloned()
    }

    fn put(&self, key: CacheKey, value: String) {
        self.entries.write().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key, value);
    }
}
