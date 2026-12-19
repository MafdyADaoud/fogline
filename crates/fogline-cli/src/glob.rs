//! Repository-relative path glob matching (`**`, `*`, `?`) re-exported from `fogline-core`.

pub use fogline_core::gate::{glob_match, normalize_rel_path};

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn reexported_matcher_works() {
        assert!(glob_match("src/payments/**", "src/payments/v2/charge.rs"));
        assert!(!glob_match("src/payments/**", "src/auth/mod.rs"));
    }
}
