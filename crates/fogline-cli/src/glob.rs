//! Pure-Rust path glob matching (`**`, `*`, `?`) for policy `paths` and `critical_paths`.

/// Normalize a repository-relative path to forward slashes without leading `./`.
#[must_use]
pub fn normalize_rel_path(path: &str) -> String {
    let slash = path.replace('\\', "/");
    slash.strip_prefix("./").unwrap_or(&slash).trim_matches('/').to_string()
}

/// Match `path` against a glob `pattern` supporting `*`, `?`, and `**` directory wildcards.
#[must_use]
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let norm_pat = normalize_rel_path(pattern);
    let norm_path = normalize_rel_path(path);
    if norm_pat == "**" {
        return true;
    }
    let pattern_parts: Vec<&str> =
        if norm_pat.is_empty() { vec![] } else { norm_pat.split('/').collect() };
    let target_parts: Vec<&str> =
        if norm_path.is_empty() { vec![] } else { norm_path.split('/').collect() };
    match_segments(&pattern_parts, &target_parts)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        if match_segments(&pat[1..], path) {
            return true;
        }
        if !path.is_empty() {
            return match_segments(pat, &path[1..]);
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    segment_match(pat[0], path[0]) && match_segments(&pat[1..], &path[1..])
}

fn segment_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            if p[i - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if p[i - 1] == '?' || p[i - 1] == t[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[p.len()][t.len()]
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn matches_double_star_and_single_wildcards() {
        assert!(glob_match("**", "crates/fogline-core/src/lib.rs"));
        assert!(glob_match("src/payments/**", "src/payments/mod.rs"));
        assert!(glob_match("src/payments/**", "src/payments/v2/charge.rs"));
        assert!(!glob_match("src/payments/**", "src/auth/mod.rs"));
        assert!(glob_match("crates/*/src/*.rs", "crates/fogline-core/src/score.rs"));
        assert!(!glob_match("crates/*/src/*.rs", "crates/fogline-core/src/policy/types.rs"));
        assert!(glob_match("./src/auth/**", ".\\src\\auth\\mod.rs"));
    }
}
