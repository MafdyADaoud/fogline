//! Shared HTTP, URL, diff, and constant-time comparison helpers for platform adapters.

use std::fmt::Write as _;

use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;
use url::{Origin, Url};

use crate::PlatformError;
use crate::transport::HttpResponse;

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of pages fetched during paginated REST API walks.
pub(crate) const MAX_PAGES: u32 = 100;

/// Maximum lines per side allowed by the pure-Rust LCS unified diff fallback.
const MAX_DIFF_LINES: usize = 2_000;

/// Strip trailing `/` characters from a base URL string.
pub(crate) fn trim_slash(s: &str) -> &str {
    s.trim_end_matches('/')
}

/// Return an error when an HTTP response status is outside `200..300`.
pub(crate) fn ensure_success(resp: &HttpResponse) -> Result<(), PlatformError> {
    if (200..300).contains(&resp.status) {
        return Ok(());
    }
    let snippet: String = resp.body.chars().take(512).collect();
    Err(PlatformError::HttpStatus { status: resp.status, body: snippet })
}

/// Deserialize a JSON response body into `T`.
pub(crate) fn parse_json<T: for<'de> Deserialize<'de>>(
    resp: &HttpResponse,
) -> Result<T, PlatformError> {
    serde_json::from_str(&resp.body).map_err(|e| PlatformError::Serialization(e.to_string()))
}

/// Parse the origin (`scheme`, `host`, `port`) of `raw`.
pub(crate) fn url_origin(raw: &str) -> Result<Origin, PlatformError> {
    Url::parse(raw).map(|u| u.origin()).map_err(|e| PlatformError::Transport(e.to_string()))
}

/// Ensure a pagination URL stays on `origin` so credentials are never leaked cross-origin.
pub(crate) fn verify_same_origin(origin: &Origin, next_url: &str) -> Result<(), PlatformError> {
    if url_origin(next_url)? != *origin {
        return Err(PlatformError::Transport(format!(
            "pagination link `{next_url}` leaves the API origin"
        )));
    }
    Ok(())
}

/// Extract the `rel="next"` target URL from an HTTP `Link` header.
pub(crate) fn parse_next_link(header: Option<&str>) -> Option<String> {
    let raw = header?;
    for part in raw.split(',') {
        let mut segments = part.split(';').map(str::trim);
        let url_part = segments.next()?;
        let is_next = segments.any(|s| s == "rel=\"next\"" || s == "rel='next'");
        if is_next && let Some(inner) = url_part.strip_prefix('<').and_then(|s| s.strip_suffix('>'))
        {
            return Some(inner.to_string());
        }
    }
    None
}

/// Validate a repository-relative file path, rejecting absolute paths and `..` segments.
pub(crate) fn validate_rel_path(path: &str) -> Result<String, PlatformError> {
    if path.is_empty() || path.contains('\0') || path.contains('\\') || path.starts_with('/') {
        return Err(PlatformError::InvalidPath(path.to_string()));
    }
    let trimmed = path.strip_prefix("./").unwrap_or(path);
    if trimmed.is_empty() {
        return Err(PlatformError::InvalidPath(path.to_string()));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PlatformError::InvalidPath(path.to_string()));
        }
    }
    Ok(trimmed.to_string())
}

/// Validate a multi-segment project/group path (such as GitLab's `group/subgroup/repo`).
pub(crate) fn validate_project_path(path: &str) -> Result<String, PlatformError> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(PlatformError::InvalidRepoRef(path.to_string()));
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() < 2 || segments.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return Err(PlatformError::InvalidRepoRef(path.to_string()));
    }
    Ok(trimmed.to_string())
}

/// Percent-encode a string for use as a single RFC 3986 URL path segment (e.g. `a/b` -> `a%2Fb`).
pub(crate) fn encode_path_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// Decode a base64-encoded UTF-8 file payload (ignoring embedded ASCII whitespace).
pub(crate) fn decode_base64_utf8(encoded: &str) -> Result<String, PlatformError> {
    let compact: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .map_err(|e| PlatformError::Serialization(format!("invalid base64 content: {e}")))?;
    String::from_utf8(bytes)
        .map_err(|e| PlatformError::Serialization(format!("non-UTF-8 file content: {e}")))
}

/// Constant-time comparison for webhook secrets and shared tokens without leaking length.
///
/// Always returns `false` if either slice is empty.
pub(crate) fn constant_time_eq_secret(expected: &[u8], provided: &[u8]) -> bool {
    const DOMAIN_KEY: &[u8] = b"fogline-platforms-webhook-token-eq-v1";
    if expected.is_empty() || provided.is_empty() {
        return false;
    }
    let Ok(mut expected_mac) = HmacSha256::new_from_slice(DOMAIN_KEY) else {
        return false;
    };
    expected_mac.update(expected);
    let expected_tag = expected_mac.finalize().into_bytes();

    let Ok(mut provided_mac) = HmacSha256::new_from_slice(DOMAIN_KEY) else {
        return false;
    };
    provided_mac.update(provided);
    provided_mac.verify_slice(&expected_tag).is_ok()
}

/// Check whether an existing comment/note is owned by a bot account and starts with `marker`.
pub(crate) fn is_bot_marked_comment(is_bot_owner: bool, body: &str, marker: &str) -> bool {
    !marker.is_empty() && is_bot_owner && body.trim_start().starts_with(marker)
}

/// Trim a unified diff down to hunks only (starting at the first `@@`, no trailing newline).
pub(crate) fn extract_hunks_patch(diff: &str) -> Option<String> {
    let start = diff
        .find("\n@@")
        .map(|i| i + 1)
        .or_else(|| if diff.starts_with("@@") { Some(0) } else { None })?;
    Some(diff[start..].trim_end_matches('\n').to_string())
}

/// Count added and deleted lines inside a hunk-only unified diff patch.
pub(crate) fn count_patch_lines(patch: &str) -> (u64, u64) {
    let mut additions = 0_u64;
    let mut deletions = 0_u64;
    for line in patch.lines() {
        if line.starts_with("@@") || line.starts_with("+++") || line.starts_with("---") {
            continue;
        }
        if line.starts_with('+') {
            additions += 1;
        } else if line.starts_with('-') {
            deletions += 1;
        }
    }
    (additions, deletions)
}

/// Build a compact hunk-only unified diff and `(additions, deletions)` counts from old/new blobs.
///
/// Returns `(None, 0, 0)` when both sides are equal, absent, or exceed [`MAX_DIFF_LINES`].
pub(crate) fn unified_diff_from_blobs(
    old_text: Option<&str>,
    new_text: Option<&str>,
) -> (Option<String>, u64, u64) {
    let old_lines: Vec<&str> = old_text.map_or_else(Vec::new, |s| s.lines().collect());
    let new_lines: Vec<&str> = new_text.map_or_else(Vec::new, |s| s.lines().collect());
    if old_lines == new_lines || (old_lines.is_empty() && new_lines.is_empty()) {
        return (None, 0, 0);
    }
    if old_lines.len() > MAX_DIFF_LINES || new_lines.len() > MAX_DIFF_LINES {
        return (None, 0, 0);
    }

    if old_lines.is_empty() {
        let mut out = format!("@@ -0,0 +1,{} @@", new_lines.len());
        for line in &new_lines {
            out.push('\n');
            out.push('+');
            out.push_str(line);
        }
        return (Some(out), new_lines.len() as u64, 0);
    }
    if new_lines.is_empty() {
        let old_range =
            if old_lines.len() == 1 { "1".to_string() } else { format!("1,{}", old_lines.len()) };
        let mut out = format!("@@ -{old_range} +0,0 @@");
        for line in &old_lines {
            out.push('\n');
            out.push('-');
            out.push_str(line);
        }
        return (Some(out), 0, old_lines.len() as u64);
    }

    let ops = lcs_diff_ops(&old_lines, &new_lines);
    let additions = ops.iter().filter(|op| matches!(op, DiffOp::Add(_))).count() as u64;
    let deletions = ops.iter().filter(|op| matches!(op, DiffOp::Del(_))).count() as u64;
    if additions == 0 && deletions == 0 {
        return (None, 0, 0);
    }
    let patch = format_unified_hunks(&ops);
    (Some(patch), additions, deletions)
}

enum DiffOp<'a> {
    Eq(&'a str),
    Del(&'a str),
    Add(&'a str),
}

fn lcs_diff_ops<'a>(old_lines: &[&'a str], new_lines: &[&'a str]) -> Vec<DiffOp<'a>> {
    let m = old_lines.len();
    let n = new_lines.len();
    let width = n + 1;
    let mut dp = vec![0_u32; (m + 1) * width];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let idx = i * width + j;
            dp[idx] = if old_lines[i] == new_lines[j] {
                dp[(i + 1) * width + (j + 1)] + 1
            } else {
                dp[(i + 1) * width + j].max(dp[i * width + (j + 1)])
            };
        }
    }

    let mut ops = Vec::with_capacity(m + n);
    let (mut i, mut j) = (0, 0);
    while i < m && j < n {
        if old_lines[i] == new_lines[j] {
            ops.push(DiffOp::Eq(old_lines[i]));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * width + j] >= dp[i * width + (j + 1)] {
            ops.push(DiffOp::Del(old_lines[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Add(new_lines[j]));
            j += 1;
        }
    }
    while i < m {
        ops.push(DiffOp::Del(old_lines[i]));
        i += 1;
    }
    while j < n {
        ops.push(DiffOp::Add(new_lines[j]));
        j += 1;
    }
    ops
}

fn format_unified_hunks(ops: &[DiffOp<'_>]) -> String {
    const CONTEXT: usize = 3;
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(i, op)| (!matches!(op, DiffOp::Eq(_))).then_some(i))
        .collect();
    let mut windows: Vec<(usize, usize)> = Vec::new();
    for idx in changed {
        let start = idx.saturating_sub(CONTEXT);
        let end = (idx + CONTEXT + 1).min(ops.len());
        if let Some(last) = windows.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            windows.push((start, end));
        }
    }

    let mut out = String::new();
    for (w_idx, (start, end)) in windows.into_iter().enumerate() {
        if w_idx > 0 {
            out.push('\n');
        }
        let old_before = ops[..start].iter().filter(|op| !matches!(op, DiffOp::Add(_))).count();
        let new_before = ops[..start].iter().filter(|op| !matches!(op, DiffOp::Del(_))).count();
        let old_count = ops[start..end].iter().filter(|op| !matches!(op, DiffOp::Add(_))).count();
        let new_count = ops[start..end].iter().filter(|op| !matches!(op, DiffOp::Del(_))).count();
        let old_start = if old_count == 0 { old_before } else { old_before + 1 };
        let new_start = if new_count == 0 { new_before } else { new_before + 1 };
        let _ = write!(out, "@@ -{old_start},{old_count} +{new_start},{new_count} @@");
        for op in &ops[start..end] {
            out.push('\n');
            match op {
                DiffOp::Eq(line) => {
                    out.push(' ');
                    out.push_str(line);
                }
                DiffOp::Del(line) => {
                    out.push('-');
                    out.push_str(line);
                }
                DiffOp::Add(line) => {
                    out.push('+');
                    out.push_str(line);
                }
            }
        }
    }
    out
}
