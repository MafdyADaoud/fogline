//! Self-contained loopback HTTP server rendering the account-free self-check question page and
//! immediate private grading result (`P2-04`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use fogline_core::Policy;
use fogline_flows::selfcheck::service::{
    LoadedSelfCheckPrompt, SelfCheckError, SubmittedSelfCheckResult, load_question_page_data,
    submit_self_check_answers,
};
use fogline_flows::selfcheck::token::LinkSigningKey;
use fogline_llm::{LlmCache, LlmProvider, LlmService};
use fogline_store::{OrgEncryptionKey, SqliteStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 128 * 1024;
/// How long a client may take to send one complete request.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Shared state served by the local loopback self-check server.
pub struct SelfCheckServerState<L, C> {
    /// Local `SQLite` persistence store.
    pub store: SqliteStore,
    /// Configured LLM service for grading submitted answers.
    pub llm: LlmService<L, C>,
    /// Active resolved policy.
    pub policy: Policy,
    /// HMAC signing key for verifying one-time link tokens.
    pub signing_key: LinkSigningKey,
    /// AES-256-GCM key protecting stored answers and feedback at rest.
    pub enc_key: OrgEncryptionKey,
    /// When `true`, the server stops cleanly after one submission completes.
    pub shutdown_on_complete: bool,
}

/// Serve self-check requests on `listener` until `shutdown` triggers (or after a completed
/// submission when `state.shutdown_on_complete` is `true`).
///
/// # Errors
///
/// Returns an error if accepting connections fails fatally.
pub async fn serve_self_check<L, C>(
    listener: TcpListener,
    state: Arc<SelfCheckServerState<L, C>>,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<()>
where
    L: LlmProvider + Send + Sync + 'static,
    C: LlmCache + Send + Sync + 'static,
{
    // Each connection runs in its own task with a read deadline, so an idle socket (browsers
    // open speculative preconnects) can't stall the page the developer is waiting for.
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();
    loop {
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            Some(()) = done_rx.recv() => {
                if state.shutdown_on_complete {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (mut stream, _) = accepted?;
                let state = Arc::clone(&state);
                let done_tx = done_tx.clone();
                tokio::spawn(async move {
                    if handle_connection(&mut stream, &state).await {
                        let _ = done_tx.send(());
                    }
                });
            }
        }
    }
}

async fn handle_connection<L, C>(stream: &mut TcpStream, state: &SelfCheckServerState<L, C>) -> bool
where
    L: LlmProvider,
    C: LlmCache,
{
    let Ok(Ok(req)) = timeout(REQUEST_READ_TIMEOUT, read_http_request(stream)).await else {
        let html = render_message_page("en", "Bad Request", "Could not read HTTP request.");
        let _ = write_html_response(stream, 400, "Bad Request", &html).await;
        return false;
    };

    let Some(req) = req else {
        let html = render_message_page(
            "en",
            "Request Too Large",
            "The submitted request exceeded the allowed size limit.",
        );
        let _ = write_html_response(stream, 413, "Payload Too Large", &html).await;
        return false;
    };

    let now_secs = current_unix_secs();
    let (path, query) = req.target.split_once('?').unwrap_or((req.target.as_str(), ""));
    match (req.method.as_str(), path) {
        ("GET", "/self-check") => {
            let params = parse_query(query);
            let token = params.get("token").map_or("", String::as_str);
            match load_question_page_data(
                &state.store,
                &state.signing_key,
                &state.policy,
                token,
                now_secs,
            )
            .await
            {
                Ok(prompt) => {
                    let html = render_question_page(&prompt, token, now_secs);
                    let _ = write_html_response(stream, 200, "OK", &html).await;
                }
                Err(err) => {
                    write_self_check_error(stream, &state.policy.selfcheck.language, &err).await;
                }
            }
            false
        }
        ("POST", "/self-check") => {
            let form = parse_query(&req.body);
            let token = form.get("token").map_or("", String::as_str);
            let started_at =
                form.get("started_at").and_then(|s| s.parse::<i64>().ok()).unwrap_or(now_secs);
            let seconds_spent =
                u32::try_from(now_secs.saturating_sub(started_at).max(0)).unwrap_or(u32::MAX);
            let answers = collect_ordered_answers(&form);

            match submit_self_check_answers(
                &state.store,
                &state.llm,
                &state.policy,
                &state.signing_key,
                &state.enc_key,
                token,
                &answers,
                seconds_spent,
                now_secs,
            )
            .await
            {
                Ok(result) => {
                    let html = render_result_page(&result);
                    let _ = write_html_response(stream, 200, "OK", &html).await;
                    true
                }
                Err(err) => {
                    write_self_check_error(stream, &state.policy.selfcheck.language, &err).await;
                    false
                }
            }
        }
        _ => {
            let html = render_message_page("en", "Not Found", "Unknown self-check endpoint.");
            let _ = write_html_response(stream, 404, "Not Found", &html).await;
            false
        }
    }
}

async fn write_self_check_error(stream: &mut TcpStream, lang: &str, err: &SelfCheckError) {
    let (status, reason, title) = match err {
        SelfCheckError::InvalidToken => (403, "Forbidden", "Invalid Link"),
        SelfCheckError::ExpiredToken | SelfCheckError::LinkUsedOrExpired => {
            (410, "Gone", "Link Expired or Already Used")
        }
        SelfCheckError::InvalidSubmission(_) => (400, "Bad Request", "Check Your Answers"),
        SelfCheckError::Internal(_) => (500, "Internal Server Error", "Grading Unavailable"),
    };
    let html = render_message_page(lang, title, &err.to_string());
    let _ = write_html_response(stream, status, reason, &html).await;
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    body: String,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<ParsedHttpRequest>, ()> {
    let mut buf = Vec::with_capacity(2048);
    let header_end = loop {
        let mut chunk = [0_u8; 1024];
        let n = stream.read(&mut chunk).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Ok(None);
        }
    };

    let header_text = std::str::from_utf8(&buf[..header_end]).map_err(|_| ())?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().ok_or(())?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(())?.to_string();
    let target = parts.next().ok_or(())?.to_string();

    let mut content_len = 0_usize;
    for line in lines {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = val.trim().parse::<usize>().map_err(|_| ())?;
        }
    }
    if content_len > MAX_BODY_BYTES {
        return Ok(None);
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let mut chunk = [0_u8; 2048];
        let n = stream.read(&mut chunk).await.map_err(|_| ())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() - body_start > MAX_BODY_BYTES {
            return Ok(None);
        }
    }
    let body_end = (body_start + content_len).min(buf.len());
    let body = String::from_utf8_lossy(&buf[body_start..body_end]).into_owned();
    Ok(Some(ParsedHttpRequest { method, target, body }))
}

async fn write_html_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    html: &str,
) -> std::io::Result<()> {
    let bytes = html.as_bytes();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store, max-age=0\r\n\
         Pragma: no-cache\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'\r\n\
         Connection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}

fn parse_query(raw: &str) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(raw.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn collect_ordered_answers(form: &BTreeMap<String, String>) -> Vec<String> {
    let mut indexed = Vec::new();
    for (k, v) in form {
        if let Some(idx_str) = k.strip_prefix("answer_")
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            indexed.push((idx, v.clone()));
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, v)| v).collect()
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn is_rtl(lang: &str) -> bool {
    lang.trim().to_ascii_lowercase().starts_with("ar")
}

/// Escape untrusted or LLM-generated text before embedding into HTML.
#[must_use]
pub fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn page_shell(lang: &str, title: &str, body_html: &str) -> String {
    let dir = if is_rtl(lang) { "rtl" } else { "ltr" };
    let esc_lang = escape_html(lang);
    let esc_title = escape_html(title);
    format!(
        "<!DOCTYPE html>\n\
         <html lang=\"{esc_lang}\" dir=\"{dir}\">\n\
         <head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <title>{esc_title} · Fogline</title>\n\
         <style>body{{font-family:system-ui,sans-serif;max-width:720px;margin:2rem auto;padding:0 1rem;color:#111;background:#fafafa;line-height:1.5}}\
         .card{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:1.25rem;margin:1rem 0}}\
         .privacy{{background:#eff6ff;border-color:#bfdbfe;font-size:.92rem}}\
         textarea{{width:100%;min-height:96px;padding:.6rem;border:1px solid #cbd5e1;border-radius:6px;font:inherit;box-sizing:border-box}}\
         button{{background:#0f172a;color:#fff;border:0;border-radius:6px;padding:.65rem 1.2rem;font:inherit;cursor:pointer}}\
         .score{{font-size:1.3rem;font-weight:700}}.muted{{color:#475569;font-size:.9rem}}</style></head>\n\
         <body>{body_html}</body></html>\n"
    )
}

fn render_question_page(prompt: &LoadedSelfCheckPrompt, token: &str, started_at: i64) -> String {
    let mut body = String::new();
    let _ = writeln!(body, "<h1>Fogline Self-Check</h1>");
    let _ = writeln!(
        body,
        "<p class=\"muted\">Reference: {} · {} module(s){}</p>",
        escape_html(&prompt.pr_or_session_ref),
        prompt.module_count,
        prompt.time_box_seconds.map_or_else(String::new, |s| format!(" · Suggested time: {s}s"))
    );
    let _ = writeln!(
        body,
        "<div class=\"card privacy\"><strong>Private by default:</strong> No Fogline account is \
         required. Your answers are encrypted at rest and never shown to anyone else. This \
         one-time link stops working as soon as you submit.</div>"
    );
    let _ = writeln!(body, "<form method=\"post\" action=\"/self-check\">");
    let _ =
        writeln!(body, "<input type=\"hidden\" name=\"token\" value=\"{}\">", escape_html(token));
    let _ = writeln!(body, "<input type=\"hidden\" name=\"started_at\" value=\"{started_at}\">");
    for (idx, q) in prompt.questions.iter().enumerate() {
        let num = idx + 1;
        let _ = writeln!(
            body,
            "<div class=\"card\"><label for=\"answer_{idx}\"><strong>Question {num}</strong></label>\
             <p>{}</p><textarea id=\"answer_{idx}\" name=\"answer_{idx}\" required></textarea></div>",
            escape_html(q)
        );
    }
    let _ = writeln!(body, "<button type=\"submit\">Submit private answers</button></form>");
    page_shell(&prompt.language, "Self-Check", &body)
}

fn render_result_page(result: &SubmittedSelfCheckResult) -> String {
    let mut body = String::new();
    let _ = writeln!(body, "<h1>Private Self-Check Result</h1>");
    let _ = writeln!(
        body,
        "<div class=\"card\"><div class=\"score\">Grade: {:.0}%</div>\
         <p class=\"muted\">Your answers are encrypted at rest and never shown to anyone else. \
         This one-time link is now burned.</p></div>",
        result.grade * 100.0
    );
    if !result.updated_scores.is_empty() {
        let _ = writeln!(body, "<div class=\"card\"><h2>Updated module scores</h2><ul>");
        for (module, sc) in &result.updated_scores {
            let _ = writeln!(body, "<li><code>{}</code>: {sc:.2}</li>", escape_html(module));
        }
        let _ = writeln!(body, "</ul></div>");
    }
    for (idx, q) in result.questions.iter().enumerate() {
        let num = idx + 1;
        let _ = writeln!(
            body,
            "<div class=\"card\"><h3>Question {num} ({:.0}%)</h3><p>{}</p><p>{}</p>",
            q.grade * 100.0,
            escape_html(&q.prompt),
            escape_html(&q.feedback)
        );
        if !q.missing_points.is_empty() {
            let _ = writeln!(body, "<p class=\"muted\">Points to revisit:</p><ul>");
            for pt in &q.missing_points {
                let _ = writeln!(body, "<li>{}</li>", escape_html(pt));
            }
            let _ = writeln!(body, "</ul>");
        }
        let _ = writeln!(body, "</div>");
    }
    page_shell(&result.language, "Private Result", &body)
}

fn render_message_page(lang: &str, heading: &str, message: &str) -> String {
    let body = format!(
        "<div class=\"card\"><h1>{}</h1><p>{}</p></div>",
        escape_html(heading),
        escape_html(message)
    );
    page_shell(lang, heading, &body)
}
