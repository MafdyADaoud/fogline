//! Asking GitHub to send failed webhooks again.

use std::sync::{Arc, Mutex};

use fogline_platforms::PlatformError;
use fogline_platforms::github::{
    GitHubAppCredentials, RedeliveryOutcome, redeliver_failed_webhooks,
};
use fogline_platforms::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, TransportFuture,
};
use serde_json::{Value, json};

const PKCS1: &str = include_str!("fixtures/app-key-pkcs1.b64");
const BASE: &str = "https://api.github.example/";
const LIST: &str = "https://api.github.example/app/hook/deliveries";
const SINCE: &str = "2026-12-26T12:00:00Z";

/// Serves the pages in order and records what it was asked for.
#[derive(Clone)]
struct GitHub {
    pages: Vec<Value>,
    next_origin: &'static str,
    calls: Arc<Mutex<Vec<(HttpMethod, String)>>>,
}

impl GitHub {
    fn with_pages(pages: Vec<Value>) -> Self {
        Self { pages, next_origin: "https://api.github.example", calls: Arc::default() }
    }

    fn redelivered(&self) -> Vec<String> {
        let calls = self.calls.lock().expect("lock");
        calls.iter().filter(|c| c.0 == HttpMethod::Post).map(|c| c.1.clone()).collect()
    }
}

impl HttpTransport for GitHub {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        self.calls.lock().expect("lock").push((req.method, req.url.clone()));
        let mut headers = Vec::new();
        let (status, body) = if req.method == HttpMethod::Post {
            // GitHub refuses the delivery with ID 500.
            if req.url.contains("/500/") { (404, json!({})) } else { (202, json!({})) }
        } else {
            let page = req.url.split_once("cursor=").map_or(0, |(_, n)| n.parse().expect("page"));
            if page + 1 < self.pages.len() {
                let next = format!("{}/app/hook/deliveries?cursor={}", self.next_origin, page + 1);
                headers.push(("link".to_string(), format!("<{next}>; rel=\"next\"")));
            }
            (200, self.pages[page].clone())
        };
        Box::pin(async move { Ok(HttpResponse { status, headers, body: body.to_string() }) })
    }
}

fn delivery(id: u64, guid: &str, time: &str, status_code: u16) -> Value {
    json!({
        "id": id, "guid": guid, "delivered_at": format!("2026-12-26T{time}Z"),
        "redelivery": false, "duration": 0.27, "status": "x", "status_code": status_code,
        "event": "pull_request", "action": "opened", "installation_id": 1, "repository_id": 2,
    })
}

async fn run(github: &GitHub) -> Result<RedeliveryOutcome, PlatformError> {
    let key = format!("-----BEGIN {0}-----\n{PKCS1}-----END {0}-----\n", "RSA PRIVATE KEY");
    let app = GitHubAppCredentials::from_pem("Iv23liTest", &key).expect("key");
    redeliver_failed_webhooks(github, BASE, &app, SINCE, 3, 1_800_000_000).await
}

#[tokio::test]
async fn only_webhooks_that_never_arrived_are_sent_again() {
    let github = GitHub::with_pages(vec![
        json!([
            delivery(9, "recovered", "15:00:00", 202),
            delivery(8, "twice", "14:00:00", 500),
            delivery(7, "fine", "13:50:00", 200),
        ]),
        json!([
            delivery(6, "recovered", "13:40:00", 503),
            delivery(5, "twice", "13:30:00", 0),
            delivery(4, "at the limit", "12:00:00", 502),
        ]),
    ]);
    let outcome = run(&github).await.expect("outcome");
    assert_eq!(outcome, RedeliveryOutcome { requested: 2, refused: 0, given_up: 0 });
    let mut redelivered = github.redelivered();
    redelivered.sort();
    // The newest attempt stands for its webhook.
    assert_eq!(redelivered, [format!("{LIST}/4/attempts"), format!("{LIST}/8/attempts")]);
}

#[tokio::test]
async fn older_deliveries_are_neither_sent_nor_paged_through() {
    let github = GitHub::with_pages(vec![
        json!([delivery(2, "new", "12:00:01", 500), delivery(1, "old", "11:59:59", 500)]),
        json!([delivery(0, "older", "10:00:00", 500)]),
    ]);
    assert_eq!(run(&github).await.expect("outcome").requested, 1);
    assert_eq!(github.redelivered(), [format!("{LIST}/2/attempts")]);
    assert_eq!(github.calls.lock().expect("lock").len(), 2);
}

#[tokio::test]
async fn a_webhook_that_keeps_failing_is_given_up_and_a_refusal_stops_nothing() {
    let github = GitHub::with_pages(vec![json!([
        delivery(500, "a refused", "15:00:00", 500),
        delivery(13, "hopeless", "14:00:00", 400),
        delivery(12, "hopeless", "13:00:00", 400),
        delivery(11, "hopeless", "12:30:00", 400),
        delivery(10, "z fails", "12:20:00", 500),
    ])]);
    let outcome = run(&github).await.expect("outcome");
    assert_eq!(outcome, RedeliveryOutcome { requested: 1, refused: 1, given_up: 1 });
}

#[tokio::test]
async fn the_app_token_never_follows_a_link_to_another_host() {
    let mut github = GitHub::with_pages(vec![json!([]), json!([])]);
    github.next_origin = "https://elsewhere.example";
    assert!(run(&github).await.is_err());
    assert_eq!(github.calls.lock().expect("lock").len(), 1);
}
