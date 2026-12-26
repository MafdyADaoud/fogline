//! Recovery of GitHub App webhooks that never arrived. GitHub doesn't send them again by itself.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::GitHubAppCredentials;
use super::api::send_json_req;
use crate::PlatformError;
use crate::http_common::{
    MAX_PAGES, parse_json, parse_next_link, trim_slash, url_origin, verify_same_origin,
};
use crate::transport::{HttpMethod, HttpTransport};

/// What [`redeliver_failed_webhooks`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedeliveryOutcome {
    /// Webhooks GitHub agreed to send again.
    pub requested: u32,
    /// Webhooks GitHub refused to send again.
    pub refused: u32,
    /// Webhooks left alone because they already failed `max_attempts` times.
    pub given_up: u32,
}

/// Ask GitHub to send the app's failed webhooks again.
///
/// Looks at deliveries from `since` on, a UTC time such as `2026-12-26T18:00:00Z`; GitHub keeps
/// three days. A webhook is left alone once any of its deliveries succeeded, or after
/// `max_attempts` failed ones, so an event the server always refuses isn't sent forever.
///
/// GitHub sends the same `X-GitHub-Delivery` ID again, so receivers can recognise repeats.
///
/// # Errors
///
/// Returns [`PlatformError`] if the app token can't be signed or the deliveries can't be listed.
/// One refused redelivery is counted and doesn't stop the others.
pub async fn redeliver_failed_webhooks<T: HttpTransport>(
    transport: &T,
    api_base_url: &str,
    credentials: &GitHubAppCredentials,
    since: &str,
    max_attempts: u32,
    now_secs: i64,
) -> Result<RedeliveryOutcome, PlatformError> {
    let token = credentials.app_token(now_secs)?;
    let deliveries_url = format!("{}/app/hook/deliveries", trim_slash(api_base_url));
    let deliveries = recent_deliveries(transport, &deliveries_url, &token, since).await?;

    let mut by_webhook: BTreeMap<&str, Vec<&Delivery>> = BTreeMap::new();
    for delivery in &deliveries {
        by_webhook.entry(&delivery.guid).or_default().push(delivery);
    }

    let mut outcome = RedeliveryOutcome::default();
    for attempts in by_webhook.values() {
        if attempts.iter().any(|delivery| (200..300).contains(&delivery.status_code)) {
            continue;
        }
        if u32::try_from(attempts.len()).unwrap_or(u32::MAX) >= max_attempts {
            outcome.given_up += 1;
            continue;
        }
        let url = format!("{deliveries_url}/{}/attempts", attempts[0].id);
        match send_json_req(transport, HttpMethod::Post, &url, &token, None).await {
            Ok(_) => outcome.requested += 1,
            Err(_) => outcome.refused += 1,
        }
    }
    Ok(outcome)
}

#[derive(Deserialize)]
struct Delivery {
    id: u64,
    /// The same for every attempt to deliver one webhook.
    guid: String,
    delivered_at: String,
    status_code: u16,
}

/// Every delivery from `since` on. GitHub lists the newest first.
async fn recent_deliveries<T: HttpTransport>(
    transport: &T,
    url: &str,
    token: &str,
    since: &str,
) -> Result<Vec<Delivery>, PlatformError> {
    let origin = url_origin(url)?;
    let mut found = Vec::new();
    let mut next_url = Some(format!("{url}?per_page=100"));
    for _ in 0..MAX_PAGES {
        let Some(url) = next_url else { return Ok(found) };
        let resp = send_json_req(transport, HttpMethod::Get, &url, token, None).await?;
        for delivery in parse_json::<Vec<Delivery>>(&resp)? {
            // UTC times in this format sort like text.
            if delivery.delivered_at.as_str() < since {
                return Ok(found);
            }
            found.push(delivery);
        }
        next_url = parse_next_link(resp.header("link"));
        // The token goes with every page, so only follow links on the API's own origin.
        if let Some(next) = next_url.as_deref() {
            verify_same_origin(&origin, next)?;
        }
    }
    Err(PlatformError::Transport("pagination limit exceeded".to_string()))
}
