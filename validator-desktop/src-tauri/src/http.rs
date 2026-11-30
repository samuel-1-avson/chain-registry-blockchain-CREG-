//! Shared HTTP clients and bounded response reading (audit findings 10 and 18).
//!
//! Clients are built once per process instead of once per request. Loopback
//! reads never use a proxy and never follow redirects, so a local validator
//! probe cannot be bounced to another host.

use anyhow::{bail, Context, Result};
use futures_util::StreamExt;
use std::sync::OnceLock;
use std::time::Duration;

/// Largest JSON body the console decodes from any node, indexer or observer.
pub const MAX_JSON_BODY_BYTES: usize = 1024 * 1024;

fn build(timeout: Duration, loopback: bool) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none());
    if loopback {
        builder = builder.no_proxy();
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

/// Client for `127.0.0.1` validator APIs discovered through Docker.
pub fn loopback_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| build(Duration::from_secs(4), true))
}

/// Loopback client for long-lived streams: no total timeout (the SSE idle
/// watchdog bounds it instead), still no proxy and no redirects.
pub fn loopback_client_streaming() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// Client for the public R7 observer.
pub fn public_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| build(Duration::from_secs(5), false))
}

/// Client for operator-configured node and indexer endpoints.
pub fn configured_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| build(Duration::from_secs(10), false))
}

/// Read a response body, failing once it exceeds `cap` bytes.
pub async fn read_body_capped(resp: reqwest::Response, cap: usize) -> Result<Vec<u8>> {
    if resp.content_length().is_some_and(|len| len > cap as u64) {
        bail!("response body exceeds the {cap}-byte limit");
    }
    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("response body ended unexpectedly")?;
        if body.len() + chunk.len() > cap {
            bail!("response body exceeds the {cap}-byte limit");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Decode a bounded JSON body.
pub async fn json_capped<T: serde::de::DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
    let body = read_body_capped(resp, MAX_JSON_BODY_BYTES).await?;
    serde_json::from_slice(&body).context("invalid JSON response")
}

/// Short transport error text that never repeats the request URL or query.
pub fn describe_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        return "timed out".to_string();
    }
    if err.is_connect() {
        return "connection failed".to_string();
    }
    let text = err.to_string();
    match err.url() {
        Some(url) => text.replace(url.as_str(), "<endpoint>"),
        None => text,
    }
}

pub fn now_unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
