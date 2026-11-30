//! SSE v2 client: incremental parser and connection state machine (audit
//! findings 14 and 15).
//!
//! The parser follows the WHATWG event-stream rules: lines end in CRLF, LF or
//! CR (also when the CR and LF arrive in different chunks), bytes are decoded
//! per complete line so a multibyte character split across chunks survives,
//! and the size bound applies to each event rather than to a whole buffered
//! burst.
//!
//! One [`SseManager`] owns at most one connection task. Start and stop run
//! under the same lock and bump a generation number; every status and event
//! carries its generation, and a task whose generation is no longer current
//! cannot publish, so a stopped connection never reports itself live.

use registry_view::SseEnvelopeV2;
use serde::Serialize;
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MAX_SSE_EVENT_BYTES: usize = 256 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A connection that delivers no bytes (not even a heartbeat comment) for this
/// long is treated as stalled and reconnected.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_BACKOFF_MS: u64 = 30_000;
const DEDUP_WINDOW: usize = 1024;

// ─── Parser ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// The stream's last event ID when this event was dispatched.
    pub id: Option<String>,
    pub event: String,
    pub data: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct FeedResult {
    pub events: Vec<SseEvent>,
    /// At least one complete line (event field or comment heartbeat) arrived.
    pub activity: bool,
    pub retry_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventTooLarge;

pub struct SseParser {
    max_event_bytes: usize,
    line: Vec<u8>,
    skip_lf: bool,
    at_stream_start: bool,
    data: String,
    event_type: String,
    event_bytes: usize,
    last_event_id: Option<String>,
}

impl SseParser {
    pub fn new(max_event_bytes: usize) -> Self {
        Self {
            max_event_bytes,
            line: Vec::new(),
            skip_lf: false,
            at_stream_start: true,
            data: String::new(),
            event_type: String::new(),
            event_bytes: 0,
            last_event_id: None,
        }
    }

    /// Continue after a reconnect with the server-provided last event ID.
    pub fn with_last_event_id(mut self, id: Option<String>) -> Self {
        self.last_event_id = id;
        self
    }

    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Result<FeedResult, EventTooLarge> {
        let mut out = FeedResult::default();
        for &byte in chunk {
            if self.skip_lf {
                self.skip_lf = false;
                if byte == b'\n' {
                    continue;
                }
            }
            match byte {
                b'\n' | b'\r' => {
                    self.skip_lf = byte == b'\r';
                    let line = std::mem::take(&mut self.line);
                    self.process_line(&line, &mut out)?;
                }
                _ => {
                    self.line.push(byte);
                    if self.event_bytes + self.line.len() > self.max_event_bytes {
                        return Err(EventTooLarge);
                    }
                }
            }
        }
        Ok(out)
    }

    fn process_line(&mut self, raw: &[u8], out: &mut FeedResult) -> Result<(), EventTooLarge> {
        out.activity = true;
        let mut text = String::from_utf8_lossy(raw).into_owned();
        if self.at_stream_start {
            self.at_stream_start = false;
            if let Some(stripped) = text.strip_prefix('\u{feff}') {
                text = stripped.to_string();
            }
        }
        if text.is_empty() {
            self.dispatch(out);
            return Ok(());
        }
        if text.starts_with(':') {
            return Ok(()); // comment / heartbeat
        }
        let (field, value) = match text.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (text.as_str(), ""),
        };
        match field {
            "event" => self.event_type = value.to_string(),
            "data" => {
                self.event_bytes += value.len() + 1;
                if self.event_bytes > self.max_event_bytes {
                    return Err(EventTooLarge);
                }
                self.data.push_str(value);
                self.data.push('\n');
            }
            "id" if !value.contains('\0') => {
                self.last_event_id = (!value.is_empty()).then(|| value.to_string());
            }
            "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                out.retry_ms = value.parse().ok();
            }
            _ => {}
        }
        Ok(())
    }

    fn dispatch(&mut self, out: &mut FeedResult) {
        let event_type = std::mem::take(&mut self.event_type);
        self.event_bytes = 0;
        if self.data.is_empty() {
            return;
        }
        let mut data = std::mem::take(&mut self.data);
        data.pop(); // trailing newline
        out.events.push(SseEvent {
            id: self.last_event_id.clone(),
            event: if event_type.is_empty() {
                "message".to_string()
            } else {
                event_type
            },
            data,
        });
    }
}

// ─── Replay deduplication ──────────────────────────────────────────────────

pub struct RecentIds {
    order: VecDeque<String>,
    set: HashSet<String>,
    cap: usize,
}

impl RecentIds {
    pub fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
            cap: cap.max(1),
        }
    }

    /// Returns `false` when `id` was already seen.
    pub fn insert(&mut self, id: &str) -> bool {
        if self.set.contains(id) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        self.order.push_back(id.to_string());
        self.set.insert(id.to_string());
        true
    }
}

// ─── Connection state machine ──────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SseState {
    Idle,
    Connecting,
    /// HTTP 200 with `text/event-stream`, waiting for the first event or heartbeat.
    Connected,
    Live,
    Retrying,
    /// Will not retry (wrong content type, client error); Connect starts over.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SseStatus {
    pub state: SseState,
    pub endpoint: Option<String>,
    pub generation: u64,
    pub attempt: u32,
    pub retry_in_ms: Option<u64>,
    pub message: Option<String>,
    pub last_event_id: Option<String>,
    pub events_received: u64,
    pub duplicates_dropped: u64,
}

impl SseStatus {
    fn idle(generation: u64) -> Self {
        Self {
            state: SseState::Idle,
            endpoint: None,
            generation,
            attempt: 0,
            retry_in_ms: None,
            message: None,
            last_event_id: None,
            events_received: 0,
            duplicates_dropped: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SseEventPayload {
    pub endpoint: String,
    pub generation: u64,
    /// Deduplication key: the SSE event ID, or the envelope ID.
    pub key: String,
    pub envelope: SseEnvelopeV2,
}

/// Where status and events go (the Tauri window, or a test recorder).
pub trait SseSink: Send + Sync + 'static {
    fn status(&self, status: &SseStatus);
    fn event(&self, event: &SseEventPayload);
}

struct Inner {
    generation: u64,
    task: Option<tokio::task::JoinHandle<()>>,
    status: SseStatus,
}

#[derive(Clone)]
pub struct SseManager {
    inner: Arc<Mutex<Inner>>,
}

impl Default for SseManager {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                generation: 0,
                task: None,
                status: SseStatus::idle(0),
            })),
        }
    }
}

impl SseManager {
    pub fn status(&self) -> SseStatus {
        self.inner
            .lock()
            .map(|g| g.status.clone())
            .unwrap_or_else(|_| SseStatus::idle(0))
    }

    /// Replace any existing connection with one to `endpoint`.
    pub fn start(&self, sink: Arc<dyn SseSink>, endpoint: String) -> SseStatus {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(task) = guard.task.take() {
            task.abort();
        }
        guard.generation += 1;
        let generation = guard.generation;
        guard.status = SseStatus {
            state: SseState::Connecting,
            endpoint: Some(endpoint.clone()),
            ..SseStatus::idle(generation)
        };
        let status = guard.status.clone();
        sink.status(&status);
        let inner = Arc::clone(&self.inner);
        guard.task = Some(tokio::spawn(run_connection(
            inner, sink, endpoint, generation,
        )));
        status
    }

    /// Stop the connection and publish `idle`.
    pub fn stop(&self, sink: &dyn SseSink) -> SseStatus {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(task) = guard.task.take() {
            task.abort();
        }
        guard.generation += 1;
        guard.status = SseStatus::idle(guard.generation);
        let status = guard.status.clone();
        sink.status(&status);
        status
    }
}

/// Apply `update` and publish, but only while `generation` is current.
fn publish(
    inner: &Mutex<Inner>,
    sink: &dyn SseSink,
    generation: u64,
    update: impl FnOnce(&mut SseStatus),
) -> bool {
    let Ok(mut guard) = inner.lock() else {
        return false;
    };
    if guard.generation != generation {
        return false;
    }
    update(&mut guard.status);
    sink.status(&guard.status);
    true
}

fn is_current(inner: &Mutex<Inner>, generation: u64) -> bool {
    inner.lock().is_ok_and(|g| g.generation == generation)
}

enum Attempt {
    Retry(String),
    Fatal(String),
}

fn sse_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

async fn run_connection(
    inner: Arc<Mutex<Inner>>,
    sink: Arc<dyn SseSink>,
    endpoint: String,
    generation: u64,
) {
    use futures_util::StreamExt;
    let mut last_event_id: Option<String> = None;
    let mut seen = RecentIds::new(DEDUP_WINDOW);
    let mut attempt: u32 = 0;
    let mut server_retry_ms: Option<u64> = None;
    let loopback = reqwest::Url::parse(&endpoint)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h == "127.0.0.1" || h == "localhost" || h == "[::1]")
        })
        .unwrap_or(false);

    loop {
        if !publish(&inner, sink.as_ref(), generation, |s| {
            s.state = SseState::Connecting;
            s.attempt = attempt;
            s.retry_in_ms = None;
        }) {
            return;
        }
        let client = if loopback {
            crate::http::loopback_client_streaming()
        } else {
            sse_client()
        };
        let mut req = client
            .get(&endpoint)
            .header(reqwest::header::ACCEPT, "text/event-stream");
        if let Some(id) = &last_event_id {
            req = req.header("Last-Event-ID", id);
        }
        let outcome = match tokio::time::timeout(CONNECT_TIMEOUT, req.send()).await {
            Err(_) => Attempt::Retry("connection timed out".to_string()),
            Ok(Err(err)) => Attempt::Retry(crate::http::describe_error(&err)),
            Ok(Ok(resp)) => {
                let status = resp.status();
                let content_type = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if status.is_success() && !content_type.starts_with("text/event-stream") {
                    Attempt::Fatal(format!(
                        "endpoint answered with '{}' instead of text/event-stream",
                        if content_type.is_empty() {
                            "no content type"
                        } else {
                            &content_type
                        }
                    ))
                } else if status.is_client_error()
                    && status != reqwest::StatusCode::REQUEST_TIMEOUT
                    && status != reqwest::StatusCode::TOO_MANY_REQUESTS
                {
                    Attempt::Fatal(format!("HTTP {status}"))
                } else if !status.is_success() {
                    Attempt::Retry(format!("HTTP {status}"))
                } else {
                    if !publish(&inner, sink.as_ref(), generation, |s| {
                        s.state = SseState::Connected;
                        s.message = None;
                    }) {
                        return;
                    }
                    let mut parser = SseParser::new(MAX_SSE_EVENT_BYTES)
                        .with_last_event_id(last_event_id.clone());
                    let mut stream = resp.bytes_stream();
                    let mut live = false;
                    let reason = loop {
                        let next = match tokio::time::timeout(IDLE_TIMEOUT, stream.next()).await {
                            Err(_) => {
                                break format!(
                                    "no data or heartbeat for {}s",
                                    IDLE_TIMEOUT.as_secs()
                                )
                            }
                            Ok(None) => break "stream ended".to_string(),
                            Ok(Some(Err(err))) => break crate::http::describe_error(&err),
                            Ok(Some(Ok(bytes))) => bytes,
                        };
                        let fed = match parser.feed(&next) {
                            Ok(fed) => fed,
                            Err(EventTooLarge) => {
                                break format!("an event exceeded {MAX_SSE_EVENT_BYTES} bytes")
                            }
                        };
                        if let Some(ms) = fed.retry_ms {
                            server_retry_ms = Some(ms);
                        }
                        if fed.activity && !live {
                            live = true;
                            attempt = 0;
                            if !publish(&inner, sink.as_ref(), generation, |s| {
                                s.state = SseState::Live;
                                s.attempt = 0;
                            }) {
                                return;
                            }
                        }
                        for event in fed.events {
                            let Ok(envelope) = serde_json::from_str::<SseEnvelopeV2>(&event.data)
                            else {
                                continue;
                            };
                            let key = event.id.clone().unwrap_or_else(|| envelope.id.clone());
                            if !seen.insert(&key) {
                                publish(&inner, sink.as_ref(), generation, |s| {
                                    s.duplicates_dropped += 1;
                                });
                                continue;
                            }
                            if !is_current(&inner, generation) {
                                return;
                            }
                            sink.event(&SseEventPayload {
                                endpoint: endpoint.clone(),
                                generation,
                                key: key.clone(),
                                envelope,
                            });
                            publish(&inner, sink.as_ref(), generation, |s| {
                                s.events_received += 1;
                                s.last_event_id = Some(key.clone());
                            });
                        }
                        last_event_id = parser.last_event_id().map(str::to_string);
                    };
                    Attempt::Retry(reason)
                }
            }
        };

        match outcome {
            Attempt::Fatal(message) => {
                publish(&inner, sink.as_ref(), generation, |s| {
                    s.state = SseState::Failed;
                    s.message = Some(message);
                    s.retry_in_ms = None;
                });
                return;
            }
            Attempt::Retry(message) => {
                attempt = attempt.saturating_add(1);
                let backoff = server_retry_ms
                    .unwrap_or_else(|| 1000u64.saturating_mul(1 << attempt.min(5)))
                    .min(MAX_BACKOFF_MS);
                if !publish(&inner, sink.as_ref(), generation, |s| {
                    s.state = SseState::Retrying;
                    s.attempt = attempt;
                    s.retry_in_ms = Some(backoff);
                    s.message = Some(message);
                }) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(backoff)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn envelope(id: &str) -> String {
        format!(
            "{{\"id\":\"{id}\",\"kind\":\"package_quarantined\",\"height\":12,\"tx_index\":0,\"canonical\":\"npm:caf\u{e9}@1.0.0\",\"data\":{{}}}}"
        )
    }

    #[test]
    fn parser_handles_split_crlf_multibyte_and_comments() {
        let stream = format!(
            ": heartbeat\r\nid: 12.0\r\nevent: package_quarantined\r\ndata: {}\r\n\r\n",
            envelope("12.0")
        );
        let bytes = stream.as_bytes();
        // Split inside the multibyte 'é' and between every CR and LF.
        let mut parser = SseParser::new(MAX_SSE_EVENT_BYTES);
        let mut events = Vec::new();
        let mut activity = false;
        for chunk in bytes.chunks(1) {
            let fed = parser.feed(chunk).unwrap();
            activity |= fed.activity;
            events.extend(fed.events);
        }
        assert!(activity);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id.as_deref(), Some("12.0"));
        assert_eq!(events[0].event, "package_quarantined");
        assert!(
            events[0].data.contains("caf\u{e9}"),
            "multibyte character survives the split"
        );
    }

    #[test]
    fn parser_supports_cr_only_lines_multiline_data_and_retry() {
        let mut parser = SseParser::new(1024);
        let fed = parser.feed(b"retry: 2500\rdata: a\rdata:b\r\r").unwrap();
        assert_eq!(fed.retry_ms, Some(2500));
        assert_eq!(fed.events.len(), 1);
        assert_eq!(fed.events[0].data, "a\nb");
        assert_eq!(fed.events[0].event, "message");
    }

    #[test]
    fn size_limit_applies_per_event_not_per_burst() {
        // Many short events in one chunk exceed the limit in total, but not
        // individually, and must all be delivered.
        let mut burst = String::new();
        for i in 0..200 {
            burst.push_str(&format!("id: {i}\ndata: {}\n\n", "x".repeat(50)));
        }
        let mut parser = SseParser::new(1024);
        assert!(burst.len() > 1024);
        assert_eq!(parser.feed(burst.as_bytes()).unwrap().events.len(), 200);

        // A single oversized event is rejected.
        let mut parser = SseParser::new(1024);
        let big = format!("data: {}\n", "y".repeat(2048));
        assert_eq!(parser.feed(big.as_bytes()), Err(EventTooLarge));
    }

    #[test]
    fn recent_ids_drop_replays_within_the_window() {
        let mut ids = RecentIds::new(2);
        assert!(ids.insert("1"));
        assert!(!ids.insert("1"));
        assert!(ids.insert("2"));
        assert!(ids.insert("3"));
        assert!(ids.insert("1"), "evicted ids may be seen again");
    }

    #[derive(Default)]
    struct Recorder {
        statuses: Mutex<Vec<SseStatus>>,
        events: Mutex<Vec<SseEventPayload>>,
    }

    impl SseSink for Recorder {
        fn status(&self, status: &SseStatus) {
            self.statuses.lock().unwrap().push(status.clone());
        }
        fn event(&self, event: &SseEventPayload) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    /// Loopback SSE server: sends `body` in two halves, then holds the
    /// connection open (or closes it when `close` is set).
    async fn fixture(body: String, content_type: &'static str, close: bool) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncache-control: no-cache\r\n\r\n"
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let bytes = body.as_bytes();
                    let mid = bytes.len() / 2;
                    let _ = socket.write_all(&bytes[..mid]).await;
                    let _ = socket.flush().await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = socket.write_all(&bytes[mid..]).await;
                    let _ = socket.flush().await;
                    if !close {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                });
            }
        });
        format!("http://{addr}/v1/index/events")
    }

    async fn wait_for(rec: &Recorder, pred: impl Fn(&Recorder) -> bool) {
        for _ in 0..100 {
            if pred(rec) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "condition not reached; statuses: {:?}",
            rec.statuses.lock().unwrap()
        );
    }

    fn last_state(rec: &Recorder) -> Option<SseState> {
        rec.statuses.lock().unwrap().last().map(|s| s.state)
    }

    #[tokio::test]
    async fn disconnect_resets_to_idle_and_reconnect_works() {
        let body = format!("id: 1\ndata: {}\n\n", envelope("1"));
        let url = fixture(body, "text/event-stream", false).await;
        let manager = SseManager::default();
        let rec = Arc::new(Recorder::default());

        let first = manager.start(rec.clone(), url.clone());
        wait_for(&rec, |r| r.events.lock().unwrap().len() == 1).await;
        assert_eq!(last_state(&rec), Some(SseState::Live));

        let stopped = manager.stop(rec.as_ref());
        assert_eq!(stopped.state, SseState::Idle);
        assert!(stopped.generation > first.generation);
        assert_eq!(manager.status().state, SseState::Idle);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            last_state(&rec),
            Some(SseState::Idle),
            "the old task cannot publish"
        );

        let second = manager.start(rec.clone(), url);
        assert!(second.generation > stopped.generation);
        wait_for(&rec, |r| r.events.lock().unwrap().len() == 2).await;
        let events = rec.events.lock().unwrap();
        assert_eq!(events[1].generation, second.generation);
    }

    #[tokio::test]
    async fn replayed_events_after_reconnect_are_dropped() {
        // The server closes after each response and replays the same events.
        let body = format!(
            "retry: 100\nid: 7\ndata: {}\n\nid: 8\ndata: {}\n\n",
            envelope("7"),
            envelope("8")
        );
        let url = fixture(body, "text/event-stream", true).await;
        let manager = SseManager::default();
        let rec = Arc::new(Recorder::default());
        manager.start(rec.clone(), url);
        wait_for(&rec, |r| {
            r.statuses
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.duplicates_dropped >= 2)
        })
        .await;
        assert_eq!(rec.events.lock().unwrap().len(), 2);
        manager.stop(rec.as_ref());
    }

    #[tokio::test]
    async fn wrong_content_type_is_a_terminal_failure() {
        let url = fixture("{}".to_string(), "application/json", true).await;
        let manager = SseManager::default();
        let rec = Arc::new(Recorder::default());
        manager.start(rec.clone(), url);
        wait_for(&rec, |r| last_state(r) == Some(SseState::Failed)).await;
        let statuses = rec.statuses.lock().unwrap();
        assert!(!statuses.iter().any(|s| s.state == SseState::Live));
        assert!(statuses
            .last()
            .unwrap()
            .message
            .as_ref()
            .unwrap()
            .contains("application/json"));
    }

    #[tokio::test]
    async fn changing_endpoint_replaces_the_connection() {
        let a = fixture(
            format!("id: a1\ndata: {}\n\n", envelope("a1")),
            "text/event-stream",
            false,
        )
        .await;
        let b = fixture(
            format!("id: b1\ndata: {}\n\n", envelope("b1")),
            "text/event-stream",
            false,
        )
        .await;
        let manager = SseManager::default();
        let rec = Arc::new(Recorder::default());
        manager.start(rec.clone(), a.clone());
        wait_for(&rec, |r| r.events.lock().unwrap().len() == 1).await;
        let second = manager.start(rec.clone(), b.clone());
        wait_for(&rec, |r| r.events.lock().unwrap().len() == 2).await;
        let events = rec.events.lock().unwrap();
        assert_eq!(events[0].endpoint, a);
        assert_eq!(events[1].endpoint, b);
        assert_eq!(events[1].generation, second.generation);
        assert_eq!(manager.status().endpoint.as_deref(), Some(b.as_str()));
    }
}
