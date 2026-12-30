//! Host-side network sinkhole (P3-03, SBX-10/SBX-20).
//!
//! When the sandbox shares a loopback-only network namespace, the sinkhole
//! answers DNS, accepts TCP on the common egress ports, records the first
//! 16 KiB, extracts TLS SNI / HTTP Host, and never forwards a packet. The
//! caller turns observations into canonical network events and canary leaks.

use super::canary::CanaryProfile;
use super::firecracker::{
    inspect_sinkhole_egress, parse_dns_query_name, parse_tls_client_hello_sni,
};
use super::schema::RawKernelEvent;
use anyhow::{Context, Result};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::Poll;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::OwnedMutexGuard;

/// Ports we can usefully observe without an in-netns nftables redirect. The
/// corpus and normal package traffic use these; arbitrary ports are recorded
/// only when the package reaches the shared loopback namespace directly.
pub const SINKHOLE_TCP_PORTS: &[u16] = &[80, 443, 8080, 8443, 3000, 5000, 9000];
const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const DNS_PORT: u16 = 53;

/// Held while a sinkhole exists. Every run uses the same loopback ports and
/// shares the namespace with its guest, so a second one could not start, or
/// would record the first package's traffic.
static SINKHOLE_SLOT: LazyLock<Arc<tokio::sync::Mutex<()>>> = LazyLock::new(Default::default);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkholeObservation {
    pub destination: String,
    pub port: u16,
    pub payload: Vec<u8>,
}

/// One listener task. The fields drop in order: the socket closes first, then
/// the slot is released, so the next sinkhole can always bind.
struct ListenerTask {
    listener: Pin<Box<dyn Future<Output = ()> + Send>>,
    _slot: Arc<OwnedMutexGuard<()>>,
}

impl Future for ListenerTask {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<()> {
        self.listener.as_mut().poll(cx)
    }
}

/// A running sinkhole. Only one exists at a time. Dropping it stops the
/// listeners, and the next [`SinkholeHandle::start`] waits until their ports
/// are free.
pub struct SinkholeHandle {
    observations: Arc<Mutex<Vec<SinkholeObservation>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for SinkholeHandle {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl SinkholeHandle {
    /// Waits for the previous sinkhole to end, then starts one on loopback.
    /// Callers must not run a package when this fails: its network attempts
    /// would leave no evidence.
    pub async fn start() -> Result<Self> {
        Self::start_on(DNS_PORT, SINKHOLE_TCP_PORTS).await
    }

    async fn start_on(dns_port: u16, tcp_ports: &[u16]) -> Result<Self> {
        let slot = Arc::new(SINKHOLE_SLOT.clone().lock_owned().await);

        // Bind every port before starting a task. A task outlives its dropped
        // handle, so a later bind error would leave ports taken for good.
        let dns_udp = UdpSocket::bind(("127.0.0.1", dns_port))
            .await
            .with_context(|| format!("bind sinkhole DNS/udp 127.0.0.1:{dns_port}"))?;
        let dns_tcp = TcpListener::bind(("127.0.0.1", dns_port))
            .await
            .with_context(|| format!("bind sinkhole DNS/tcp 127.0.0.1:{dns_port}"))?;
        let mut tcp = Vec::with_capacity(tcp_ports.len());
        for port in tcp_ports {
            let listener = TcpListener::bind(("127.0.0.1", *port))
                .await
                .with_context(|| format!("bind sinkhole tcp 127.0.0.1:{port}"))?;
            tcp.push((*port, listener));
        }

        let observations = Arc::new(Mutex::new(Vec::new()));
        let spawn = |listener: Pin<Box<dyn Future<Output = ()> + Send>>| {
            tokio::spawn(ListenerTask {
                listener,
                _slot: Arc::clone(&slot),
            })
        };
        let mut tasks = vec![
            spawn(Box::pin(dns_udp_loop(dns_udp, observations.clone()))),
            spawn(Box::pin(dns_tcp_loop(dns_tcp, observations.clone()))),
        ];
        for (port, listener) in tcp {
            tasks.push(spawn(Box::pin(tcp_loop(
                listener,
                port,
                observations.clone(),
            ))));
        }

        Ok(Self {
            observations,
            tasks,
        })
    }

    /// False once any listener has stopped, so later traffic was not recorded.
    pub fn is_complete(&self) -> bool {
        self.tasks.iter().all(|task| !task.is_finished())
    }

    pub fn observations(&self) -> Vec<SinkholeObservation> {
        self.observations
            .lock()
            .map(|observations| observations.clone())
            .unwrap_or_default()
    }

    /// Convert observations into graph events and canary leaks. The destination
    /// is the QNAME/SNI/Host, never the sinkhole IP, so policy decisions use
    /// names rather than addresses.
    pub fn graph_events(
        &self,
        canary: &CanaryProfile,
    ) -> (Vec<RawKernelEvent>, Vec<super::schema::CanaryExfiltration>) {
        let observations = self.observations();
        let packets = observations
            .iter()
            .map(|observation| {
                (
                    observation.destination.as_str(),
                    observation.port,
                    observation.payload.as_slice(),
                )
            })
            .collect::<Vec<_>>();
        inspect_sinkhole_egress(canary, &packets)
    }
}

/// A sinkhole is safe only when the process has no non-loopback interface (the
/// deployment runs Zone 3 with `network_mode: none`). `CREG_SANDBOX_SINKHOLE=0`
/// disables it explicitly.
pub fn sinkhole_available() -> bool {
    if std::env::var("CREG_SANDBOX_SINKHOLE")
        .map(|value| matches!(value.trim(), "0" | "false" | "off"))
        .unwrap_or(false)
    {
        return false;
    }
    loopback_only()
}

fn loopback_only() -> bool {
    let Ok(contents) = std::fs::read_to_string("/proc/net/dev") else {
        return false;
    };
    contents.lines().skip(2).all(|line| {
        let name = line.split(':').next().unwrap_or("").trim();
        name.is_empty() || name == "lo"
    })
}

async fn dns_udp_loop(socket: UdpSocket, observations: Arc<Mutex<Vec<SinkholeObservation>>>) {
    let mut buf = [0u8; 512];
    loop {
        let Ok((len, _peer)) = socket.recv_from(&mut buf).await else {
            break;
        };
        let query = &buf[..len];
        if let Some(qname) = parse_dns_query_name(query) {
            record(&observations, qname.clone(), DNS_PORT, query.to_vec());
            let response = dns_response(query, &qname);
            let _ = socket.send_to(&response, _peer).await;
        }
    }
}

async fn dns_tcp_loop(listener: TcpListener, observations: Arc<Mutex<Vec<SinkholeObservation>>>) {
    while let Ok((mut stream, _peer)) = listener.accept().await {
        let observations = observations.clone();
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            if tokio::time::timeout(
                std::time::Duration::from_secs(2),
                stream.read_exact(&mut len_buf),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .is_none()
            {
                return;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 || len > 4096 {
                return;
            }
            let mut query = vec![0u8; len];
            if tokio::time::timeout(
                std::time::Duration::from_secs(2),
                stream.read_exact(&mut query),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .is_none()
            {
                return;
            }
            if let Some(qname) = parse_dns_query_name(&query) {
                record(&observations, qname.clone(), DNS_PORT, query.clone());
                let response = dns_response(&query, &qname);
                let mut framed = Vec::with_capacity(response.len() + 2);
                framed.extend_from_slice(&(response.len() as u16).to_be_bytes());
                framed.extend_from_slice(&response);
                let _ = stream.write_all(&framed).await;
            }
        });
    }
}

async fn tcp_loop(
    listener: TcpListener,
    port: u16,
    observations: Arc<Mutex<Vec<SinkholeObservation>>>,
) {
    while let Ok((stream, peer)) = listener.accept().await {
        let observations = observations.clone();
        tokio::spawn(async move {
            handle_tcp(stream, peer, port, observations).await;
        });
    }
}

async fn handle_tcp(
    mut stream: TcpStream,
    peer: std::net::SocketAddr,
    port: u16,
    observations: Arc<Mutex<Vec<SinkholeObservation>>>,
) {
    let mut payload = vec![0u8; MAX_PAYLOAD_BYTES];
    let read = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut payload))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    let payload = &payload[..read];
    let destination = if port == 443 {
        parse_tls_client_hello_sni(payload).unwrap_or_else(|| peer.ip().to_string())
    } else if port == 80 || port == 8080 {
        http_host(payload).unwrap_or_else(|| peer.ip().to_string())
    } else {
        peer.ip().to_string()
    };
    record(&observations, destination, port, payload.to_vec());

    // A minimal HTTP response lets benign clients finish; TLS stays unserved
    // (the SNI and ClientHello are already recorded), so no plaintext or
    // real upstream is ever contacted.
    if port == 80 || port == 8080 {
        let _ = stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await;
    }
}

fn record(
    observations: &Arc<Mutex<Vec<SinkholeObservation>>>,
    destination: String,
    port: u16,
    payload: Vec<u8>,
) {
    if payload.is_empty() {
        return;
    }
    if let Ok(mut observations) = observations.lock() {
        observations.push(SinkholeObservation {
            destination,
            port,
            payload: payload.into_iter().take(MAX_PAYLOAD_BYTES).collect(),
        });
    }
}

fn http_host(payload: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(payload);
    for line in text.lines().take(64) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let host = value.trim().split(':').next().unwrap_or("").trim();
                if !host.is_empty() {
                    return Some(host.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

/// Build a minimal answer for an A/AAAA query. The sinkhole advertises
/// loopback so the package's own TLS/HTTP client reaches the observer.
fn dns_response(query: &[u8], qname: &str) -> Vec<u8> {
    let qtype = query
        .get(query.len().saturating_sub(4))
        .map(|_| u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]))
        .unwrap_or(1);
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&query[..12.min(query.len())]);
    if out.len() < 12 {
        return out;
    }
    out[2] = 0x81;
    out[3] = 0x80;
    out[6] = 0;
    out[7] = 1;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    out.extend_from_slice(&[0xc0, 0x0c]); // pointer to qname in question
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&60u32.to_be_bytes()); // TTL
    if qtype == 28 {
        out.extend_from_slice(&16u16.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    } else {
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[127, 0, 0, 1]);
    }
    let _ = qname;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Ports that were free a moment ago: one for DNS, one for TCP.
    async fn free_ports() -> (u16, u16) {
        let dns = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        (
            dns.local_addr().unwrap().port(),
            tcp.local_addr().unwrap().port(),
        )
    }

    #[tokio::test]
    async fn an_overlapping_run_waits_for_the_sinkhole_instead_of_losing_it() {
        let (dns, tcp) = free_ports().await;
        let first = SinkholeHandle::start_on(dns, &[tcp]).await.unwrap();
        let mut second =
            tokio::spawn(async move { SinkholeHandle::start_on(dns, &[tcp]).await.map(drop) });
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut second)
                .await
                .is_err(),
            "the second sinkhole must wait while the first one runs"
        );
        drop(first);
        second.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn back_to_back_runs_always_find_the_ports_free() {
        let (dns, tcp) = free_ports().await;
        for run in 0..50 {
            SinkholeHandle::start_on(dns, &[tcp])
                .await
                .unwrap_or_else(|error| panic!("run {run}: {error:#}"));
        }
    }

    #[tokio::test]
    async fn a_failed_start_reports_the_port_and_releases_the_others() {
        let (dns, tcp) = free_ports().await;
        let other_program = TcpListener::bind(("127.0.0.1", tcp)).await.unwrap();
        let error = SinkholeHandle::start_on(dns, &[tcp]).await.map(drop);
        assert!(format!("{:#}", error.unwrap_err()).contains(&tcp.to_string()));
        drop(other_program);
        SinkholeHandle::start_on(dns, &[tcp]).await.unwrap();
    }

    #[tokio::test]
    async fn a_stopped_listener_makes_the_sinkhole_incomplete() {
        let (dns, tcp) = free_ports().await;
        let sinkhole = SinkholeHandle::start_on(dns, &[tcp]).await.unwrap();
        assert!(sinkhole.is_complete());
        sinkhole.tasks[0].abort();
        while !sinkhole.tasks[0].is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(!sinkhole.is_complete());
    }

    #[test]
    fn dns_response_advertises_loopback() {
        let mut query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in "example.invalid".split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let response = dns_response(&query, "example.invalid");
        assert_eq!(&response[2..4], &[0x81, 0x80]);
        assert_eq!(&response[6..8], &[0, 1]);
        assert!(response.ends_with(&[127, 0, 0, 1]));
    }

    #[test]
    fn http_host_is_extracted_case_sensitively() {
        assert_eq!(
            http_host(b"GET / HTTP/1.1\r\nHost: Example.Invalid\r\n\r\n"),
            Some("example.invalid".into())
        );
        assert_eq!(http_host(b"GET / HTTP/1.1\r\n\r\n"), None);
    }
}
