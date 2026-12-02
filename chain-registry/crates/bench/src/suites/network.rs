//! Loopback network costs.
//!
//! Measures the client-side cost of a TCP round trip, connection setup and bulk
//! transfer on this machine — the floor any orchestrated cluster pays before
//! real network conditions are added. With `--node-url`, it also measures real
//! HTTP request latency against a running node.

use crate::{Ctx, Profile};
use serde_json::json;
use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

const PAYLOAD: usize = 64;
const BULK: usize = 64 * 1024;

/// Echo server on an ephemeral loopback port. One thread per connection so a
/// connection-setup benchmark is not serialised behind a single accept loop.
fn serve_echo() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let address = listener.local_addr().expect("loopback address");
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else { continue };
            std::thread::spawn(move || {
                let mut buffer = vec![0u8; BULK];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    address.to_string()
}

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;
    let address = serve_echo();
    ctx.note(format!("[creg-bench]   echo server on {address}"));
    loopback(ctx, profile, &address);
    concurrent(ctx, profile, &address);
    http(ctx, profile);
}

/// Requests each client thread issues per measured pass.
const CONCURRENT_REQUESTS: usize = 64;

/// RTT under concurrency.
///
/// The single-connection rows above are a floor; what an operator sees is the
/// tail when several connections share the same host. Each client owns one
/// connection and every request's latency is recorded, so p95 is real rather
/// than a batch mean.
fn concurrent(ctx: &mut Ctx, profile: Profile, address: &str) {
    let clients: &[usize] = match profile {
        Profile::Quick => &[1, 8],
        Profile::Full => &[1, 2, 4, 8, 16],
    };

    for &threads in clients {
        // Warm the listener and one server thread per connection before timing.
        let (_, warm) = run_concurrent(address, threads, 8);
        if !warm {
            ctx.check(
                "network",
                &format!("tcp_concurrent_echo_integrity_{}c", threads),
                false,
                format!("echo payload mismatch while warming {} clients", threads),
            );
            continue;
        }

        let started = std::time::Instant::now();
        let (samples, integrity) = run_concurrent(address, threads, CONCURRENT_REQUESTS);
        let wall = started.elapsed();

        ctx.record_distribution(
            "network",
            &format!("tcp_echo_rtt_concurrent_{}c", threads),
            "ns/op",
            samples,
        );
        let total = threads * CONCURRENT_REQUESTS;
        ctx.annotate(json!({
            "transport": "tcp-loopback",
            "concurrency": threads,
            "requests": total,
            "aggregate_requests_per_sec": total as f64 / wall.as_secs_f64(),
            "note": "per-request RTT distribution; aggregate is derived from wall clock, not gated"
        }));

        ctx.check(
            "network",
            &format!("tcp_concurrent_echo_integrity_{}c", threads),
            integrity,
            format!(
                "every echoed payload must match with {} concurrent clients",
                threads
            ),
        );
    }
}

/// Run `threads` clients, each issuing `per_thread` echo round trips, and return
/// every per-request latency in nanoseconds plus whether all payloads matched.
fn run_concurrent(address: &str, threads: usize, per_thread: usize) -> (Vec<f64>, bool) {
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let address = address.to_string();
        handles.push(std::thread::spawn(move || {
            let mut stream = TcpStream::connect(&address).expect("connect concurrent client");
            stream
                .set_nodelay(true)
                .expect("disable Nagle for latency measurement");
            let request = vec![0x5Au8; PAYLOAD];
            let mut response = vec![0u8; PAYLOAD];
            let mut samples = Vec::with_capacity(per_thread);
            let mut matched = true;
            for _ in 0..per_thread {
                let start = std::time::Instant::now();
                stream.write_all(&request).expect("write");
                stream.read_exact(&mut response).expect("read");
                samples.push(start.elapsed().as_nanos() as f64);
                matched &= response == request;
            }
            (samples, matched)
        }));
    }

    let mut samples = Vec::with_capacity(threads * per_thread);
    let mut integrity = true;
    for handle in handles {
        let (thread_samples, matched) = handle.join().expect("client thread panicked");
        samples.extend(thread_samples);
        integrity &= matched;
    }
    (samples, integrity)
}

fn loopback(ctx: &mut Ctx, profile: Profile, address: &str) {
    let mut stream = TcpStream::connect(address).expect("connect to echo server");
    stream
        .set_nodelay(true)
        .expect("disable Nagle for latency measurement");
    let request = vec![0x5Au8; PAYLOAD];
    let mut response = vec![0u8; PAYLOAD];

    ctx.time(
        "network",
        "tcp_echo_rtt",
        profile.iters(1_000, 5_000),
        profile.samples(15, 40),
        || {
            stream.write_all(black_box(&request)).expect("write");
            stream.read_exact(black_box(&mut response)).expect("read");
        },
    );
    ctx.annotate(json!({"transport": "tcp-loopback", "payload_bytes": PAYLOAD, "nodelay": true}));

    ctx.time(
        "network",
        "tcp_connect",
        profile.iters(20, 100),
        profile.samples(10, 25),
        || {
            let conn = TcpStream::connect(black_box(address)).expect("connect");
            black_box(&conn);
            drop(conn);
        },
    );
    ctx.annotate(json!({"transport": "tcp-loopback", "note": "connect + close"}));

    let bulk = vec![0x33u8; BULK];
    let mut bulk_response = vec![0u8; BULK];
    ctx.throughput(
        "network",
        "tcp_bulk_roundtrip",
        profile.iters(20, 100),
        profile.samples(10, 25),
        || {
            stream.write_all(black_box(&bulk)).expect("write bulk");
            stream
                .read_exact(black_box(&mut bulk_response))
                .expect("read bulk");
            bulk.len()
        },
    );
    ctx.annotate(json!({
        "transport": "tcp-loopback",
        "payload_bytes": BULK,
        "note": "MiB/s counts one direction; the wire carries 2x"
    }));
}

/// Minimal HTTP/1.1 GET, reading until the header block is complete.
///
/// A dedicated HTTP client would hide the connect cost this harness exists to
/// expose, and pulling one in for two endpoints is not worth the dependency.
fn http_get(authority: &str, path: &str) -> std::io::Result<(String, usize)> {
    let mut stream = TcpStream::connect(authority)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: creg-bench\r\n\r\n",
        path, authority
    );
    stream.write_all(request.as_bytes())?;

    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buffer.len() > 64 * 1024 {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buffer).to_string();
    Ok((head, buffer.len()))
}

/// `http://host:port/path` → (`host:port`, `/path`).
fn split_http_url(url: &str) -> Option<(String, String)> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    if url.starts_with("https://") {
        // No TLS stack here; measuring an https endpoint as plaintext would be
        // wrong, so refuse instead of silently producing a misleading number.
        return None;
    }
    match rest.find('/') {
        Some(index) => Some((rest[..index].to_string(), rest[index..].to_string())),
        None => Some((rest.to_string(), "/".to_string())),
    }
}

fn http(ctx: &mut Ctx, profile: Profile) {
    let Some(url) = ctx.node_url.clone() else {
        ctx.check(
            "network",
            "http_endpoint_measured",
            true,
            "skipped: pass --node-url http://host:port to measure HTTP latency",
        );
        return;
    };

    let Some((authority, path)) = split_http_url(&url) else {
        ctx.check(
            "network",
            "http_endpoint_measured",
            false,
            format!(
                "unsupported node URL '{}' (use http://host:port[/path])",
                url
            ),
        );
        return;
    };

    match http_get(&authority, &path) {
        Ok((head, bytes)) => {
            let status = head.lines().next().unwrap_or("").to_string();
            let status_ok = status.contains(" 200");
            ctx.check(
                "network",
                "http_endpoint_responds",
                status_ok,
                format!("{} ({} bytes)", status.trim(), bytes),
            );

            ctx.time(
                "network",
                "http_get_latency",
                profile.iters(20, 100),
                profile.samples(10, 25),
                || {
                    let response = http_get(&authority, &path).expect("request");
                    black_box(response);
                },
            );
            ctx.annotate(json!({
                "url": url,
                "path": path,
                "transport": "http-loopback",
                "connection": "new per request"
            }));
        }
        Err(error) => {
            ctx.check(
                "network",
                "http_endpoint_responds",
                false,
                format!("request to {} failed: {}", url, error),
            );
        }
    }
}
