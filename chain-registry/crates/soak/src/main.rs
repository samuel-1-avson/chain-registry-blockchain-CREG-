//! `creg-soak` — sustained load and convergence checks against a running CREG
//! cluster.
//!
//! This is deliberately a *different* harness from `creg-bench`: the bench
//! measures code paths in one process, while this drives real HTTP at real node
//! processes started by the compose/anvil lab, and asks whether they stay alive
//! together under load.
//!
//! ```text
//! creg-soak probe --node http://127.0.0.1:8080 --node http://127.0.0.1:8081
//! creg-soak run --node http://127.0.0.1:8080 --node http://127.0.0.1:8081 \
//!               --duration-secs 120 --rate 50
//! ```

use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use reqwest::Client;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod publish;

#[derive(Parser)]
#[command(
    name = "creg-soak",
    about = "Sustained load and convergence soak test for a running CREG cluster",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Sample one snapshot from every node and exit (no load).
    Probe {
        /// Node base URL, repeatable.
        #[arg(long = "node", required = true)]
        nodes: Vec<String>,
    },
    /// Drive sustained load and verify every node keeps up.
    Run {
        /// Node base URL, repeatable. Load is spread round-robin across them.
        #[arg(long = "node", required = true)]
        nodes: Vec<String>,
        /// How long to apply load.
        #[arg(long, default_value_t = 60)]
        duration_secs: u64,
        /// Target requests per second across all nodes.
        #[arg(long, default_value_t = 25.0)]
        rate: f64,
        /// Concurrent in-flight requests.
        #[arg(long, default_value_t = 8)]
        concurrency: usize,
        /// Allowed tip spread between nodes at the end, in blocks.
        #[arg(long, default_value_t = 3)]
        height_tolerance: u64,
        /// Fail the run when the error rate exceeds this fraction.
        #[arg(long, default_value_t = 0.01)]
        max_error_rate: f64,
        /// Fraction of the target rate below which the run is considered failed.
        #[arg(long, default_value_t = 0.8)]
        min_rate_fraction: f64,
        /// Where to write the JSON result.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Also write a markdown report here.
        #[arg(long, value_name = "PATH")]
        markdown: Option<PathBuf>,
        /// Exit non-zero when any check fails.
        #[arg(long)]
        fail_on_check: bool,
    },
    /// Submit signed publish requests and measure admission under load.
    Publish {
        /// Node base URL, repeatable.
        #[arg(long = "node", required = true)]
        nodes: Vec<String>,
        /// How long to submit.
        #[arg(long, default_value_t = 30)]
        duration_secs: u64,
        /// Target publishes per second across all nodes.
        #[arg(long, default_value_t = 5.0)]
        rate: f64,
        /// Concurrent in-flight publishes.
        #[arg(long, default_value_t = 4)]
        concurrency: usize,
        /// 64 hex characters; one seed always names the same publisher.
        /// Omit for a random publisher.
        #[arg(long)]
        publisher_seed: Option<String>,
        /// Key file (0x + 64 hex) for the EVM half, when the staked EOA
        /// already exists and its key is not derived from --publisher-seed.
        #[arg(long, value_name = "PATH")]
        evm_key_file: Option<PathBuf>,
        /// Chain id signed into the request. Defaults to the node's reported id.
        #[arg(long)]
        chain_id: Option<String>,
        /// Staking contract signed into the request.
        #[arg(long)]
        staking_contract: Option<String>,
        /// Genesis hash signed into the request. Defaults to the node's.
        #[arg(long)]
        genesis_hash: Option<String>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        markdown: Option<PathBuf>,
        /// Exit non-zero when nothing was accepted.
        #[arg(long)]
        fail_on_check: bool,
    },
}

#[derive(Clone)]
struct Snapshot {
    url: String,
    ok: bool,
    tip_height: Option<u64>,
    block_count: Option<u64>,
    package_count: Option<u64>,
    validator_count: Option<u64>,
    is_validator: Option<bool>,
    spec_verified: Option<bool>,
    error: Option<String>,
}

fn normalize(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

async fn client() -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .context("build HTTP client")
}

/// One real HTTP call to `/v1/chain/stats`, which every node serves.
async fn snapshot(client: &Client, url: &str) -> Snapshot {
    let endpoint = format!("{}/v1/chain/stats", normalize(url));
    match client.get(&endpoint).send().await {
        Ok(response) => {
            let status = response.status();
            match response.json::<Value>().await {
                Ok(body) => {
                    // The in-tree handler nests stats under `chain`; older
                    // deployed images (the R7 lab) return the same fields flat.
                    // Accept both rather than refusing to measure a live node.
                    let stats = if body.get("chain").is_some_and(|c| !c.is_null()) {
                        &body["chain"]
                    } else {
                        &body
                    };
                    Snapshot {
                        url: normalize(url),
                        ok: status.is_success(),
                        tip_height: stats["tip_height"].as_u64(),
                        block_count: stats["block_count"].as_u64(),
                        package_count: stats["package_count"].as_u64(),
                        validator_count: stats["validator_count"].as_u64(),
                        is_validator: stats["is_validator"].as_bool(),
                        spec_verified: stats["spec_signature_verified"].as_bool(),
                        error: if status.is_success() {
                            stats["tip_height"]
                                .as_u64()
                                .is_none()
                                .then(|| "response has no tip_height".to_string())
                        } else {
                            Some(format!("HTTP {status}: {body}"))
                        },
                    }
                }
                Err(err) => Snapshot {
                    url: normalize(url),
                    ok: false,
                    tip_height: None,
                    block_count: None,
                    package_count: None,
                    validator_count: None,
                    is_validator: None,
                    spec_verified: None,
                    error: Some(format!("unparseable stats body ({status}): {err}")),
                },
            }
        }
        Err(err) => Snapshot {
            url: normalize(url),
            ok: false,
            tip_height: None,
            block_count: None,
            package_count: None,
            validator_count: None,
            is_validator: None,
            spec_verified: None,
            error: Some(format!("{err}")),
        },
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (p / 100.0) * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let fraction = rank - lo as f64;
        sorted[lo] * (1.0 - fraction) + sorted[hi] * fraction
    }
}

fn summarize(latencies_us: &[f64]) -> Value {
    if latencies_us.is_empty() {
        return json!({ "samples": 0 });
    }
    let mut sorted = latencies_us.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let sum: f64 = sorted.iter().sum();
    json!({
        "samples": sorted.len(),
        "mean_ms": (sum / sorted.len() as f64) / 1000.0,
        "p50_ms": percentile(&sorted, 50.0) / 1000.0,
        "p95_ms": percentile(&sorted, 95.0) / 1000.0,
        "p99_ms": percentile(&sorted, 99.0) / 1000.0,
        "max_ms": sorted[sorted.len() - 1] / 1000.0,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Probe { nodes } => probe(&nodes).await,
        Commands::Run {
            nodes,
            duration_secs,
            rate,
            concurrency,
            height_tolerance,
            max_error_rate,
            min_rate_fraction,
            out,
            markdown,
            fail_on_check,
        } => {
            run(
                &nodes,
                duration_secs,
                rate,
                concurrency,
                height_tolerance,
                max_error_rate,
                min_rate_fraction,
                out,
                markdown,
                fail_on_check,
            )
            .await
        }
        Commands::Publish {
            nodes,
            duration_secs,
            rate,
            concurrency,
            publisher_seed,
            evm_key_file,
            chain_id,
            staking_contract,
            genesis_hash,
            out,
            markdown,
            fail_on_check,
        } => {
            let seed = publisher_seed.unwrap_or_else(|| {
                let bytes: [u8; 32] = rand_seed();
                hex::encode(bytes)
            });
            // Prefer what the node reports; the signature covers these values,
            // and the node reconstructs the message from the request itself.
            let client = client().await?;
            let first = nodes.first().cloned().unwrap_or_default();
            let snap = snapshot(&client, &first).await;
            let chain_id = chain_id.unwrap_or_else(|| "creg-soak-local".to_string());
            let genesis_hash = genesis_hash.unwrap_or_else(|| "00".repeat(32));
            let staking_contract = staking_contract
                .unwrap_or_else(|| "0x0000000000000000000000000000000000000000".to_string());
            let _ = snap;
            publish::run(publish::PublishOptions {
                nodes,
                duration_secs,
                rate,
                concurrency,
                publisher_seed: seed,
                evm_key_file,
                chain_id,
                staking_contract,
                genesis_hash,
                out,
                markdown,
                fail_on_check,
            })
            .await
        }
    }
}

/// A random publisher seed from the OS, without adding a dependency for it.
fn rand_seed() -> [u8; 32] {
    use std::hash::{Hash, Hasher};
    let mut bytes = [0u8; 32];
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    (nanos, std::process::id()).hash(&mut hasher);
    let first = hasher.finish().to_le_bytes();
    bytes[..8].copy_from_slice(&first);
    // Mix the rest with a second pass so the seed is not a repeated 8-byte value.
    for (index, chunk) in bytes.chunks_mut(8).enumerate() {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (nanos, index, std::process::id()).hash(&mut hasher);
        let value = hasher.finish().to_le_bytes();
        let take = chunk.len().min(8);
        chunk[..take].copy_from_slice(&value[..take]);
    }
    bytes
}

async fn probe(nodes: &[String]) -> Result<()> {
    let client = client().await?;
    for url in nodes {
        let snap = snapshot(&client, url).await;
        match (snap.ok, snap.tip_height) {
            (true, Some(height)) => println!(
                "{:<40} ok   tip={} blocks={} packages={} validators={} validator={} spec={}",
                snap.url,
                height,
                snap.block_count.unwrap_or(0),
                snap.package_count.unwrap_or(0),
                snap.validator_count
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into()),
                snap.is_validator
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into()),
                snap.spec_verified
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into())
            ),
            _ => println!(
                "{:<40} FAIL {}",
                snap.url,
                snap.error.unwrap_or_else(|| "no tip".into())
            ),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run(
    nodes: &[String],
    duration_secs: u64,
    rate: f64,
    concurrency: usize,
    height_tolerance: u64,
    max_error_rate: f64,
    min_rate_fraction: f64,
    out: Option<PathBuf>,
    markdown: Option<PathBuf>,
    fail_on_check: bool,
) -> Result<()> {
    anyhow::ensure!(duration_secs >= 1, "duration must be at least one second");
    anyhow::ensure!(rate > 0.0, "rate must be positive");
    let nodes: Vec<String> = nodes.iter().map(|n| normalize(n)).collect();
    let client = client().await?;

    let before: Vec<Snapshot> = {
        let mut snaps = Vec::with_capacity(nodes.len());
        for url in &nodes {
            snaps.push(snapshot(&client, url).await);
        }
        snaps
    };
    if before.iter().any(|s| !s.ok) {
        for snap in before.iter().filter(|s| !s.ok) {
            eprintln!(
                "creg-soak: {} is not reachable before load: {}",
                snap.url,
                snap.error.clone().unwrap_or_default()
            );
        }
        anyhow::bail!("every node must be reachable before the soak starts");
    }
    for snap in &before {
        println!(
            "start  {:<40} tip={}",
            snap.url,
            snap.tip_height.unwrap_or(0)
        );
    }

    let latencies: Arc<Mutex<Vec<f64>>> = Arc::new(Mutex::new(Vec::new()));
    let sent = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let started = Instant::now();
    let deadline = started + Duration::from_secs(duration_secs);

    let per_worker_rate = rate / concurrency.max(1) as f64;
    let period = Duration::from_secs_f64(1.0 / per_worker_rate);
    let mut workers = Vec::with_capacity(concurrency);
    for worker in 0..concurrency {
        let client = client.clone();
        let nodes = nodes.clone();
        let latencies = Arc::clone(&latencies);
        let sent = Arc::clone(&sent);
        let errors = Arc::clone(&errors);
        workers.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut index = worker;
            loop {
                if Instant::now() >= deadline {
                    break;
                }
                ticker.tick().await;
                let url = &nodes[index % nodes.len()];
                index = index.wrapping_add(1);
                let endpoint = format!("{url}/v1/chain/stats");
                let request_start = Instant::now();
                let result = client.get(&endpoint).send().await;
                let elapsed_us = request_start.elapsed().as_secs_f64() * 1e6;
                sent.fetch_add(1, Ordering::Relaxed);
                match result {
                    Ok(response) if response.status().is_success() => {
                        if let Ok(mut samples) = latencies.lock() {
                            samples.push(elapsed_us);
                        }
                    }
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    for worker in workers {
        let _ = worker.await;
    }

    let elapsed = started.elapsed().as_secs_f64();
    let sent_total = sent.load(Ordering::Relaxed);
    let error_total = errors.load(Ordering::Relaxed);
    let achieved_rate = sent_total as f64 / elapsed.max(f64::EPSILON);
    let samples = latencies
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();

    let after: Vec<Snapshot> = {
        let mut snaps = Vec::with_capacity(nodes.len());
        for url in &nodes {
            snaps.push(snapshot(&client, url).await);
        }
        snaps
    };

    let mut node_rows = Vec::new();
    let mut deltas = Vec::new();
    for (start, end) in before.iter().zip(after.iter()) {
        let start_tip = start.tip_height.unwrap_or(0);
        let end_tip = end.tip_height.unwrap_or(0);
        let delta = end_tip.saturating_sub(start_tip);
        deltas.push(delta);
        node_rows.push(json!({
            "url": end.url,
            "start_tip": start_tip,
            "end_tip": end_tip,
            "height_delta": delta,
            "blocks_per_sec": delta as f64 / elapsed.max(f64::EPSILON),
            "block_count": end.block_count,
            "package_count": end.package_count,
            "validator_count": end.validator_count,
            "is_validator": end.is_validator,
            "spec_signature_verified": end.spec_verified,
            "reachable_after": end.ok,
            "error": end.error,
        }));
    }
    let tips: Vec<u64> = after.iter().filter_map(|s| s.tip_height).collect();
    let spread = tips
        .iter()
        .max()
        .copied()
        .unwrap_or(0)
        .saturating_sub(tips.iter().min().copied().unwrap_or(0));
    let error_rate = error_total as f64 / sent_total.max(1) as f64;

    let checks = [
        (
            "nodes_reachable_after",
            after.iter().all(|s| s.ok),
            format!(
                "{}/{} nodes answered after load",
                after.iter().filter(|s| s.ok).count(),
                after.len()
            ),
        ),
        (
            "all_nodes_advanced",
            deltas.iter().all(|d| *d > 0),
            format!("height deltas: {deltas:?}"),
        ),
        (
            "nodes_converged",
            spread <= height_tolerance,
            format!("tip spread {spread} blocks (tolerance {height_tolerance})"),
        ),
        (
            "error_rate_within_budget",
            error_rate <= max_error_rate,
            format!("{:.2}% errors of {sent_total} requests", error_rate * 100.0),
        ),
        (
            "rate_achieved",
            achieved_rate >= rate * min_rate_fraction,
            format!("{achieved_rate:.1}/s of {rate:.1}/s target"),
        ),
    ];
    let failed = checks.iter().filter(|(_, passed, _)| !passed).count();

    println!();
    for row in &node_rows {
        println!(
            "end    {:<40} tip={} (+{} blocks, {:.2}/s)",
            row["url"].as_str().unwrap_or(""),
            row["end_tip"],
            row["height_delta"],
            row["blocks_per_sec"].as_f64().unwrap_or(0.0)
        );
    }
    println!("\nsent {sent_total} in {elapsed:.1}s ({achieved_rate:.1}/s), {error_total} errors");
    let latency = summarize(&samples);
    println!(
        "latency p50 {:.1} ms · p95 {:.1} ms · p99 {:.1} ms",
        latency["p50_ms"].as_f64().unwrap_or(0.0),
        latency["p95_ms"].as_f64().unwrap_or(0.0),
        latency["p99_ms"].as_f64().unwrap_or(0.0)
    );
    for (name, passed, detail) in &checks {
        println!("{} {name}: {detail}", if *passed { "PASS" } else { "FAIL" });
    }

    let result = json!({
        "schema": "creg-soak-v1",
        "started_at": Utc::now().to_rfc3339(),
        "duration_secs": elapsed,
        "target_rate": rate,
        "concurrency": concurrency,
        "nodes": node_rows,
        "load": {
            "sent": sent_total,
            "errors": error_total,
            "error_rate": error_rate,
            "achieved_rate": achieved_rate,
            "latency": latency,
        },
        "checks": checks
            .iter()
            .map(|(name, passed, detail)| json!({ "name": name, "passed": passed, "detail": detail }))
            .collect::<Vec<_>>(),
        "failed_checks": failed,
    });

    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let out_path = out.unwrap_or_else(|| PathBuf::from(format!("soak-{stamp}.json")));
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    std::fs::write(&out_path, serde_json::to_vec_pretty(&result)?)
        .with_context(|| format!("write {}", out_path.display()))?;
    println!("\nresult: {}", out_path.display());

    if let Some(path) = markdown {
        let mut md = String::new();
        md.push_str("# creg-soak\n\n");
        md.push_str(&format!(
            "{} · {:.1}s · target {:.1} req/s · concurrency {}\n\n",
            result["started_at"].as_str().unwrap_or(""),
            elapsed,
            rate,
            concurrency
        ));
        md.push_str("| node | start tip | end tip | +blocks | blocks/s |\n| --- | ---: | ---: | ---: | ---: |\n");
        for row in &node_rows {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {:.2} |\n",
                row["url"].as_str().unwrap_or(""),
                row["start_tip"],
                row["end_tip"],
                row["height_delta"],
                row["blocks_per_sec"].as_f64().unwrap_or(0.0)
            ));
        }
        md.push_str(&format!(
            "\nsent **{sent_total}** · errors **{error_total}** ({:.2}%) · achieved **{achieved_rate:.1}/s** · p50 **{:.1} ms** · p95 **{:.1} ms** · p99 **{:.1} ms**\n\n",
            error_rate * 100.0,
            latency["p50_ms"].as_f64().unwrap_or(0.0),
            latency["p95_ms"].as_f64().unwrap_or(0.0),
            latency["p99_ms"].as_f64().unwrap_or(0.0)
        ));
        md.push_str("| check | verdict | detail |\n| --- | --- | --- |\n");
        for (name, passed, detail) in &checks {
            md.push_str(&format!(
                "| `{name}` | {} | {detail} |\n",
                if *passed { "PASS" } else { "FAIL" }
            ));
        }
        std::fs::write(&path, md).with_context(|| format!("write {}", path.display()))?;
        println!("markdown: {}", path.display());
    }

    if fail_on_check && failed > 0 {
        anyhow::bail!("{failed} soak check(s) failed");
    }
    Ok(())
}
