//! Optional batch measurement on the same five-validator correctness rehearsal.
use super::*;
use anyhow::{ensure, Context, Result};
use futures::{stream, stream::FuturesUnordered, StreamExt, TryStreamExt};
use std::{collections::HashSet, io::Write, sync::OnceLock};

const POLL_INTERVAL: Duration = Duration::from_millis(200);
const MAX_PACKAGES: usize = (GENESIS_VALIDATORS + 1) * 5;

pub(super) struct Config {
    report: PathBuf,
    packages: usize,
    workers: usize,
}

impl Config {
    pub(super) fn read() -> Result<Option<Self>> {
        let Some(report) = std::env::var_os("CREG_R9_BENCHMARK_REPORT") else {
            ensure!(
                std::env::var_os("CREG_R9_BENCHMARK_PACKAGES").is_none()
                    && std::env::var_os("CREG_R9_BENCHMARK_WORKERS").is_none(),
                "benchmark workload requires CREG_R9_BENCHMARK_REPORT"
            );
            return Ok(None);
        };
        let report = PathBuf::from(report);
        ensure!(
            report.is_absolute(),
            "benchmark report path must be absolute"
        );
        ensure!(!report.try_exists()?, "benchmark report already exists");
        let parent = report.parent().context("benchmark report has no parent")?;
        ensure!(parent.is_dir(), "benchmark report parent must exist");
        Ok(Some(Self {
            report,
            // Reserve five submissions per node for the warmup and the other
            // rehearsal steps under the default ten-per-minute publish limit.
            packages: read_limit("CREG_R9_BENCHMARK_PACKAGES", 10, MAX_PACKAGES)?,
            workers: read_limit("CREG_R9_BENCHMARK_WORKERS", 5, GENESIS_VALIDATORS + 1)?,
        }))
    }
}

fn read_limit(name: &str, default: usize, max: usize) -> Result<usize> {
    let value = match std::env::var(name) {
        Ok(value) => value
            .parse::<usize>()
            .with_context(|| format!("invalid {name}"))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => return Err(error).with_context(|| format!("invalid {name}")),
    };
    ensure!(
        (1..=max).contains(&value),
        "{name} must be between 1 and {max}"
    );
    Ok(value)
}

struct Submission {
    package: PreparedPackage,
    via: usize,
    submitted: OnceLock<Duration>,
}

struct Tracked<'a> {
    content_hash: &'a str,
    submitted: &'a OnceLock<Duration>,
    confirmation: Option<(u64, Duration)>,
}

impl Tracked<'_> {
    fn observe(&mut self, content_hash: &str, height: u64, at: Duration) -> Result<()> {
        ensure!(
            content_hash == self.content_hash,
            "finalized content differs from submitted archive"
        );
        ensure!(
            self.submitted.get().is_some_and(|start| *start <= at),
            "finalized package was not submitted during this run"
        );
        ensure!(
            self.confirmation.is_none(),
            "package finalized more than once"
        );
        self.confirmation = Some((height, at));
        Ok(())
    }
}

struct Sample {
    package_id: String,
    submit_offset: Duration,
    accepted_offset: Duration,
    finalized_offset: Duration,
    height: u64,
}

#[derive(serde::Serialize)]
struct Metrics {
    finalized_packages: usize,
    elapsed_seconds: f64,
    finalized_tps: f64,
    p95_latency_ms: f64,
    p99_latency_ms: f64,
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

fn summarize(samples: &[Sample], expected: usize) -> Result<Metrics> {
    ensure!(
        expected > 0 && samples.len() == expected,
        "incomplete benchmark"
    );
    let mut ids = HashSet::new();
    let mut latencies = Vec::with_capacity(samples.len());
    let mut elapsed = Duration::ZERO;
    for sample in samples {
        ensure!(ids.insert(&sample.package_id), "duplicate benchmark sample");
        ensure!(
            sample.accepted_offset >= sample.submit_offset,
            "invalid acceptance timing"
        );
        let latency = sample
            .finalized_offset
            .checked_sub(sample.submit_offset)
            .filter(|latency| !latency.is_zero())
            .context("invalid finalization timing")?;
        latencies.push(latency);
        elapsed = elapsed.max(sample.finalized_offset);
    }
    latencies.sort_unstable();
    let nearest_rank =
        |percent: usize| millis(latencies[(percent * latencies.len()).div_ceil(100) - 1]);
    let elapsed_seconds = elapsed.as_secs_f64();
    Ok(Metrics {
        finalized_packages: expected,
        elapsed_seconds,
        finalized_tps: expected as f64 / elapsed_seconds,
        p95_latency_ms: nearest_rank(95),
        p99_latency_ms: nearest_rank(99),
    })
}

async fn submit<'a>(
    fleet: &Fleet,
    submissions: &'a [Submission],
    workers: usize,
    started: Instant,
) -> Result<HashMap<&'a str, Duration>> {
    stream::iter(submissions)
        .map(|submission| async move {
            let package = &submission.package;
            let command = fleet.publish_command(submission.via, &package.file);
            submission
                .submitted
                .set(started.elapsed())
                .expect("submit once");
            let output = tokio::process::Command::from(command)
                .kill_on_drop(true)
                .output()
                .await
                .context("run benchmark publisher")?;
            ensure!(
                output.status.success(),
                "submission of {} failed with {}",
                package.id,
                output.status
            );
            Ok((package.id.as_str(), started.elapsed()))
        })
        .buffer_unordered(workers)
        .try_collect()
        .await
}

async fn confirm(
    fleet: &Fleet,
    authority: &ValidatorSet,
    baseline: Block,
    started: Instant,
    pending: &mut HashMap<&str, Tracked<'_>>,
) -> Result<()> {
    let mut next_height = baseline.header.height + 1;
    let mut parent = baseline.hash();
    let mut remaining = pending.len();
    while remaining > 0 {
        let tips = fleet
            .running()
            .into_iter()
            .map(|index| fleet.tip(index))
            .collect::<FuturesUnordered<_>>()
            .collect::<Vec<_>>()
            .await;
        // A missing response is unresolved. Do not substitute a healthy node's tip.
        if let Some(tip) = tips
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .and_then(|tips| tips.into_iter().min())
        {
            while next_height <= tip {
                let block = fleet.check_block(next_height, authority).await;
                ensure!(
                    block.header.height == next_height && block.header.prev_hash == parent,
                    "benchmark block {next_height} does not extend the agreed history"
                );
                let root = common::merkle_root_for_encoding(
                    &block.transactions,
                    fleet.spec.consensus_params.consensus_encoding.as_deref(),
                )?;
                ensure!(
                    root == block.header.merkle_root,
                    "benchmark block commitment mismatch"
                );
                block.check_limits()?;
                let confirmed_at = started.elapsed();
                for record in block
                    .transactions
                    .iter()
                    .filter_map(Transaction::published_record)
                {
                    if let Some(tracked) = pending.get_mut(record.id.canonical().as_str()) {
                        tracked.observe(&record.content_hash, next_height, confirmed_at)?;
                        remaining -= 1;
                    }
                }
                parent = block.hash();
                next_height += 1;
            }
        }
        if remaining > 0 {
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
    Ok(())
}

pub(super) async fn run(fleet: &mut Fleet, authority: &ValidatorSet, config: Config) -> Result<()> {
    let validators = GENESIS_VALIDATORS + 1;
    ensure!(
        fleet.running().len() == validators,
        "benchmark requires all five nodes"
    );
    for index in 0..validators {
        fleet.wait_until_voting(index).await;
    }
    // Drain setup traffic and verify the new set can finalize with all five
    // nodes up. Exclude this warmup and archive construction from measurement.
    let warmup = fleet.publish_and_finalize(0, authority).await;
    fleet.wait_until_quiet().await;
    let baseline_height = fleet.tip(0).await.context("read benchmark baseline tip")?;
    let baseline = fleet.check_block(baseline_height, authority).await;
    ensure!(
        baseline_height >= warmup,
        "benchmark chain is behind warmup"
    );
    let submissions: Vec<_> = (0..config.packages)
        .map(|index| Submission {
            package: fleet.prepare_package(),
            via: index % validators,
            submitted: OnceLock::new(),
        })
        .collect();
    let mut tracked: HashMap<_, _> = submissions
        .iter()
        .map(|submission| {
            (
                submission.package.id.as_str(),
                Tracked {
                    content_hash: &submission.package.content_hash,
                    submitted: &submission.submitted,
                    confirmation: None,
                },
            )
        })
        .collect();
    let started = Instant::now();
    let result = tokio::time::timeout(STEP_TIMEOUT, async {
        tokio::try_join!(
            submit(fleet, &submissions, config.workers, started),
            confirm(fleet, authority, baseline, started, &mut tracked),
        )
    })
    .await;
    fleet.assert_alive();
    let (accepted, ()) = result.with_context(|| {
        let confirmed = tracked
            .values()
            .filter(|item| item.confirmation.is_some())
            .count();
        format!(
            "benchmark deadline elapsed with {confirmed}/{} finalized",
            config.packages
        )
    })??;
    let samples: Vec<_> = submissions
        .iter()
        .map(|submission| {
            let id = &submission.package.id;
            let (height, finalized_offset) = tracked[id.as_str()]
                .confirmation
                .context("missing finalization")?;
            Ok(Sample {
                package_id: id.clone(),
                submit_offset: *submission.submitted.get().context("missing submission")?,
                accepted_offset: *accepted.get(id.as_str()).context("missing acceptance")?,
                finalized_offset,
                height,
            })
        })
        .collect::<Result<_>>()?;
    let metrics = summarize(&samples, config.packages)?;
    let samples: Vec<_> = samples
        .iter()
        .map(|sample| {
            json!({
                "package_id": sample.package_id,
                "submitted_ms": millis(sample.submit_offset),
                "accepted_ms": millis(sample.accepted_offset),
                "finalized_ms": millis(sample.finalized_offset),
                "finality_latency_ms": millis(sample.finalized_offset - sample.submit_offset),
                "block_height": sample.height,
            })
        })
        .collect();
    let report = json!({
        "schema_version": 1,
        "git_revision": option_env!("CREG_NODE_GIT_REVISION"),
        "scope": "isolated_wasm_batch_with_stub_l1_and_ipfs",
        "validators": validators,
        "packages_submitted": config.packages,
        "packages_accepted": accepted.len(),
        "publisher_workers": config.workers,
        "baseline_height": baseline_height,
        "poll_interval_ms": POLL_INTERVAL.as_millis(),
        "metrics": metrics,
        "samples": samples,
    });
    let mut file =
        tempfile::NamedTempFile::new_in(config.report.parent().expect("validated path"))?;
    serde_json::to_writer_pretty(&mut file, &report)?;
    writeln!(file)?;
    file.persist_noclobber(&config.report)
        .context("save benchmark evidence")?;
    println!(
        "Five-validator benchmark: {} finalized, {:.3} TPS, p95 {:.1} ms, p99 {:.1} ms",
        metrics.finalized_packages,
        metrics.finalized_tps,
        metrics.p95_latency_ms,
        metrics.p99_latency_ms
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(index: usize, start_ms: u64, final_ms: u64) -> Sample {
        Sample {
            package_id: format!("npm:bench-{index}@1.0.0"),
            submit_offset: Duration::from_millis(start_ms),
            accepted_offset: Duration::from_millis(start_ms + 1),
            finalized_offset: Duration::from_millis(final_ms),
            height: 10,
        }
    }

    #[test]
    fn measures_the_whole_batch_and_uses_nearest_rank() {
        let samples: Vec<_> = (1..=100)
            .rev()
            .map(|i| sample(i, 100, 100 + i as u64))
            .collect();
        let metrics = summarize(&samples, 100).unwrap();
        assert_eq!(metrics.finalized_packages, 100);
        assert_eq!(metrics.elapsed_seconds, 0.2);
        assert_eq!(metrics.finalized_tps, 500.0);
        assert_eq!(metrics.p95_latency_ms, 95.0);
        assert_eq!(metrics.p99_latency_ms, 99.0);
    }

    #[test]
    fn refuses_incomplete_duplicate_and_invalid_measurements() {
        let valid = sample(1, 0, 500);
        let lone = summarize(std::slice::from_ref(&valid), 1).unwrap();
        assert_eq!(lone.p95_latency_ms, 500.0);
        assert_eq!(lone.p99_latency_ms, 500.0);
        assert!(summarize(&[], 0).is_err());
        assert!(summarize(std::slice::from_ref(&valid), 2).is_err());
        assert!(summarize(&[sample(1, 0, 500), valid], 2).is_err());
        assert!(summarize(&[sample(1, 500, 400)], 1).is_err());
    }

    #[test]
    fn counts_only_the_first_matching_canonical_publication() {
        let started = OnceLock::new();
        let mut package = Tracked {
            content_hash: "expected",
            submitted: &started,
            confirmation: None,
        };
        let at = Duration::from_millis(500);
        assert!(package.observe("expected", 9, at).is_err());
        started.set(Duration::from_millis(100)).unwrap();
        assert!(package.observe("different", 9, at).is_err());
        assert!(package.confirmation.is_none());
        package.observe("expected", 9, at).unwrap();
        assert!(package.observe("expected", 10, at).is_err());
        assert_eq!(package.confirmation, Some((9, at)));
    }
}
