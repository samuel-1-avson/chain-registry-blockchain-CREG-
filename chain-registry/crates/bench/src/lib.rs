//! CREG benchmark harness.
//!
//! Measures the parts of the system that have performance or security-relevant
//! cost — hashing, signatures (classical and hybrid post-quantum), AEAD,
//! key agreement, threshold encryption, Merkle construction/proofs, PBFT round
//! lifecycle, block/tx encoding, loopback network latency and disk I/O — and
//! records every run as machine-readable JSON with host and git provenance.
//!
//! Two properties matter for the numbers to be worth anything:
//!
//! 1. **Comparable**: results are compared against a stored baseline by
//!    [`report::compare`] with an explicit regression threshold, so a change can
//!    be judged rather than eyeballed.
//! 2. **Honest**: each metric records median/p95/coefficient of variation, and
//!    a debug-profile build is flagged instead of silently producing slow
//!    numbers.

pub mod alloc;
pub mod events;
pub mod hostinfo;
pub mod report;
pub mod stats;
pub mod suites;
pub mod tui;

use events::BenchEvent;
use serde::{Deserialize, Serialize};
use std::hint::black_box;
use std::sync::mpsc::Sender;
use std::time::Instant;

/// Bumped when the JSON shape changes in a way older baselines cannot satisfy.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Fast enough to run on every commit.
    Quick,
    /// Higher sample counts and the full KDF parameter set.
    Full,
}

impl Profile {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "quick" => Some(Self::Quick),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Full => "full",
        }
    }

    /// Iteration count for a timed operation.
    pub fn iters(self, quick: u64, full: u64) -> u64 {
        match self {
            Self::Quick => quick.max(1),
            Self::Full => full.max(1),
        }
    }

    /// Number of timed samples.
    pub fn samples(self, quick: usize, full: usize) -> usize {
        match self {
            Self::Quick => quick.max(3),
            Self::Full => full.max(5),
        }
    }

    /// Seconds of load before measuring. Laptop CPUs ramp to a higher, stable
    /// clock only after sustained load; without this the first of two identical
    /// runs reads 20-35% slower on every CPU-bound metric.
    pub fn stabilize_secs(self) -> u64 {
        match self {
            Self::Quick => 5,
            Self::Full => 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metric {
    /// Logical group, e.g. `crypto`.
    pub suite: String,
    /// Stable name within the suite, e.g. `ed25519_verify`.
    pub name: String,
    /// Unit of `value` and of every field in `stats`.
    pub unit: String,
    /// Mean of `stats`, in `unit`.
    pub value: f64,
    /// Operations per second, when the metric is per-operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ops_per_sec: Option<f64>,
    pub stats: stats::Stats,
    /// Free-form parameters (algorithm, key bits, payload size, ...).
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub meta: serde_json::Value,
}

impl Metric {
    /// `suite.name`, the key used for baseline comparison.
    pub fn key(&self) -> String {
        format!("{}.{}", self.suite, self.name)
    }
}

/// A correctness assertion recorded alongside the timings.
///
/// A fast implementation that accepts a forged signature is not a good result,
/// so cryptographic claims are checked rather than assumed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub suite: String,
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

impl Check {
    pub fn key(&self) -> String {
        format!("{}.{}", self.suite, self.name)
    }
}

/// Reference security parameters, recorded with the run for reporting.
///
/// These are published parameters from the cited standards, not a measurement
/// or a certification of this build.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyStrengthRow {
    pub algorithm: String,
    pub key_or_digest_bits: u64,
    /// Classical security level in bits, from the standard.
    pub classical_bits: u64,
    /// Post-quantum posture in words, because a single number would overclaim.
    pub quantum: String,
    pub notes: String,
    pub source: String,
}

/// A derived estimate (not a measurement) recorded with the run.
///
/// Keeping models in their own section means a modelled crack time can never be
/// mistaken for something the harness measured.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRow {
    pub name: String,
    pub unit: String,
    pub value: f64,
    /// What the number is derived from, stated explicitly.
    pub assumption: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunMeta {
    pub id: String,
    pub label: Option<String>,
    pub profile: String,
    pub started_at: String,
    pub duration_ms: u64,
    /// Seconds of CPU load applied before measuring (0 when skipped).
    #[serde(default)]
    pub stabilize_secs: u64,
    pub command: Vec<String>,
    pub host: hostinfo::HostInfo,
    pub git: hostinfo::GitInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResult {
    pub schema_version: u32,
    pub run: RunMeta,
    pub metrics: Vec<Metric>,
    pub checks: Vec<Check>,
    #[serde(default)]
    pub key_strength: Vec<KeyStrengthRow>,
    #[serde(default)]
    pub models: Vec<ModelRow>,
}

impl RunResult {
    pub fn metric(&self, key: &str) -> Option<&Metric> {
        self.metrics.iter().find(|m| m.key() == key)
    }

    pub fn regressions(&self, baseline: &RunResult, threshold_pct: f64) -> Vec<Comparison> {
        report::compare(baseline, self, threshold_pct)
    }
}

/// One baseline-vs-current row.
#[derive(Debug, Clone)]
pub struct Comparison {
    pub key: String,
    pub unit: String,
    pub baseline: f64,
    pub current: f64,
    /// current / baseline. Throughput-style units invert the meaning.
    pub ratio: f64,
    /// Largest coefficient of variation across the two runs, in percent.
    pub noise_pct: f64,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Improved,
    Stable,
    Regressed,
    /// The change is inside the metric's own run-to-run noise, so the gate
    /// cannot tell a real movement from variance.
    Unstable,
    /// Present in only one of the two runs.
    New,
    Removed,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Improved => "improved",
            Self::Stable => "stable",
            Self::Regressed => "REGRESSED",
            Self::Unstable => "unstable",
            Self::New => "new",
            Self::Removed => "removed",
        }
    }
}

/// Accumulates metrics and checks while suites run.
pub struct Ctx {
    pub profile: Profile,
    pub metrics: Vec<Metric>,
    pub checks: Vec<Check>,
    pub key_strength: Vec<KeyStrengthRow>,
    pub models: Vec<ModelRow>,
    /// Optional HTTP endpoint for the network suite.
    pub node_url: Option<String>,
    /// A captured block to replay through the import suite instead of a
    /// generated one. Loaded and merkle-checked by the CLI.
    pub replay: Option<common::Block>,
    /// Write the generated import block here, so it can be replayed later and
    /// so `--block-file` has a schema to copy.
    pub dump_block: Option<std::path::PathBuf>,
    /// Optional live viewer. Metrics and checks are copied here after they are
    /// recorded, so an observer can never change what was measured.
    pub events: Option<Sender<BenchEvent>>,
}

impl Ctx {
    pub fn new(profile: Profile, node_url: Option<String>) -> Self {
        Self {
            profile,
            metrics: Vec::new(),
            checks: Vec::new(),
            key_strength: Vec::new(),
            models: Vec::new(),
            node_url,
            replay: None,
            dump_block: None,
            events: None,
        }
    }

    /// Publish one event to a live viewer, if any.
    pub fn emit(&self, event: BenchEvent) {
        events::emit(&self.events, event);
    }

    /// Progress line: to the event stream when someone is watching, otherwise
    /// to stderr. A TUI run must not get stray writes that corrupt the screen.
    pub fn note(&self, message: impl Into<String>) {
        let message = message.into();
        match &self.events {
            Some(_) => self.emit(BenchEvent::Note { message }),
            None => eprintln!("{message}"),
        }
    }

    /// Copy a freshly recorded metric to the viewer.
    fn emit_metric(
        &self,
        suite: &str,
        name: &str,
        unit: &str,
        stats: &stats::Stats,
        per_sec: Option<f64>,
    ) {
        if self.events.is_none() {
            return;
        }
        self.emit(BenchEvent::Metric {
            suite: suite.to_string(),
            name: name.to_string(),
            unit: unit.to_string(),
            value: stats.mean,
            per_sec,
            cv_pct: stats.cv_pct,
            n: stats.n,
            median: stats.median,
            p95: stats.p95,
            min: stats.min,
            max: stats.max,
            stddev: stats.stddev,
        });
    }

    /// Time a per-operation closure. `iters` calls are timed per sample and the
    /// result is normalised to nanoseconds per operation.
    pub fn time<F>(
        &mut self,
        suite: &str,
        name: &str,
        iters: u64,
        samples: usize,
        mut f: F,
    ) -> stats::Stats
    where
        F: FnMut(),
    {
        let iters = iters.max(1);
        let samples = samples.max(3);

        // Warm up: page in, JIT-free but branch-predictor and cache warm.
        for _ in 0..iters {
            f();
        }

        let mut per_op = Vec::with_capacity(samples);
        for _ in 0..samples {
            let start = Instant::now();
            for _ in 0..iters {
                f();
            }
            let elapsed_ns = start.elapsed().as_nanos() as f64;
            per_op.push(elapsed_ns / iters as f64);
        }

        let summary = stats::summarize(&per_op);
        let ops_per_sec = (summary.mean > 0.0).then(|| 1e9 / summary.mean);
        self.metrics.push(Metric {
            suite: suite.to_string(),
            name: name.to_string(),
            unit: "ns/op".to_string(),
            value: summary.mean,
            ops_per_sec,
            stats: summary.clone(),
            meta: serde_json::Value::Null,
        });
        self.emit_metric(suite, name, "ns/op", &summary, ops_per_sec);
        summary
    }

    /// Record a distribution the caller already measured.
    ///
    /// A concurrency benchmark has no single closure to time: N client threads
    /// each produce their own per-request latency, and the number that matters
    /// is the tail (p95), not one batch mean. The caller collects raw
    /// per-operation values in nanoseconds and hands them over here.
    pub fn record_distribution(
        &mut self,
        suite: &str,
        name: &str,
        unit: &str,
        per_op_ns: Vec<f64>,
    ) -> stats::Stats {
        let summary = stats::summarize(&per_op_ns);
        let ops_per_sec = (summary.mean > 0.0).then(|| 1e9 / summary.mean);
        self.metrics.push(Metric {
            suite: suite.to_string(),
            name: name.to_string(),
            unit: unit.to_string(),
            value: summary.mean,
            ops_per_sec,
            stats: summary.clone(),
            meta: serde_json::Value::Null,
        });
        self.emit_metric(suite, name, unit, &summary, ops_per_sec);
        summary
    }

    /// Time a closure that reports how many bytes it moved per call. The
    /// recorded value is MiB/s, which is the only sensible unit for I/O and
    /// bulk AEAD.
    pub fn throughput<F>(
        &mut self,
        suite: &str,
        name: &str,
        iters: u64,
        samples: usize,
        mut f: F,
    ) -> stats::Stats
    where
        F: FnMut() -> usize,
    {
        let iters = iters.max(1);
        let samples = samples.max(3);

        for _ in 0..iters {
            black_box(f());
        }

        let mut mib_per_sec = Vec::with_capacity(samples);
        for _ in 0..samples {
            let mut bytes: u128 = 0;
            let start = Instant::now();
            for _ in 0..iters {
                bytes += f() as u128;
            }
            let elapsed_s = start.elapsed().as_secs_f64().max(f64::MIN_POSITIVE);
            mib_per_sec.push((bytes as f64 / (1024.0 * 1024.0)) / elapsed_s);
        }

        let summary = stats::summarize(&mib_per_sec);
        self.metrics.push(Metric {
            suite: suite.to_string(),
            name: name.to_string(),
            unit: "MiB/s".to_string(),
            value: summary.mean,
            ops_per_sec: None,
            stats: summary.clone(),
            meta: serde_json::Value::Null,
        });
        self.emit_metric(suite, name, "MiB/s", &summary, None);
        summary
    }

    /// Attach parameters to the most recent metric.
    pub fn annotate(&mut self, meta: serde_json::Value) {
        let Some(metric) = self.metrics.last_mut() else {
            return;
        };
        metric.meta = meta.clone();
        let suite = metric.suite.clone();
        let name = metric.name.clone();
        if self.events.is_some() {
            let text = serde_json::to_string_pretty(&meta).unwrap_or_default();
            self.emit(BenchEvent::MetricMeta {
                suite,
                name,
                meta: text,
            });
        }
    }

    pub fn check(&mut self, suite: &str, name: &str, passed: bool, detail: impl Into<String>) {
        let detail = detail.into();
        self.checks.push(Check {
            suite: suite.to_string(),
            name: name.to_string(),
            passed,
            detail: detail.clone(),
        });
        if self.events.is_some() {
            self.emit(BenchEvent::Check {
                suite: suite.to_string(),
                name: name.to_string(),
                passed,
                detail,
            });
        }
    }

    /// Record a single measured scalar (no repeated sampling), e.g. an entropy
    /// estimate over one 1 MiB sample.
    pub fn scalar(
        &mut self,
        suite: &str,
        name: &str,
        unit: &str,
        value: f64,
        meta: serde_json::Value,
    ) {
        let stats = stats::Stats {
            n: 1,
            mean: value,
            median: value,
            p95: value,
            min: value,
            max: value,
            stddev: 0.0,
            cv_pct: 0.0,
        };
        self.emit_metric(suite, name, unit, &stats, None);
        self.metrics.push(Metric {
            suite: suite.to_string(),
            name: name.to_string(),
            unit: unit.to_string(),
            value,
            ops_per_sec: None,
            stats,
            meta,
        });
    }

    pub fn push_key_strength(&mut self, row: KeyStrengthRow) {
        self.key_strength.push(row);
    }

    pub fn push_model(
        &mut self,
        name: impl Into<String>,
        unit: impl Into<String>,
        value: f64,
        assumption: impl Into<String>,
    ) {
        self.models.push(ModelRow {
            name: name.into(),
            unit: unit.into(),
            value,
            assumption: assumption.into(),
        });
    }

    pub fn failed_checks(&self) -> usize {
        self.checks.iter().filter(|c| !c.passed).count()
    }
}

/// `black_box` is re-exported so suites can mark inputs/outputs without each
/// importing `std::hint` (and so the intent is visible at call sites).
pub use std::hint::black_box as bb;

/// Hold a core busy for `seconds` so the CPU reaches a steady clock before
/// measurement starts.
///
/// This is not cosmetic. Two identical runs on a laptop differed by 20-35% on
/// every CPU-bound primitive when the first started from an idle power state,
/// while each run's own CV stayed under 10%. Stabilising trades a few seconds of
/// wall clock for numbers that can actually be compared.
///
/// One thread, deliberately: the suites are overwhelmingly single-threaded, and
/// an all-core burn pushes a laptop into thermal throttling that the measurements
/// then inherit — steady state at a lower clock, not steady state at the clock
/// the benchmarks actually run at.
pub fn stabilize_for(seconds: u64) {
    if seconds == 0 {
        return;
    }
    let deadline = Instant::now() + std::time::Duration::from_secs(seconds);
    let buffer = vec![0x5Au8; 1024];
    while Instant::now() < deadline {
        for _ in 0..64 {
            black_box(common::sha256(black_box(buffer.as_slice())));
        }
    }
}
