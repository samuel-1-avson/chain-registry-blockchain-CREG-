//! Live event stream from the harness to a viewer.
//!
//! The measurement path must stay identical whether or not anyone is watching,
//! so events are emitted *after* a metric or check is recorded, carry a compact
//! copy, and are sent on an unbounded channel that never blocks the harness. If
//! the receiver is gone the send is ignored.
//!
//! This is deliberately not a metrics framework: it exists so a terminal
//! dashboard can show progress while an eight-minute full run is in flight.

use std::sync::mpsc::Sender;

/// One thing that happened during a run, in the order it happened.
#[derive(Debug, Clone)]
pub enum BenchEvent {
    /// A run began: how many suites it will cover.
    RunStarted { profile: String, suites: usize },
    /// A suite began; `index` is 1-based and `total` counts the planned suites.
    SuiteStarted {
        name: String,
        index: usize,
        total: usize,
    },
    /// A metric was recorded (value is in `unit`: ns/op, MiB/s, or a scalar unit).
    Metric {
        suite: String,
        name: String,
        unit: String,
        value: f64,
        per_sec: Option<f64>,
        cv_pct: f64,
        n: usize,
        median: f64,
        p95: f64,
        min: f64,
        max: f64,
        stddev: f64,
    },
    /// The parameters attached to the metric that was just recorded.
    MetricMeta {
        suite: String,
        name: String,
        /// Pretty-printed JSON, ready to display.
        meta: String,
    },
    /// Free-form progress line that would otherwise be printed to stderr.
    Note { message: String },
    /// A correctness check completed.
    Check {
        suite: String,
        name: String,
        passed: bool,
        detail: String,
    },
    /// A suite finished, with its wall time.
    SuiteFinished {
        name: String,
        index: usize,
        total: usize,
        elapsed_ms: f64,
    },
    /// The run finished and was persisted.
    RunFinished {
        metrics: usize,
        checks: usize,
        failed: usize,
        duration_ms: u64,
        path: String,
    },
    /// The run aborted; the viewer should show this instead of hanging.
    Failed { message: String },
}

/// Send an event if anyone is listening. Never blocks, never panics.
pub fn emit(sender: &Option<Sender<BenchEvent>>, event: BenchEvent) {
    if let Some(sender) = sender {
        let _ = sender.send(event);
    }
}
