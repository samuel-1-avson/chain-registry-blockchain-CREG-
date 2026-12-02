//! Out-of-band behaviour telemetry (P3-01, SBX-11).
//!
//! Package stdout/stderr are package-controlled and can forge or suppress
//! telemetry. A `BehaviourTracer` observes the execution from outside the jail
//! and returns host-owned events. The only implementation today is
//! `NsjailLogTracer`, which reads nsjail's host-only log; P3-02 adds the strace
//! tracer behind the same trait.

use super::nsjail::{parse_nsjail_log, MAX_NSJAIL_LOG_BYTES};
use super::schema::{RawKernelEvent, MAX_KERNEL_EVENTS};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Host-owned telemetry collected for one sandbox phase.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TracerOutput {
    pub events: Vec<RawKernelEvent>,
    /// True when a byte or event cap trimmed the observation.
    pub truncated: bool,
}

/// A tracer observes a sandboxed process without trusting its stdio.
pub trait BehaviourTracer: Send {
    fn name(&self) -> &'static str;

    /// Apply any process-level preparation (for example wrapping the command
    /// with strace). Trait default keeps the nsjail command unchanged.
    fn prepare(&mut self, _command: &mut tokio::process::Command) -> Result<()> {
        Ok(())
    }

    /// Read and parse the host-owned telemetry produced by this phase.
    fn collect(&mut self) -> Result<TracerOutput>;
}

/// Reads nsjail's `--log` file, which lives outside every jail mount.
pub struct NsjailLogTracer {
    path: PathBuf,
    max_bytes: usize,
}

impl NsjailLogTracer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: MAX_NSJAIL_LOG_BYTES,
        }
    }

    pub fn with_max_bytes(path: impl Into<PathBuf>, max_bytes: usize) -> Self {
        Self {
            path: path.into(),
            max_bytes,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl BehaviourTracer for NsjailLogTracer {
    fn name(&self) -> &'static str {
        "nsjail-log"
    }

    fn collect(&mut self) -> Result<TracerOutput> {
        let metadata = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(TracerOutput::default())
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("stat tracer log {}", self.path.display()))
            }
        };
        let file_len = metadata.len() as usize;
        let mut bytes = Vec::with_capacity(file_len.min(self.max_bytes));
        {
            use std::io::Read;
            let file = std::fs::File::open(&self.path)
                .with_context(|| format!("open tracer log {}", self.path.display()))?;
            file.take(self.max_bytes as u64)
                .read_to_end(&mut bytes)
                .with_context(|| format!("read tracer log {}", self.path.display()))?;
        }
        let text = String::from_utf8_lossy(&bytes);
        let events = parse_nsjail_log(&text);
        // parse_nsjail_log caps at MAX_KERNEL_EVENTS; count the source lines so
        // a trimmed event list is never reported as complete telemetry.
        let event_cap_hit = text
            .lines()
            .filter(|line| line.contains("terminated with signal: SIGSYS"))
            .count()
            > MAX_KERNEL_EVENTS;
        Ok(TracerOutput {
            events,
            truncated: file_len > self.max_bytes || event_cap_hit,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log(name: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn nsjail_log_tracer_returns_host_owned_events() {
        let path = temp_log(
            "creg-p301-tracer.log",
            "[I][t] pid=7 terminated with signal: SIGSYS (31)\n",
        );
        let mut tracer = NsjailLogTracer::new(&path);
        assert_eq!(tracer.name(), "nsjail-log");
        let output = tracer.collect().unwrap();
        assert!(!output.truncated);
        assert_eq!(output.events.len(), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn nsjail_log_tracer_marks_a_byte_cap_as_truncated() {
        let path = temp_log("creg-p301-tracer-cap.log", "[I][t] nothing\n");
        let mut tracer = NsjailLogTracer::with_max_bytes(&path, 4);
        let output = tracer.collect().unwrap();
        assert!(output.truncated);
        let _ = std::fs::remove_file(path);
    }
}
