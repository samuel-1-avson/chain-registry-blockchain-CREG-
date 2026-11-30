//! Bounded subprocess execution (audit finding 11).
//!
//! Every Docker or helper invocation runs with a deadline and an output-byte
//! cap. A command that exceeds its deadline is killed rather than left to
//! block the runtime controller.

use anyhow::{Context, Result};
use std::ffi::OsStr;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

pub const STATUS_DEADLINE: Duration = Duration::from_secs(10);
pub const STOP_DEADLINE: Duration = Duration::from_secs(120);
pub const START_DEADLINE: Duration = Duration::from_secs(600);
pub const DEFAULT_OUTPUT_CAP: usize = 1024 * 1024;

pub fn background_command(program: impl AsRef<OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut command = Command::new(program);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    command
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// Output beyond the byte cap was discarded.
    pub truncated: bool,
}

impl BoundedOutput {
    /// Short, single-line stderr suitable for an error message.
    pub fn stderr_summary(&self) -> String {
        let text: String = self
            .stderr
            .lines()
            .filter(|line| !line.trim().is_empty())
            .last()
            .unwrap_or("")
            .chars()
            .filter(|ch| !ch.is_control())
            .take(400)
            .collect();
        if text.is_empty() {
            format!(
                "exit code {}",
                self.code.map_or("unknown".into(), |c| c.to_string())
            )
        } else {
            text
        }
    }
}

async fn read_capped<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                if room < n {
                    truncated = true;
                }
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
    (kept, truncated)
}

/// Run `program args…` with a deadline, keeping at most `cap` bytes of each stream.
pub async fn run_bounded<I, S>(
    program: &str,
    args: I,
    deadline: Duration,
    cap: usize,
) -> Result<BoundedOutput>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = background_command(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .with_context(|| format!("could not start {program}"))?;
    let stdout = child.stdout.take().context("stdout unavailable")?;
    let stderr = child.stderr.take().context("stderr unavailable")?;
    let work = async {
        let ((out, out_trunc), (err, err_trunc), status) = tokio::join!(
            read_capped(stdout, cap),
            read_capped(stderr, cap),
            child.wait()
        );
        (out, err, out_trunc || err_trunc, status)
    };
    match tokio::time::timeout(deadline, work).await {
        Ok((out, err, truncated, status)) => {
            let status = status.with_context(|| format!("{program} did not exit cleanly"))?;
            Ok(BoundedOutput {
                success: status.success(),
                code: status.code(),
                stdout: String::from_utf8_lossy(&out).into_owned(),
                stderr: String::from_utf8_lossy(&err).into_owned(),
                truncated,
            })
        }
        Err(_) => {
            // `kill_on_drop` also covers this, but kill explicitly so the
            // process is gone before the error is reported.
            let _ = child.start_kill();
            anyhow::bail!(
                "{program} did not finish within {}s and was stopped",
                deadline.as_secs()
            )
        }
    }
}

/// `docker --version`, cached so status polling does not relaunch it.
pub async fn docker_available() -> bool {
    static CACHE: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
    const TTL: Duration = Duration::from_secs(60);
    if let Ok(guard) = CACHE.lock() {
        if let Some((at, ok)) = *guard {
            if at.elapsed() < TTL {
                return ok;
            }
        }
    }
    let ok = run_bounded("docker", ["--version"], Duration::from_secs(5), 4096)
        .await
        .is_ok_and(|out| out.success);
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((Instant::now(), ok));
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> (&'static str, Vec<String>) {
        if cfg!(windows) {
            ("cmd", vec!["/C".into(), script.into()])
        } else {
            ("sh", vec!["-c".into(), script.into()])
        }
    }

    #[tokio::test]
    async fn bounded_command_kills_on_deadline() {
        let (program, args) = if cfg!(windows) {
            (
                "powershell",
                vec![
                    "-NoProfile".into(),
                    "-Command".into(),
                    "Start-Sleep -Seconds 30".into(),
                ],
            )
        } else {
            ("sh", vec!["-c".to_string(), "sleep 30".to_string()])
        };
        let started = Instant::now();
        let err = run_bounded(program, args, Duration::from_millis(500), 1024)
            .await
            .expect_err("must time out");
        assert!(err.to_string().contains("did not finish"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn bounded_command_caps_output_and_reports_failure() {
        let (program, args) = shell("echo 0123456789012345678901234567890123456789 && exit 3");
        let out = run_bounded(program, args, Duration::from_secs(20), 16)
            .await
            .expect("runs");
        assert!(!out.success);
        assert_eq!(out.code, Some(3));
        assert_eq!(out.stdout.len(), 16);
        assert!(out.truncated);
    }
}
