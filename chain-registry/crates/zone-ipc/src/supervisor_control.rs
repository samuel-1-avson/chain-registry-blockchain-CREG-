//! Versioned lifecycle files for `creg-node-supervisor` (Validator Desktop
//! audit finding 4).
//!
//! The supervisor already owns and contains its four zone children. These
//! files let local operator tools observe and stop it without being its parent
//! process, so a console restart can reattach to a running supervisor:
//!
//! - `supervisor-status.json` (sibling of the operator key bundle) is written
//!   atomically by the supervisor at every phase change and as a heartbeat.
//! - `supervisor-stop.json` is written by an operator tool and names the
//!   `instance_id` it observed. The supervisor drains its zones and exits only
//!   when the request names its own instance, so a stale request cannot stop
//!   a later run.
//!
//! Both files live in the operator key bundle's directory, which the
//! supervisor creates owner-only, so they carry the same local trust boundary
//! as the key bundle itself. They contain no key material.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const STATUS_SCHEMA: &str = "creg.supervisor-status.v1";
pub const STOP_SCHEMA: &str = "creg.supervisor-stop-request.v1";
pub const STATUS_FILE_NAME: &str = "supervisor-status.json";
pub const STOP_FILE_NAME: &str = "supervisor-stop.json";
/// The supervisor refreshes its status at least this often while running.
pub const HEARTBEAT_INTERVAL_MS: i64 = 2_000;
/// A status older than this is no longer evidence of a live supervisor.
pub const LIVENESS_WINDOW_MS: i64 = 10_000;
const MAX_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorPhaseV1 {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorZoneV1 {
    pub name: String,
    pub pid: Option<u32>,
    pub running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorStatusV1 {
    pub schema: String,
    pub instance_id: String,
    pub pid: u32,
    pub node_id: String,
    pub started_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
    pub phase: SupervisorPhaseV1,
    pub zones: Vec<SupervisorZoneV1>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorStopRequestV1 {
    pub schema: String,
    pub instance_id: String,
    pub requested_at_unix_ms: i64,
}

fn sibling(path: &Path, name: &str) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from(name), |dir| dir.join(name))
}

/// Status file location for a supervisor that writes `operator_key_file`.
pub fn status_path(operator_key_file: &Path) -> PathBuf {
    sibling(operator_key_file, STATUS_FILE_NAME)
}

/// Stop-request file location next to a status file.
pub fn stop_path(status_file: &Path) -> PathBuf {
    sibling(status_file, STOP_FILE_NAME)
}

pub fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

pub fn new_instance_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    hex::encode(bytes)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("lifecycle file path needs a parent directory")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("lifecycle file path needs a file name")?;
    let tmp = dir.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        new_instance_id()
    ));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("replace {}", path.display()));
    }
    Ok(())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let meta =
        std::fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("{} must be a regular file", path.display());
    }
    if meta.len() > MAX_FILE_BYTES {
        bail!("{} exceeds {MAX_FILE_BYTES} bytes", path.display());
    }
    std::fs::read(path).with_context(|| format!("read {}", path.display()))
}

pub fn write_status(path: &Path, status: &SupervisorStatusV1) -> Result<()> {
    if status.schema != STATUS_SCHEMA {
        bail!("unsupported supervisor status schema '{}'", status.schema);
    }
    write_atomic(path, &serde_json::to_vec_pretty(status)?)
}

pub fn read_status(path: &Path) -> Result<SupervisorStatusV1> {
    let status: SupervisorStatusV1 =
        serde_json::from_slice(&read_bounded(path)?).context("decode supervisor status")?;
    if status.schema != STATUS_SCHEMA {
        bail!("unsupported supervisor status schema '{}'", status.schema);
    }
    Ok(status)
}

/// Whether `status` still describes a running supervisor at `now_ms`.
pub fn is_live(status: &SupervisorStatusV1, now_ms: i64) -> bool {
    matches!(
        status.phase,
        SupervisorPhaseV1::Starting | SupervisorPhaseV1::Running | SupervisorPhaseV1::Stopping
    ) && now_ms.saturating_sub(status.updated_at_unix_ms) <= LIVENESS_WINDOW_MS
}

/// Ask the supervisor instance `instance_id` to drain its zones and exit.
pub fn request_stop(status_file: &Path, instance_id: &str) -> Result<()> {
    if instance_id.is_empty() {
        bail!("a stop request must name a supervisor instance");
    }
    let request = SupervisorStopRequestV1 {
        schema: STOP_SCHEMA.to_string(),
        instance_id: instance_id.to_string(),
        requested_at_unix_ms: now_unix_ms(),
    };
    write_atomic(&stop_path(status_file), &serde_json::to_vec(&request)?)
}

/// Supervisor side: consume a pending stop request. Returns `true` only when
/// the request names `instance_id`; requests for another instance are removed.
pub fn take_stop_request(status_file: &Path, instance_id: &str) -> Result<bool> {
    let path = stop_path(status_file);
    if !path.exists() {
        return Ok(false);
    }
    let parsed = read_bounded(&path)
        .ok()
        .and_then(|raw| serde_json::from_slice::<SupervisorStopRequestV1>(&raw).ok());
    let _ = std::fs::remove_file(&path);
    Ok(parsed.is_some_and(|r| r.schema == STOP_SCHEMA && r.instance_id == instance_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(phase: SupervisorPhaseV1, updated: i64) -> SupervisorStatusV1 {
        SupervisorStatusV1 {
            schema: STATUS_SCHEMA.into(),
            instance_id: "abc".into(),
            pid: 42,
            node_id: "validator-01".into(),
            started_at_unix_ms: 1_000,
            updated_at_unix_ms: updated,
            phase,
            zones: vec![SupervisorZoneV1 {
                name: "gateway".into(),
                pid: Some(43),
                running: true,
            }],
            detail: None,
        }
    }

    #[test]
    fn status_round_trips_next_to_the_key_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("operator-ipc-keys.json");
        let path = status_path(&key);
        assert_eq!(path, dir.path().join(STATUS_FILE_NAME));
        let written = status(SupervisorPhaseV1::Running, 5_000);
        write_status(&path, &written).unwrap();
        assert_eq!(read_status(&path).unwrap(), written);
        // No temporary files are left behind.
        let leftovers = std::fs::read_dir(dir.path())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn liveness_needs_an_active_phase_and_a_fresh_heartbeat() {
        assert!(is_live(&status(SupervisorPhaseV1::Running, 10_000), 15_000));
        assert!(!is_live(
            &status(SupervisorPhaseV1::Running, 10_000),
            10_000 + LIVENESS_WINDOW_MS + 1
        ));
        assert!(!is_live(
            &status(SupervisorPhaseV1::Stopped, 10_000),
            10_001
        ));
        assert!(!is_live(&status(SupervisorPhaseV1::Failed, 10_000), 10_001));
    }

    #[test]
    fn stop_requests_only_stop_the_named_instance() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STATUS_FILE_NAME);
        assert!(!take_stop_request(&path, "abc").unwrap());

        request_stop(&path, "old-instance").unwrap();
        assert!(
            !take_stop_request(&path, "abc").unwrap(),
            "stale request ignored"
        );
        assert!(!stop_path(&path).exists(), "stale request removed");

        request_stop(&path, "abc").unwrap();
        assert!(take_stop_request(&path, "abc").unwrap());
        assert!(!stop_path(&path).exists());
        assert!(request_stop(&path, "").is_err());
    }

    #[test]
    fn unknown_schemas_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STATUS_FILE_NAME);
        let mut s = status(SupervisorPhaseV1::Running, 1);
        s.schema = "creg.supervisor-status.v2".into();
        assert!(write_status(&path, &s).is_err());
        std::fs::write(&path, serde_json::to_vec(&s).unwrap()).unwrap();
        assert!(read_status(&path).is_err());
    }
}
