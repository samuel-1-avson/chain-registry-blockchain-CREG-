//! cgroup v2 detection and per-run scope creation for Tier 2 (P2-05, SBX-09).
//!
//! nsjail 3.4's `--cgroup_*` flags are cgroup v1 only: they write
//! `memory.oom_control` and similar files, so they abort on the cgroup v2
//! hosts used by the validator fleet. When the validator has a delegated
//! cgroup v2 subtree, this module creates a child scope, applies memory, swap,
//! CPU and PID limits there, and lets the nsjail wrapper move itself into the
//! scope before exec'ing nsjail. Without a delegated cgroup the caller keeps
//! the `RLIMIT_AS`/`rlimit_nproc` backstops and readiness reports why cgroup
//! limits are unavailable.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";
pub const CGROUP_MEM_MAX_BYTES: u64 = 512 * 1024 * 1024;
pub const CGROUP_MEM_SWAP_MAX_BYTES: u64 = 0;
pub const CGROUP_CPU_MS_PER_SEC: u64 = 1000;
pub const CGROUP_PIDS_MAX: u32 = 64;

static SCOPE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Result of probing the cgroup v2 mount and the current process's delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupV2Status {
    pub delegated: bool,
    pub mount: String,
    pub controllers: Vec<String>,
    pub reason: String,
}

impl Default for CgroupV2Status {
    fn default() -> Self {
        Self {
            delegated: false,
            mount: CGROUP_V2_ROOT.to_string(),
            controllers: Vec::new(),
            reason: "not probed".to_string(),
        }
    }
}

impl CgroupV2Status {
    /// Compact, operator-readable form included in the sandbox health note.
    pub fn summary(&self) -> String {
        if self.delegated {
            format!(
                "delegated at {} (controllers: {})",
                self.mount,
                self.controllers.join(",")
            )
        } else {
            format!("unavailable: {}", self.reason)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupLimits {
    pub memory_max_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub cpu_ms_per_sec: u64,
    pub pids_max: u32,
}

impl CgroupLimits {
    pub fn for_memory_mb(memory_mb: u32) -> Self {
        Self {
            memory_max_bytes: u64::from(memory_mb.max(64)) * 1024 * 1024,
            memory_swap_max_bytes: CGROUP_MEM_SWAP_MAX_BYTES,
            cpu_ms_per_sec: CGROUP_CPU_MS_PER_SEC,
            pids_max: CGROUP_PIDS_MAX,
        }
    }
}

impl Default for CgroupLimits {
    fn default() -> Self {
        Self::for_memory_mb(512)
    }
}

/// Detect cgroup v2 at the standard mount and report whether the current
/// validator process can create a child scope with the controllers we need.
pub fn detect_cgroup_v2() -> CgroupV2Status {
    detect_cgroup_v2_at(Path::new(CGROUP_V2_ROOT))
}

/// Testable detection entry point. `root` is normally `/sys/fs/cgroup`; tests
/// pass a temporary directory with the same files.
pub fn detect_cgroup_v2_at(root: &Path) -> CgroupV2Status {
    let controllers_path = root.join("cgroup.controllers");
    let controllers_raw = match fs::read_to_string(&controllers_path) {
        Ok(raw) => raw,
        Err(_) => {
            return CgroupV2Status {
                mount: root.display().to_string(),
                reason: "cgroup v2 is not mounted".to_string(),
                ..CgroupV2Status::default()
            };
        }
    };
    let controllers: Vec<String> = controllers_raw
        .split_whitespace()
        .map(std::string::ToString::to_string)
        .collect();
    let missing: Vec<&str> = ["memory", "pids", "cpu"]
        .into_iter()
        .filter(|needed| !controllers.iter().any(|c| c == needed))
        .collect();
    if !missing.is_empty() {
        return CgroupV2Status {
            mount: root.display().to_string(),
            controllers,
            reason: format!("missing controllers: {}", missing.join(",")),
            ..CgroupV2Status::default()
        };
    }

    let current = current_cgroup_dir(root);
    let subtree = current.join("cgroup.subtree_control");
    let procs = current.join("cgroup.procs");
    if !is_writable(&subtree) || !is_writable(&procs) {
        return CgroupV2Status {
            mount: root.display().to_string(),
            controllers,
            reason: format!(
                "cgroup subtree is not delegated to this process ({})",
                current.display()
            ),
            ..CgroupV2Status::default()
        };
    }

    CgroupV2Status {
        delegated: true,
        mount: root.display().to_string(),
        controllers,
        reason: "delegated".to_string(),
    }
}

/// A delegated cgroup v2 child scope. Its `cgroup.procs` file is written by the
/// pre-exec shell wrapper, so the nsjail process and all descendants inherit
/// the limits.
#[derive(Debug)]
pub struct CgroupV2Scope {
    dir: PathBuf,
    procs: PathBuf,
}

impl CgroupV2Scope {
    /// Returns `Ok(None)` when cgroup v2 is unavailable/not delegated. A
    /// delegated mount that cannot create the scope also falls back (with a
    /// warning) instead of failing the package run: memory/PID backstops
    /// remain in force.
    pub fn try_create(limits: CgroupLimits) -> Option<Self> {
        Self::try_create_at(Path::new(CGROUP_V2_ROOT), limits)
    }

    fn try_create_at(root: &Path, limits: CgroupLimits) -> Option<Self> {
        let status = detect_cgroup_v2_at(root);
        if !status.delegated {
            return None;
        }
        let current = current_cgroup_dir(root);
        match Self::create_in(&current, limits) {
            Ok(scope) => Some(scope),
            Err(error) => {
                tracing::warn!(
                    "cgroup v2 is delegated but the sandbox scope could not be created: {error:#}"
                );
                None
            }
        }
    }

    fn create_in(current: &Path, limits: CgroupLimits) -> Result<Self> {
        enable_controllers(current, &["memory", "pids", "cpu"])?;
        let name = format!(
            "creg-sandbox-{}-{}",
            std::process::id(),
            SCOPE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let dir = current.join(name);
        fs::create_dir(&dir).with_context(|| format!("create cgroup scope {}", dir.display()))?;
        let procs = dir.join("cgroup.procs");
        let result = (|| -> Result<()> {
            write_limit(&dir.join("memory.max"), limits.memory_max_bytes)?;
            write_limit(&dir.join("memory.swap.max"), limits.memory_swap_max_bytes)?;
            write_limit(&dir.join("pids.max"), u64::from(limits.pids_max))?;
            let period = 100_000u64;
            let quota = limits.cpu_ms_per_sec.saturating_mul(period) / 1000;
            write_text(&dir.join("cpu.max"), &format!("{quota} {period}"))?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_dir(&dir);
            return Err(error);
        }
        Ok(Self { dir, procs })
    }

    pub fn procs(&self) -> &Path {
        &self.procs
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for CgroupV2Scope {
    fn drop(&mut self) {
        // cgroup.kill also handles descendants that escaped nsjail's process
        // tree; the directory can only be removed after they are gone.
        if let Ok(mut file) = OpenOptions::new()
            .write(true)
            .open(self.dir.join("cgroup.kill"))
        {
            let _ = file.write_all(b"1\n");
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

fn current_cgroup_dir(root: &Path) -> PathBuf {
    // Unit tests pass a temporary root; only the production mount follows the
    // validator's own cgroup path from /proc.
    if root != Path::new(CGROUP_V2_ROOT) {
        return root.to_path_buf();
    }
    let Ok(raw) = fs::read_to_string("/proc/self/cgroup") else {
        return root.to_path_buf();
    };
    let Some(path) = raw.lines().find_map(|line| line.strip_prefix("0::")) else {
        return root.to_path_buf();
    };
    let relative = path.trim_start_matches('/');
    if relative.is_empty() {
        root.to_path_buf()
    } else {
        root.join(relative)
    }
}

fn enable_controllers(current: &Path, needed: &[&str]) -> Result<()> {
    let path = current.join("cgroup.subtree_control");
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let missing: Vec<&str> = needed
        .iter()
        .copied()
        .filter(|name| !existing.split_whitespace().any(|present| present == *name))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let request = missing
        .iter()
        .map(|name| format!("+{name}"))
        .collect::<Vec<_>>()
        .join(" ");
    write_text(&path, &request)
        .with_context(|| format!("enable cgroup controllers in {}", path.display()))
}

fn write_limit(path: &Path, value: u64) -> Result<()> {
    write_text(path, &value.to_string())
}

fn write_text(path: &Path, value: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("open cgroup file {}", path.display()))?;
    file.write_all(value.as_bytes())
        .with_context(|| format!("write cgroup file {}", path.display()))?;
    if !value.ends_with('\n') {
        file.write_all(b"\n")
            .with_context(|| format!("terminate cgroup file {}", path.display()))?;
    }
    Ok(())
}

fn is_writable(path: &Path) -> bool {
    OpenOptions::new().write(true).open(path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cgroup_fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        fs::write(dir.path().join("cgroup.subtree_control"), "\n").unwrap();
        fs::write(dir.path().join("cgroup.procs"), "\n").unwrap();
        dir
    }

    #[test]
    fn detects_a_delegated_v2_subtree() {
        let dir = cgroup_fixture();
        let status = detect_cgroup_v2_at(dir.path());
        assert!(status.delegated, "{status:?}");
        assert_eq!(status.controllers, vec!["cpu", "memory", "pids"]);
    }

    #[test]
    fn reports_missing_controllers_and_mounts() {
        let dir = tempfile::tempdir().unwrap();
        let status = detect_cgroup_v2_at(dir.path());
        assert!(!status.delegated);
        assert!(status.reason.contains("not mounted"));

        fs::write(dir.path().join("cgroup.controllers"), "cpu\n").unwrap();
        fs::write(dir.path().join("cgroup.subtree_control"), "\n").unwrap();
        fs::write(dir.path().join("cgroup.procs"), "\n").unwrap();
        let status = detect_cgroup_v2_at(dir.path());
        assert!(!status.delegated);
        assert!(status.reason.contains("missing controllers"));
    }

    #[test]
    fn creates_scope_limits_and_cleans_up() {
        let dir = cgroup_fixture();
        let limits = CgroupLimits::for_memory_mb(512);
        let scope = CgroupV2Scope::try_create_at(dir.path(), limits).expect("scope");
        // A real cgroup creates cgroup.procs when the child directory appears;
        // the temporary fixture needs the file spelled out.
        fs::write(scope.procs(), "").unwrap();
        assert!(scope.procs().is_file());
        assert_eq!(
            fs::read_to_string(scope.dir().join("memory.max")).unwrap(),
            "536870912\n"
        );
        assert_eq!(
            fs::read_to_string(scope.dir().join("memory.swap.max")).unwrap(),
            "0\n"
        );
        assert_eq!(
            fs::read_to_string(scope.dir().join("pids.max")).unwrap(),
            "64\n"
        );
        assert_eq!(
            fs::read_to_string(scope.dir().join("cpu.max")).unwrap(),
            "100000 100000\n"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("cgroup.subtree_control")).unwrap(),
            "+memory +pids +cpu\n"
        );
        let scope_dir = scope.dir().to_path_buf();
        for file in [
            "memory.max",
            "memory.swap.max",
            "pids.max",
            "cpu.max",
            "cgroup.procs",
        ] {
            fs::remove_file(scope_dir.join(file)).unwrap();
        }
        drop(scope);
        assert!(!scope_dir.exists());
    }
}
