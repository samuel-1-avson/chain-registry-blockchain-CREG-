//! Host and repository fingerprinting.
//!
//! A benchmark number without the machine it came from is not comparable, so
//! every run records OS, arch, core count, CPU model, RAM, rustc version and
//! build profile, plus the git commit and whether the tree was dirty.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub cpus: usize,
    pub cpu_model: Option<String>,
    pub memory_mib: Option<u64>,
    pub hostname: Option<String>,
    pub rustc: Option<String>,
    /// "release" or "debug" — debug numbers are not representative.
    pub build_profile: String,
    pub debug_assertions: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GitInfo {
    pub commit: Option<String>,
    pub branch: Option<String>,
    pub describe: Option<String>,
    /// Count of modified/untracked paths, so a result can be tied to a state.
    pub dirty_files: Option<usize>,
    pub root: Option<String>,
}

impl HostInfo {
    pub fn fingerprint(&self) -> String {
        format!(
            "{} {}/{} ({} cores, {})",
            self.cpu_model
                .clone()
                .unwrap_or_else(|| "unknown CPU".into()),
            self.os,
            self.arch,
            self.cpus,
            self.build_profile
        )
    }
}

pub fn collect() -> HostInfo {
    HostInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpus: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        cpu_model: cpu_model(),
        memory_mib: memory_mib(),
        hostname: std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok(),
        rustc: command_output("rustc", &["--version"]),
        build_profile: if cfg!(debug_assertions) {
            "debug".to_string()
        } else {
            "release".to_string()
        },
        debug_assertions: cfg!(debug_assertions),
    }
}

/// Walk up from `start` looking for the directory that owns `.git`.
pub fn repo_root(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start.to_path_buf());
    while let Some(current) = dir {
        if current.join(".git").exists() {
            return Some(current);
        }
        dir = current.parent().map(Path::to_path_buf);
    }
    None
}

pub fn git_info(root: Option<&Path>) -> GitInfo {
    let Some(root) = root else {
        return GitInfo::default();
    };
    let git = git_binary();
    let root_str = root.to_string_lossy().to_string();
    let commit = command_output(&git, &["-C", &root_str, "rev-parse", "HEAD"]);
    let branch = command_output(
        &git,
        &["-C", &root_str, "rev-parse", "--abbrev-ref", "HEAD"],
    );
    let describe = command_output(&git, &["-C", &root_str, "describe", "--tags", "--always"]);
    let dirty_files = command_output(&git, &["-C", &root_str, "status", "--porcelain"])
        .map(|out| out.lines().filter(|line| !line.trim().is_empty()).count());

    // Provenance must survive a missing or misbehaving git binary: fall back to
    // reading the ref files directly rather than recording a run with no commit.
    let (fallback_branch, fallback_commit) = if commit.is_none() {
        read_head(root)
    } else {
        (None, None)
    };

    GitInfo {
        commit: commit.or(fallback_commit),
        branch: branch.or(fallback_branch),
        describe,
        dirty_files,
        root: Some(root_str),
    }
}

/// Read `.git/HEAD` (and the ref it points at, loose or packed) without git.
fn read_head(root: &Path) -> (Option<String>, Option<String>) {
    let git_dir = root.join(".git");
    let Ok(head) = std::fs::read_to_string(git_dir.join("HEAD")) else {
        return (None, None);
    };
    let head = head.trim();
    let Some(refname) = head.strip_prefix("ref: ") else {
        return (None, Some(head.to_string()));
    };
    let branch = refname.rsplit('/').next().map(str::to_string);
    let file = git_dir.join(refname);
    if let Ok(contents) = std::fs::read_to_string(file) {
        return (branch, Some(contents.trim().to_string()));
    }
    // Ref may be packed.
    if let Ok(packed) = std::fs::read_to_string(git_dir.join("packed-refs")) {
        for line in packed.lines() {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with('^') {
                continue;
            }
            if let Some((sha, name)) = line.split_once(' ') {
                if name.trim() == refname {
                    return (branch, Some(sha.trim().to_string()));
                }
            }
        }
    }
    (branch, None)
}

/// Resolve a runnable git.
///
/// A native process resolving `git` through PATH can land on an MSYS2/WSL build
/// that refuses to launch ("Access is denied"), even though the shell's `git`
/// works. Prefer a Git for Windows install when one is present; `CREG_BENCH_GIT`
/// overrides everything.
fn git_binary() -> String {
    if let Ok(configured) = std::env::var("CREG_BENCH_GIT") {
        if !configured.trim().is_empty() {
            return configured;
        }
    }
    const CANDIDATES: &[&str] = &[
        r"C:\Program Files\Git\cmd\git.exe",
        r"C:\Program Files\Git\bin\git.exe",
        r"C:\Program Files (x86)\Git\cmd\git.exe",
    ];
    for candidate in CANDIDATES {
        if Path::new(candidate).is_file() {
            return (*candidate).to_string();
        }
    }
    "git".to_string()
}

fn command_output(bin: &str, args: &[&str]) -> Option<String> {
    match Command::new(bin).args(args).output() {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            (!text.is_empty()).then_some(text)
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if !stderr.is_empty() {
                eprintln!("[creg-bench] {bin} {} failed: {stderr}", args.join(" "));
            }
            None
        }
        Err(error) => {
            eprintln!("[creg-bench] could not run {bin}: {error}");
            None
        }
    }
}

fn cpu_model() -> Option<String> {
    #[cfg(windows)]
    {
        // Registry read is ~instant, unlike a CIM/PowerShell query.
        let out = command_output(
            "reg",
            &[
                "query",
                "HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                "/v",
                "ProcessorNameString",
            ],
        )?;
        out.lines()
            .find(|line| line.contains("ProcessorNameString"))
            .and_then(|line| line.split("REG_SZ").nth(1))
            .map(|name| name.trim().to_string())
    }
    #[cfg(not(windows))]
    {
        let text = std::fs::read_to_string("/proc/cpuinfo").ok()?;
        text.lines()
            .find(|line| line.starts_with("model name"))
            .and_then(|line| line.split(':').nth(1))
            .map(|name| name.trim().to_string())
    }
}

fn memory_mib() -> Option<u64> {
    #[cfg(windows)]
    {
        let out = command_output(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory",
            ],
        )?;
        let bytes: u64 = out.trim().parse().ok()?;
        Some(bytes / (1024 * 1024))
    }
    #[cfg(not(windows))]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        let kib: u64 = text
            .lines()
            .find(|line| line.starts_with("MemTotal:"))?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()?;
        Some(kib / 1024)
    }
}
