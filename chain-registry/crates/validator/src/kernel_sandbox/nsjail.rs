//! Tier 2 Hardened `nsjail` Sandbox + Digest-Pinned Alpine Rootfs (`VNA-14`, `VNA-15`).
//!
//! Remediates all VNA-14 vulnerabilities:
//! - NEVER falls back to host `/` rootfs; verifies per-ecosystem rootfs
//!   SHA-256 against `rootfs-digests.json` before execution.
//! - NEVER executes without an existing seccomp config file (`nsjail-seccomp.cfg`).
//! - Mounts the untrusted tarball read-only at `/pkg/package.tar.gz` and runs
//!   ecosystem install commands against `/pkg/package.tar.gz` (never raw host
//!   temp paths) with NO `>/dev/null 2>&1` suppression.
//! - Enforces rlimits (address space, processes, file size, open files), a
//!   decoy home bind-mount with canary tokens, and normalized
//!   `KernelBehaviorGraphV1` output.
//!
//! SBX-38 (2026-12-01): the shipped policy did not compile and the jail never
//! started, while the result was scored as clean. Since then nsjail logs to a
//! host-only file, setup failures become `SB-ENGINE-FAILED`, a startup
//! self-test (`nsjail_self_test`) gates the reported engine status, and package
//! output is captured with hard bounds.
//!
//! Once the jail ran, nsjail's file mount targets stayed in the rootfs and every
//! later digest check failed; the check now tolerates exactly those empty files
//! (`NSJAIL_FILE_MOUNT_TARGETS`) and the self-test re-verifies after its run.

use super::canary::CanaryProfile;
use super::cgroup::{CgroupLimits, CgroupV2Scope};
use super::fs_diff::{diff_snapshots, snapshot_roots, FsDiff, MAX_CANARY_FILE_BYTES};
use super::phase_plan::{
    build_phase_plan, guest_phase_command, prepare_host_dirs, ArtifactType, PhaseSpec,
    GUEST_PHASE_DIR,
};
use super::schema::{
    coverage_findings, normalize_telemetry_with_coverage, CanaryChannel, ExecutionCoverageV1,
    ExecutionTier, KernelBehaviorGraphV1, KernelViolationCode, PhaseCoverageV1, RawKernelEvent,
    TriggerSpecV1, MAX_KERNEL_EVENTS,
};
use super::sinkhole::{sinkhole_available, SinkholeHandle};
use super::tracer::{
    strace_available, strace_binary, strace_command_prefix, BehaviourTracer, NsjailLogTracer,
    StraceTracer, TracerOutput,
};
use anyhow::{bail, Context, Result};
use common::{Finding, FindingSeverity, PackageId, PackageManifest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const ROOTFS_DIGEST_MANIFEST_FILENAME: &str = "rootfs-digests.json";
/// Absolute nsjail path (P0-08). The fleet image installs it at `/usr/bin`;
/// `CREG_NSJAIL_BIN` is the explicit override for test and future images.
pub fn nsjail_binary() -> PathBuf {
    std::env::var("CREG_NSJAIL_BIN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/nsjail"))
}
pub const GUEST_PKG_PATH: &str = "/pkg/package.tar.gz";
pub const GUEST_HOME_PATH: &str = "/home/sandbox";
/// Read-only staging mount for the decoy home; the wrapper copies it into the
/// writable home tmpfs before the package runs (P2-01).
pub const GUEST_CANARY_STAGING_PATH: &str = "/mnt";
/// Writable working directory inside the jail (P2-01), a 512 MiB tmpfs.
pub const GUEST_CWD: &str = "/work";
/// Writable workspace tmpfs size (P2-01).
pub const GUEST_WORK_TMPFS_BYTES: u64 = 512 * 1024 * 1024;
/// Writable home tmpfs size (P2-01).
pub const GUEST_HOME_TMPFS_BYTES: u64 = 64 * 1024 * 1024;
/// Marker printed by the pre-exec wrapper if the canary staging copy fails.
pub const HOME_COPY_FAILED_MARKER: &str = "creg-sandbox-home-copy-failed";
/// Exit code used by the pre-exec wrapper on a staging-copy failure.
pub const HOME_COPY_FAILED_EXIT: i32 = 97;
/// `PATH` inside the jail. `keep_env` is false, so without this lifecycle
/// scripts cannot find `node`, `python3` or `cargo`.
pub const GUEST_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/local/cargo/bin:/opt/java/openjdk/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Bytes of package stdout/stderr (each) kept for telemetry and canary scans.
pub const MAX_NSJAIL_STDIO_BYTES: usize = 256 * 1024;
/// Bytes of nsjail's own log kept for parsing.
pub const MAX_NSJAIL_LOG_BYTES: usize = 256 * 1024;
/// Total bytes on one output stream past which the jail is killed (SBX-23).
pub const NSJAIL_OUTPUT_KILL_BYTES: u64 = 8 * 1024 * 1024;
/// Address-space floor in MiB: V8 cannot start under 512 MiB of address space
/// (measured 2026-12-01), so a lower `memory_mb` would kill every npm package.
pub const NSJAIL_RLIMIT_AS_FLOOR_MB: u32 = 4096;
/// Process cap, enforced through `rlimit_nproc` in the config. When cgroup v2
/// is delegated the per-run scope also writes `pids.max` (P2-05); the rlimit
/// remains the fallback because the hosts do not always delegate cgroups.
pub const NSJAIL_PIDS_MAX: u32 = 64;
pub const SB_ENGINE_FAILED: &str = "SB-ENGINE-FAILED";
pub const SB_OUTPUT_FLOOD: &str = "SB-OUTPUT-FLOOD";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsDigestEntry {
    pub sha256: String,
    pub file_count: usize,
    #[serde(default)]
    pub base_image: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsDigestManifest {
    pub schema_version: u16,
    pub ecosystems: BTreeMap<String, RootfsDigestEntry>,
}

#[derive(Debug, Clone)]
pub struct VerifiedRootfs {
    pub ecosystem: String,
    pub rootfs_dir: PathBuf,
    pub sha256: String,
    pub file_count: usize,
}

/// Rootfs verification hashes 14k+ files, so package runs reuse a verified
/// result for up to an hour. Reuse also requires an unchanged manifest digest
/// and an unchanged [`RootfsFingerprint`], so an edit inside the tree forces a
/// full hash before the next run. The hourly check is lazy: the next run after
/// the TTL re-hashes the tree.
pub const ROOTFS_VERIFY_TTL: Duration = Duration::from_secs(60 * 60);

/// A tree that changed more recently than this is hashed on every run and not
/// cached. File timestamps advance in ticks (milliseconds on ext4 and NTFS, up
/// to two seconds elsewhere), so an edit in the same tick as the fingerprint
/// could leave the timestamps equal.
const ROOTFS_SETTLE_TIME: Duration = Duration::from_secs(5);

/// SHA-256 over the metadata of a rootfs directory and everything in it.
///
/// On Unix this includes ctime, which the kernel sets on every content or
/// attribute change and which no system call can set to a chosen value. It does
/// not see changes made below the filesystem (raw block device, the backing
/// store of a mount), a ctime forged by root moving the system clock, or writes
/// through an existing shared mapping until the kernel updates the timestamps.
/// [`ROOTFS_VERIFY_TTL`] bounds those.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RootfsFingerprint {
    digest: [u8; 32],
    newest_change: SystemTime,
}

#[derive(Debug, Clone)]
struct RootfsVerificationCacheEntry {
    verified: VerifiedRootfs,
    verified_at: Instant,
    fingerprint: RootfsFingerprint,
    manifest_sha256: String,
}

type RootfsVerificationCache = Mutex<HashMap<(PathBuf, String), RootfsVerificationCacheEntry>>;

static ROOTFS_VERIFICATION_CACHE: OnceLock<RootfsVerificationCache> = OnceLock::new();

/// The time of one verification: `wall` is compared with file timestamps,
/// `monotonic` with the age of a cache entry.
#[derive(Debug, Clone, Copy)]
struct RootfsCheckTime {
    wall: SystemTime,
    monotonic: Instant,
}

impl RootfsCheckTime {
    fn now() -> Self {
        Self {
            wall: SystemTime::now(),
            monotonic: Instant::now(),
        }
    }
}

/// How [`resolve_rootfs_with_cache`] established that the tree matches its pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootfsCheck {
    Hashed,
    Cached,
}

/// Feed one entry's metadata to `hasher` and return when the entry last changed.
#[cfg(unix)]
fn hash_entry_metadata(hasher: &mut Sha256, meta: &std::fs::Metadata) -> Result<SystemTime> {
    use std::os::unix::fs::MetadataExt;
    for value in [
        meta.dev(),
        meta.ino(),
        u64::from(meta.mode()),
        u64::from(meta.uid()),
        u64::from(meta.gid()),
        meta.rdev(),
        meta.size(),
    ] {
        hasher.update(value.to_le_bytes());
    }
    for value in [
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    ] {
        hasher.update(value.to_le_bytes());
    }
    let since_epoch = Duration::new(
        u64::try_from(meta.ctime()).unwrap_or(0),
        u32::try_from(meta.ctime_nsec()).unwrap_or(0),
    );
    Ok(SystemTime::UNIX_EPOCH + since_epoch)
}

/// Feed one entry's metadata to `hasher` and return when the entry last changed.
/// The production rootfs is Linux; std exposes no ctime here, so an edit that
/// restores the size and mtime is only caught by the TTL.
#[cfg(not(unix))]
fn hash_entry_metadata(hasher: &mut Sha256, meta: &std::fs::Metadata) -> Result<SystemTime> {
    let modified = meta.modified()?;
    let kind = if meta.is_dir() {
        b'd'
    } else if meta.is_symlink() {
        b'l'
    } else {
        b'f'
    };
    hasher.update([kind, u8::from(meta.permissions().readonly())]);
    hasher.update(meta.len().to_le_bytes());
    hasher.update(
        modified
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos()
            .to_le_bytes(),
    );
    Ok(modified)
}

/// Fingerprint `dir` from metadata alone, without reading file contents.
fn rootfs_fingerprint(dir: &Path) -> Result<RootfsFingerprint> {
    let mut hasher = Sha256::new();
    let mut newest_change = hash_entry_metadata(&mut hasher, &std::fs::metadata(dir)?)?;
    for (rel, path, _) in list_rootfs_tree(dir)? {
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        let changed = hash_entry_metadata(&mut hasher, &std::fs::symlink_metadata(&path)?)?;
        newest_change = newest_change.max(changed);
    }
    Ok(RootfsFingerprint {
        digest: hasher.finalize().into(),
        newest_change,
    })
}

#[derive(Debug, Clone)]
pub struct NsjailInvocation {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub chroot_dir: PathBuf,
    pub rootfs_sha256: String,
    /// When a delegated cgroup v2 scope was created, the pre-exec wrapper
    /// writes its PID here before `exec nsjail` (P2-05).
    pub cgroup_procs: Option<PathBuf>,
    /// P3-02: host-only strace output for this phase, when the tracer is
    /// available. `None` falls back to nsjail's own log.
    pub trace_path: Option<PathBuf>,
    /// P3-03: share the caller's loopback-only network namespace so the sinkhole
    /// can observe DNS/TLS/HTTP attempts.
    pub disable_newnet: bool,
    /// P3-03: writable copy of the rootfs `/etc` with a sinkhole
    /// `resolv.conf`, bind-mounted over `/etc` before the identity files.
    pub etc_overlay: Option<PathBuf>,
}

pub fn normalize_sandbox_ecosystem(ecosystem: &str) -> Result<&'static str> {
    match ecosystem.trim().to_ascii_lowercase().as_str() {
        "npm" => Ok("npm"),
        "pip" | "pypi" | "python" => Ok("pip"),
        "cargo" | "rust" => Ok("cargo"),
        "rubygems" | "gem" | "ruby" => Ok("rubygems"),
        "maven" | "java" => Ok("maven"),
        other => anyhow::bail!("unsupported sandbox ecosystem '{}'", other),
    }
}

/// Bind-mount targets that nsjail creates inside the chroot directory when they
/// are missing: the package bind ([`GUEST_PKG_PATH`]) and the device files that
/// `nsjail-seccomp.cfg` bound one by one until it switched to binding `/dev`
/// whole. nsjail creates each one as an empty regular file and mounts over it.
/// The rootfs directory sits in the container's writable layer, so the files
/// stay after the first jail run, and the pinned digests were computed without
/// them. Found 2026-12-01 (`docker diff` after the first validator restart):
/// without this, the first run (the startup self-test) made every later run
/// fail its digest check.
pub const NSJAIL_FILE_MOUNT_TARGETS: &[&str] = &["dev/null", "dev/urandom", "pkg/package.tar.gz"];

/// Directory mount targets nsjail creates in the chroot when they are missing.
/// P2-01 mounts a tmpfs at `/work`; P2-06 pins `/work` into the rootfs. The
/// tolerance remains for a V1 image or a rootfs whose `/work` was created by
/// an earlier run. `nsjail-seccomp.cfg` mounts `/dev` and `/proc` whole; the
/// base images ship both directories, and a rootfs without them gains them.
pub const NSJAIL_DIR_MOUNT_TARGETS: &[&str] = &["work", "dev", "proc"];

/// One hashed entry of a rootfs tree. V1 lines are the historical format; V2
/// adds mode bits and special-file entries. Keeping both lets a V2 binary
/// verify a V1 manifest during rollout.
struct RootfsTreeEntry {
    rel: String,
    v1_line: String,
    v2_line: String,
    regular: bool,
    empty_file: bool,
    empty_dir: bool,
}

fn rootfs_tree_digest<'a>(
    entries: impl Iterator<Item = &'a RootfsTreeEntry>,
    version: u16,
) -> (String, usize) {
    let mut tree_hasher = Sha256::new();
    let header: &[u8] = if version == 1 {
        b"CREG-ROOTFS-TREE-V1\n"
    } else {
        b"CREG-ROOTFS-TREE-V2\n"
    };
    tree_hasher.update(header);
    let mut regular_files = 0usize;
    for entry in entries {
        if entry.regular {
            regular_files += 1;
        }
        let line = if version == 1 {
            &entry.v1_line
        } else {
            &entry.v2_line
        };
        tree_hasher.update(line.as_bytes());
    }
    (hex::encode(tree_hasher.finalize()), regular_files)
}

/// Deterministic SHA-256 over a rootfs directory tree without following
/// symlinks (immune to symlink escape loops and cross-host inode differences).
pub fn compute_directory_tree_sha256(dir: &Path) -> Result<(String, usize)> {
    compute_directory_tree_sha256_for_version(dir, 2)
}

fn compute_directory_tree_sha256_for_version(dir: &Path, version: u16) -> Result<(String, usize)> {
    let entries = rootfs_tree_entries(dir)?;
    Ok(rootfs_tree_digest(entries.iter(), version))
}

#[cfg(unix)]
fn entry_mode(ft: &std::fs::FileType, meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    let _ = ft;
    (meta.mode() & 0o7777) as u32
}

#[cfg(not(unix))]
fn entry_mode(ft: &std::fs::FileType, _meta: &std::fs::Metadata) -> u32 {
    // The production rootfs is Linux; this fallback keeps the Windows test
    // build deterministic and self-consistent.
    if ft.is_dir() {
        0o755
    } else {
        0o644
    }
}

#[cfg(unix)]
fn special_entry(ft: &std::fs::FileType, meta: &std::fs::Metadata) -> Option<(char, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if ft.is_fifo() {
        Some(('p', 0))
    } else if ft.is_socket() {
        Some(('s', 0))
    } else if ft.is_char_device() {
        Some(('c', meta.rdev()))
    } else if ft.is_block_device() {
        Some(('b', meta.rdev()))
    } else {
        None
    }
}

#[cfg(not(unix))]
fn special_entry(_ft: &std::fs::FileType, _meta: &std::fs::Metadata) -> Option<(char, u64)> {
    None
}

/// Whether `dir` matches `pinned`, where each of [`NSJAIL_FILE_MOUNT_TARGETS`]
/// may be present as an empty regular file or absent, and each of
/// [`NSJAIL_DIR_MOUNT_TARGETS`] as an empty directory or absent. Everything else
/// must match exactly, including those paths if they hold any content. Also
/// returns the exact digest and regular-file count, for error messages.
fn rootfs_matches_pin(
    dir: &Path,
    pinned: &RootfsDigestEntry,
    version: u16,
) -> Result<(bool, String, usize)> {
    let entries = rootfs_tree_entries(dir)?;
    let (exact_sha, exact_count) = rootfs_tree_digest(entries.iter(), version);
    if exact_sha == pinned.sha256 && exact_count == pinned.file_count {
        return Ok((true, exact_sha, exact_count));
    }
    let optional: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            (e.empty_file && NSJAIL_FILE_MOUNT_TARGETS.contains(&e.rel.as_str()))
                || (e.empty_dir && NSJAIL_DIR_MOUNT_TARGETS.contains(&e.rel.as_str()))
        })
        .map(|(i, _)| i)
        .collect();
    // Each target may be pinned or created by nsjail: at most 2^5 combinations,
    // because `dev` is only empty when neither device file is in it.
    for mask in 1u32..(1u32 << optional.len()) {
        let skip: HashSet<usize> = optional
            .iter()
            .enumerate()
            .filter(|(bit, _)| mask & (1 << bit) != 0)
            .map(|(_, &i)| i)
            .collect();
        let (sha, count) = rootfs_tree_digest(
            entries
                .iter()
                .enumerate()
                .filter(|(i, _)| !skip.contains(i))
                .map(|(_, e)| e),
            version,
        );
        if sha == pinned.sha256 && count == pinned.file_count {
            return Ok((true, exact_sha, exact_count));
        }
    }
    Ok((false, exact_sha, exact_count))
}

/// Every entry below `dir` with its relative path, sorted, without following
/// symlinks.
fn list_rootfs_tree(dir: &Path) -> Result<Vec<(String, PathBuf, std::fs::FileType)>> {
    if !dir.is_dir() {
        anyhow::bail!("rootfs path '{}' is not a directory", dir.display());
    }
    let mut rel_entries: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
    let mut stack = vec![(String::new(), dir.to_path_buf())];

    while let Some((rel_prefix, current)) = stack.pop() {
        let rd = std::fs::read_dir(&current)
            .with_context(|| format!("failed to read rootfs dir {}", current.display()))?;
        for entry in rd {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains('\n') || name.contains('\0') {
                anyhow::bail!("invalid control character in rootfs filename");
            }
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{}/{}", rel_prefix, name)
            };
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                stack.push((rel.clone(), path.clone()));
            }
            rel_entries.push((rel, path, ft));
        }
    }

    rel_entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(rel_entries)
}

fn rootfs_tree_entries(dir: &Path) -> Result<Vec<RootfsTreeEntry>> {
    let rel_entries = list_rootfs_tree(dir)?;
    let mut entries = Vec::with_capacity(rel_entries.len());
    for (rel, full_path, ft) in rel_entries {
        let meta = std::fs::symlink_metadata(&full_path)?;
        let mode = entry_mode(&ft, &meta);
        if ft.is_symlink() {
            let target = std::fs::read_link(&full_path)?;
            let target_str = target.to_string_lossy().replace('\\', "/");
            entries.push(RootfsTreeEntry {
                v1_line: format!("l {} {}\n", rel, target_str),
                v2_line: format!("l {:04o} {} {}\n", mode, rel, target_str),
                rel,
                regular: false,
                empty_file: false,
                empty_dir: false,
            });
        } else if ft.is_dir() {
            let empty_dir = std::fs::read_dir(&full_path)?.next().is_none();
            entries.push(RootfsTreeEntry {
                v1_line: format!("d {}\n", rel),
                v2_line: format!("d {:04o} {}\n", mode, rel),
                rel,
                regular: false,
                empty_file: false,
                empty_dir,
            });
        } else if ft.is_file() {
            let mut f = std::fs::File::open(&full_path)?;
            let mut file_hasher = Sha256::new();
            let mut buf = [0u8; 16 * 1024];
            let mut size = 0u64;
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                size += n as u64;
                file_hasher.update(&buf[..n]);
            }
            let digest = hex::encode(file_hasher.finalize());
            entries.push(RootfsTreeEntry {
                v1_line: format!("f {} {} {}\n", rel, size, digest),
                v2_line: format!("f {:04o} {} {} {}\n", mode, rel, size, digest),
                rel,
                regular: true,
                empty_file: size == 0,
                empty_dir: false,
            });
        } else if let Some((kind, rdev)) = special_entry(&ft, &meta) {
            entries.push(RootfsTreeEntry {
                v1_line: String::new(),
                v2_line: if kind == 'c' || kind == 'b' {
                    format!("{} {:04o} {} {}\n", kind, mode, rel, rdev)
                } else {
                    format!("{} {:04o} {}\n", kind, mode, rel)
                },
                rel,
                regular: false,
                empty_file: false,
                empty_dir: false,
            });
        }
    }
    Ok(entries)
}

/// Cross-check the on-disk manifest against the one compiled into the binary
/// (`CREG_ROOTFS_DIGESTS_JSON`, set by the image build). A local/test build
/// without the variable relies on the on-disk manifest alone.
fn verify_rootfs_manifest_against(on_disk: &RootfsDigestManifest, raw: Option<&str>) -> Result<()> {
    let Some(raw) = raw else {
        return Ok(());
    };
    let embedded: RootfsDigestManifest = serde_json::from_str(raw)
        .context("KB-ROOTFS-DIGEST-MISMATCH: embedded rootfs manifest is corrupt")?;
    if &embedded != on_disk {
        anyhow::bail!(
            "KB-ROOTFS-DIGEST-MISMATCH: embedded rootfs manifest differs from the on-disk manifest"
        );
    }
    Ok(())
}

fn verify_embedded_rootfs_manifest(on_disk: &RootfsDigestManifest) -> Result<()> {
    verify_rootfs_manifest_against(on_disk, option_env!("CREG_ROOTFS_DIGESTS_JSON"))
}

/// Strictly resolve and verify an ecosystem rootfs directory against
/// `<rootfs_base>/rootfs-digests.json`. NEVER falls back to `/`.
pub fn resolve_rootfs_strict(rootfs_base: &Path, ecosystem: &str) -> Result<VerifiedRootfs> {
    let cache = ROOTFS_VERIFICATION_CACHE.get_or_init(Default::default);
    let (verified, _) =
        resolve_rootfs_with_cache(rootfs_base, ecosystem, cache, RootfsCheckTime::now())?;
    Ok(verified)
}

/// [`resolve_rootfs_strict`] with an explicit cache and check time. Sample `now`
/// before the call: a later time could treat an edit made during the check as
/// settled.
fn resolve_rootfs_with_cache(
    rootfs_base: &Path,
    ecosystem: &str,
    cache: &RootfsVerificationCache,
    now: RootfsCheckTime,
) -> Result<(VerifiedRootfs, RootfsCheck)> {
    let eco = normalize_sandbox_ecosystem(ecosystem)?;
    if !rootfs_base.is_dir() {
        anyhow::bail!(
            "KB-ROOTFS-DIGEST-MISMATCH: sandbox rootfs base directory missing at '{}'",
            rootfs_base.display()
        );
    }
    let manifest_path = rootfs_base.join(ROOTFS_DIGEST_MANIFEST_FILENAME);
    let raw_manifest = std::fs::read_to_string(&manifest_path).with_context(|| {
        format!(
            "KB-ROOTFS-DIGEST-MISMATCH: missing or unreadable rootfs manifest at '{}'",
            manifest_path.display()
        )
    })?;
    let manifest: RootfsDigestManifest =
        serde_json::from_str(&raw_manifest).with_context(|| {
            format!(
                "KB-ROOTFS-DIGEST-MISMATCH: corrupt rootfs manifest '{}'",
                manifest_path.display()
            )
        })?;
    if manifest.schema_version != 1 && manifest.schema_version != 2 {
        anyhow::bail!(
            "KB-ROOTFS-DIGEST-MISMATCH: unsupported rootfs manifest schema {}",
            manifest.schema_version
        );
    }
    verify_embedded_rootfs_manifest(&manifest)?;
    let tree_version = manifest.schema_version;
    let pinned = manifest.ecosystems.get(eco).with_context(|| {
        format!(
            "KB-ROOTFS-DIGEST-MISMATCH: no pinned digest for ecosystem '{}'",
            eco
        )
    })?;

    let eco_dir = rootfs_base.join(eco);
    let key_path = std::fs::canonicalize(rootfs_base).unwrap_or_else(|_| rootfs_base.to_path_buf());
    let key = (key_path, eco.to_string());
    let manifest_sha256 = hex::encode(Sha256::digest(raw_manifest.as_bytes()));
    // Taken before hashing, so an edit during the hash changes the next
    // fingerprint. Without a fingerprint the tree is hashed and not cached.
    let fingerprint = rootfs_fingerprint(&eco_dir).ok();
    if let (Some(fingerprint), Ok(entries)) = (fingerprint, cache.lock()) {
        if let Some(entry) = entries.get(&key) {
            if entry.fingerprint == fingerprint
                && entry.manifest_sha256 == manifest_sha256
                && now.monotonic.saturating_duration_since(entry.verified_at) < ROOTFS_VERIFY_TTL
            {
                return Ok((entry.verified.clone(), RootfsCheck::Cached));
            }
        }
    }

    let (matches, actual_sha256, actual_files) = rootfs_matches_pin(&eco_dir, pinned, tree_version)
        .with_context(|| {
            format!(
                "KB-ROOTFS-DIGEST-MISMATCH: ecosystem rootfs '{}' invalid or missing",
                eco_dir.display()
            )
        })?;

    if !matches {
        anyhow::bail!(
            "KB-ROOTFS-DIGEST-MISMATCH: rootfs '{}' digest/count mismatch (expected {} / {}, got {} / {})",
            eco_dir.display(),
            pinned.sha256,
            pinned.file_count,
            actual_sha256,
            actual_files
        );
    }

    let verified = VerifiedRootfs {
        ecosystem: eco.to_string(),
        rootfs_dir: eco_dir,
        sha256: pinned.sha256.clone(),
        file_count: pinned.file_count,
    };
    let settled = fingerprint.filter(|f| {
        now.wall
            .duration_since(f.newest_change)
            .is_ok_and(|age| age >= ROOTFS_SETTLE_TIME)
    });
    if let (Some(fingerprint), Ok(mut entries)) = (settled, cache.lock()) {
        entries.insert(
            key,
            RootfsVerificationCacheEntry {
                verified: verified.clone(),
                verified_at: now.monotonic,
                fingerprint,
                manifest_sha256,
            },
        );
    }
    Ok((verified, RootfsCheck::Hashed))
}

/// Write a `rootfs-digests.json` manifest for testing or rootfs build scripts.
pub fn write_rootfs_digest_manifest(
    rootfs_base: &Path,
    ecosystems: &[&str],
) -> Result<RootfsDigestManifest> {
    let mut map = BTreeMap::new();
    for eco in ecosystems {
        let dir = rootfs_base.join(eco);
        let (sha256, file_count) = compute_directory_tree_sha256(&dir)?;
        map.insert(
            (*eco).to_string(),
            RootfsDigestEntry {
                sha256,
                file_count,
                base_image: format!("creg-rootfs-{}:pinned", eco),
            },
        );
    }
    let manifest = RootfsDigestManifest {
        schema_version: 2,
        ecosystems: map,
    };
    let path = rootfs_base.join(ROOTFS_DIGEST_MANIFEST_FILENAME);
    std::fs::write(path, serde_json::to_vec_pretty(&manifest)?)?;
    Ok(manifest)
}

/// Select clean ecosystem install command referencing `/pkg/package.tar.gz` with
/// ZERO output suppression (`>/dev/null 2>&1`).
///
/// Interpreter paths match the official Alpine base images the rootfs is built
/// from (`/usr/local/...`; the old `/usr/bin/...` paths did not exist, so every
/// install failed with "not found"). Known coverage gaps remain until the
/// per-ecosystem phase plan lands (plan P2-02): the pip rootfs has no
/// `setuptools`, so sdist builds fail; `cargo install --path` needs a directory,
/// not a tarball; RubyGems and Maven have no rootfs yet.
pub fn nsjail_install_command(ecosystem: &str) -> Result<Vec<String>> {
    let eco = normalize_sandbox_ecosystem(ecosystem)?;
    let cmd = match eco {
        "npm" => format!(
            "/usr/local/bin/node /usr/local/lib/node_modules/npm/bin/npm-cli.js install {} --offline --no-audit --no-fund --ignore-scripts=false",
            GUEST_PKG_PATH
        ),
        "cargo" => format!(
            "RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo /usr/local/cargo/bin/cargo install --path {} --offline --no-default-features",
            GUEST_PKG_PATH
        ),
        "rubygems" => format!("/usr/bin/gem install --local {}", GUEST_PKG_PATH),
        "maven" => format!(
            "/usr/bin/mvn -B -o install:install-file -Dfile={}",
            GUEST_PKG_PATH
        ),
        _ => format!(
            "/usr/local/bin/python3 -m pip install --no-index --no-build-isolation {}",
            GUEST_PKG_PATH
        ),
    };
    Ok(vec!["/bin/sh".into(), "-c".into(), cmd])
}

/// Per-run identity files. The rootfs has a fixed `sandbox` passwd entry; the
/// jail gets a copy with that entry renamed and a random hostname, so package
/// code cannot rely on the fleet-wide `sandbox`/`NSJAIL` fingerprint (P2-01,
/// feeds P3-05).
struct RunIdentity {
    hostname: String,
    username: String,
    passwd_path: PathBuf,
    group_path: PathBuf,
}

fn rewrite_passwd(original: Option<&str>, username: &str) -> String {
    let entry = format!(
        "{}:x:99999:99999:Sandbox User:{}:/bin/sh",
        username, GUEST_HOME_PATH
    );
    let mut out = String::new();
    let mut replaced = false;
    if let Some(text) = original {
        for line in text.lines() {
            if line.starts_with("sandbox:") {
                out.push_str(&entry);
                out.push('\n');
                replaced = true;
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if !replaced {
        if out.is_empty() {
            out.push_str("root:x:0:0:root:/root:/bin/sh\n");
        }
        out.push_str(&entry);
        out.push('\n');
    }
    out
}

fn rewrite_group(original: Option<&str>, username: &str) -> String {
    let entry = format!("{}:x:99999:", username);
    let mut out = String::new();
    let mut replaced = false;
    if let Some(text) = original {
        for line in text.lines() {
            if line.starts_with("sandbox:") {
                out.push_str(&entry);
                out.push('\n');
                replaced = true;
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if !replaced {
        if out.is_empty() {
            out.push_str("root:x:0:\n");
        }
        out.push_str(&entry);
        out.push('\n');
    }
    out
}

fn write_run_identity(rootfs_dir: &Path, decoy_home_dir: &Path) -> Result<RunIdentity> {
    let identity_dir = decoy_home_dir
        .parent()
        .ok_or_else(|| anyhow::anyhow!("decoy home has no parent directory"))?;
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let suffix = &nonce[..8];
    let hostname = format!("sandbox-{}", suffix);
    let username = format!("sandbox-{}", suffix);

    let passwd_src = std::fs::read_to_string(rootfs_dir.join("etc/passwd")).ok();
    let group_src = std::fs::read_to_string(rootfs_dir.join("etc/group")).ok();
    let passwd_path = identity_dir.join("passwd");
    let group_path = identity_dir.join("group");
    std::fs::write(
        &passwd_path,
        rewrite_passwd(passwd_src.as_deref(), &username),
    )
    .context("write per-run passwd")?;
    std::fs::write(&group_path, rewrite_group(group_src.as_deref(), &username))
        .context("write per-run group")?;

    Ok(RunIdentity {
        hostname,
        username,
        passwd_path,
        group_path,
    })
}

/// Prefix the ecosystem install command with a bounded canary staging copy:
/// `/mnt` is the read-only decoy home and `$HOME` is the 64 MiB tmpfs. A copy
/// failure exits with [`HOME_COPY_FAILED_EXIT`] instead of running the package
/// without its honeypots.
fn wrap_install_command(mut args: Vec<String>) -> Result<Vec<String>> {
    let cmd = args
        .pop()
        .ok_or_else(|| anyhow::anyhow!("empty nsjail install command"))?;
    args.push(format!(
        "/bin/cp -R {}/. \"$HOME\"/ || {{ echo {} >&2; exit {}; }}; exec {}",
        GUEST_CANARY_STAGING_PATH, HOME_COPY_FAILED_MARKER, HOME_COPY_FAILED_EXIT, cmd
    ));
    Ok(args)
}

/// P4-04: dedicated host UID range for jailed packages. `creg-sandboxd` either
/// runs as a UID inside this range (then nsjail's default one-line uid map puts
/// the guest there) or maps the guest's `99999` to the range start with
/// `newuidmap`/`newgidmap`.
pub const SANDBOX_UID_BASE: u32 = 200_000;
pub const SANDBOX_UID_COUNT: u32 = 65_536;
const SANDBOX_GUEST_UID: u32 = 99_999;
const SANDBOX_GUEST_GID: u32 = 99_999;

/// How `CREG_SANDBOX_UID_MAP` is interpreted.
///
/// The public default is [`UidMapMode::Auto`]: enable the dedicated range when
/// the host/container can support it, otherwise keep the daemon UID and log a
/// warning. `require` is the public-validator setting: absence of support is a
/// hard failure rather than a silent downgrade. `off` is the rollback switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UidMapMode {
    Auto,
    Require,
    Off,
}

impl UidMapMode {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            None | Some("") => Self::Auto,
            Some(value) if value.eq_ignore_ascii_case("auto") => Self::Auto,
            Some(value)
                if matches!(
                    value.to_ascii_lowercase().as_str(),
                    "0" | "false" | "off" | "no"
                ) =>
            {
                Self::Off
            }
            Some(value)
                if matches!(
                    value.to_ascii_lowercase().as_str(),
                    "1" | "true" | "on" | "require"
                ) =>
            {
                Self::Require
            }
            Some(_) => Self::Auto,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Require => "require",
            Self::Off => "off",
        }
    }
}

/// Result of resolving the UID isolation policy on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxUidPlan {
    /// No dedicated mapping; the jail runs as the daemon's UID (rollback).
    Off,
    /// The daemon already runs inside the dedicated range, so nsjail's
    /// default one-line mapping is sufficient without newuidmap.
    AlreadyDedicated { outside_uid: u32 },
    /// Map guest `99999` to the dedicated host range through newuidmap.
    Map {
        inside_uid: u32,
        outside_uid: u32,
        count: u32,
    },
}

/// Append the nsjail identity flags for a plan.
///
/// `Map` emits only `--uid_mapping`/`--gid_mapping`: nsjail then derives the
/// jailed process identity from the first map entry. Emitting `--user 99999`
/// in addition would install a second self-map for the same guest UID, which
/// newuidmap rejects and which would defeat the dedicated range.
fn push_guest_identity_args(args: &mut Vec<String>, plan: &SandboxUidPlan) {
    match plan {
        SandboxUidPlan::Map {
            inside_uid,
            outside_uid,
            count,
        } => {
            args.push("--uid_mapping".to_string());
            args.push(format!("{inside_uid}:{outside_uid}:{count}"));
            args.push("--gid_mapping".to_string());
            args.push(format!("{SANDBOX_GUEST_GID}:{outside_uid}:{count}"));
        }
        SandboxUidPlan::Off | SandboxUidPlan::AlreadyDedicated { .. } => {
            args.push("--user".to_string());
            args.push(SANDBOX_GUEST_UID.to_string());
            args.push("--group".to_string());
            args.push(SANDBOX_GUEST_GID.to_string());
        }
    }
}

/// Host facts needed to decide whether `--uid_mapping` is usable.
#[derive(Debug, Clone)]
pub struct UidMapEnvironment<'a> {
    pub euid: u32,
    pub identity_names: Vec<String>,
    pub subuid: Option<&'a str>,
    pub subgid: Option<&'a str>,
    pub newuidmap_setuid: bool,
    pub newgidmap_setuid: bool,
    pub bounding_has_setuid: bool,
    pub bounding_has_setgid: bool,
    pub no_new_privs: bool,
}

/// Full decision plus an audit-friendly explanation. `Err` is returned only in
/// `require` mode (or for an invalid environment that cannot be represented);
/// `auto` degrades to [`SandboxUidPlan::Off`] and carries the reason.
pub fn plan_uid_mapping(
    mode: UidMapMode,
    env: UidMapEnvironment<'_>,
) -> Result<(SandboxUidPlan, String)> {
    if mode == UidMapMode::Off {
        return Ok((
            SandboxUidPlan::Off,
            "disabled by CREG_SANDBOX_UID_MAP=off".into(),
        ));
    }

    if (SANDBOX_UID_BASE..SANDBOX_UID_BASE + SANDBOX_UID_COUNT).contains(&env.euid) {
        return Ok((
            SandboxUidPlan::AlreadyDedicated {
                outside_uid: env.euid,
            },
            format!(
                "sandboxd already runs as dedicated UID {}; nsjail maps guest {} to it",
                env.euid, SANDBOX_GUEST_UID
            ),
        ));
    }

    let mut blockers = Vec::new();
    if env.euid == 0 {
        blockers.push("sandboxd is running as root; set a non-root user".to_string());
    }
    let (Some(subuid), Some(subgid)) = (env.subuid, env.subgid) else {
        blockers.push("missing /etc/subuid or /etc/subgid".to_string());
        return finish_uid_plan(mode, blockers);
    };
    if !subid_range_covers(
        subuid,
        &env.identity_names,
        env.euid,
        SANDBOX_UID_BASE,
        SANDBOX_UID_COUNT,
    ) {
        blockers.push(format!(
            "/etc/subuid has no range covering {}+{} for this user",
            SANDBOX_UID_BASE, SANDBOX_UID_COUNT
        ));
    }
    if !subid_range_covers(
        subgid,
        &env.identity_names,
        env.euid,
        SANDBOX_UID_BASE,
        SANDBOX_UID_COUNT,
    ) {
        blockers.push(format!(
            "/etc/subgid has no range covering {}+{} for this user",
            SANDBOX_UID_BASE, SANDBOX_UID_COUNT
        ));
    }
    if !env.newuidmap_setuid || !env.newgidmap_setuid {
        blockers.push("newuidmap/newgidmap are missing or not setuid".to_string());
    }
    if env.no_new_privs {
        blockers.push(
            "no-new-privileges is set, which disables setuid newuidmap/newgidmap".to_string(),
        );
    }
    if !env.bounding_has_setuid || !env.bounding_has_setgid {
        blockers.push(
            "the capability bounding set lacks CAP_SETUID/CAP_SETGID (cap_drop: ALL)".to_string(),
        );
    }
    if !blockers.is_empty() {
        return finish_uid_plan(mode, blockers);
    }

    Ok((
        SandboxUidPlan::Map {
            inside_uid: SANDBOX_GUEST_UID,
            outside_uid: SANDBOX_UID_BASE,
            count: 1,
        },
        format!(
            "map guest {SANDBOX_GUEST_UID} to host {} via newuidmap",
            SANDBOX_UID_BASE
        ),
    ))
}

fn finish_uid_plan(mode: UidMapMode, blockers: Vec<String>) -> Result<(SandboxUidPlan, String)> {
    let detail = blockers.join("; ");
    if mode == UidMapMode::Require {
        bail!("CREG_SANDBOX_UID_MAP requires a dedicated UID mapping but {detail}");
    }
    Ok((
        SandboxUidPlan::Off,
        format!("{detail} (falling back to the sandboxd UID; set CREG_SANDBOX_UID_MAP=require to fail closed)"),
    ))
}

/// Parse one `/etc/subuid`-style file and check whether it grants `target` for
/// `identity` (name, env name, or numeric uid).
pub fn subid_range_covers(
    content: &str,
    identity: &[String],
    euid: u32,
    target_start: u32,
    target_count: u32,
) -> bool {
    let uid = euid.to_string();
    let target_end = target_start.saturating_add(target_count);
    content.lines().any(|raw| {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            return false;
        }
        let mut parts = line.split(':');
        let (Some(name), Some(start), Some(count)) = (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if !identity.iter().any(|item| item == name) && name != uid {
            return false;
        }
        let (Ok(start), Ok(count)) = (start.parse::<u32>(), count.parse::<u32>()) else {
            return false;
        };
        start <= target_start && target_end <= start.saturating_add(count)
    })
}

fn current_identity_names(euid: u32) -> Vec<String> {
    let mut names = Vec::new();
    for key in ["USER", "LOGNAME", "USERNAME"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim().to_string();
            if !value.is_empty() && !names.contains(&value) {
                names.push(value);
            }
        }
    }
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut parts = line.split(':');
            let (Some(name), _, Some(uid)) = (parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            if uid.parse::<u32>().ok() == Some(euid) && !names.iter().any(|n| n == name) {
                names.push(name.to_string());
                break;
            }
        }
    }
    names
}

#[cfg(unix)]
fn sandbox_euid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn sandbox_euid() -> u32 {
    0
}

#[cfg(unix)]
fn is_setuid_binary(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|metadata| metadata.permissions().mode() & 0o4000 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_setuid_binary(_path: &Path) -> bool {
    false
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// Read `CapBnd` and `NoNewPrivs` from `/proc/self/status`. Returns
/// `(cap_bnd, no_new_privs)`, or `None` on non-Linux hosts.
#[cfg(target_os = "linux")]
fn sandbox_credential_flags() -> Option<(u64, bool)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let mut cap_bnd = None;
    let mut nnp = false;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("CapBnd:") {
            cap_bnd = u64::from_str_radix(value.trim(), 16).ok();
        } else if let Some(value) = line.strip_prefix("NoNewPrivs:") {
            nnp = value.trim() == "1";
        }
    }
    cap_bnd.map(|caps| (caps, nnp))
}

#[cfg(not(target_os = "linux"))]
fn sandbox_credential_flags() -> Option<(u64, bool)> {
    None
}

fn cap_present(caps: u64, cap: u32) -> bool {
    caps & (1u64 << cap) != 0
}

/// Resolve the UID mapping policy from the current process environment.
pub fn sandbox_uid_plan() -> Result<(SandboxUidPlan, String)> {
    static UID_PLAN: OnceLock<(SandboxUidPlan, String)> = OnceLock::new();
    if let Some(plan) = UID_PLAN.get() {
        return Ok(plan.clone());
    }
    let mode = UidMapMode::parse(std::env::var("CREG_SANDBOX_UID_MAP").ok().as_deref());
    let plan = sandbox_uid_plan_for_mode(mode)?;
    let _ = UID_PLAN.set(plan.clone());
    Ok(plan)
}

pub fn sandbox_uid_plan_for_mode(mode: UidMapMode) -> Result<(SandboxUidPlan, String)> {
    let euid = sandbox_euid();
    let subuid = std::fs::read_to_string("/etc/subuid").ok();
    let subgid = std::fs::read_to_string("/etc/subgid").ok();
    let (caps, no_new_privs) = sandbox_credential_flags().unwrap_or((0, true));
    let env = UidMapEnvironment {
        euid,
        identity_names: current_identity_names(euid),
        subuid: subuid.as_deref(),
        subgid: subgid.as_deref(),
        newuidmap_setuid: find_on_path("newuidmap")
            .map(|path| is_setuid_binary(&path))
            .unwrap_or(false),
        newgidmap_setuid: find_on_path("newgidmap")
            .map(|path| is_setuid_binary(&path))
            .unwrap_or(false),
        bounding_has_setuid: cap_present(caps, 7),
        bounding_has_setgid: cap_present(caps, 6),
        no_new_privs,
    };
    plan_uid_mapping(mode, env)
}

/// Startup guard for the Zone 3 daemon. A root sandboxd would make nsjail's
/// default uid map put the guest on host UID 0, and a `require` policy that
/// cannot be satisfied must stop the daemon instead of silently downgrading.
pub fn validate_sandbox_uid_isolation() -> Result<()> {
    let euid = sandbox_euid();
    let allow_root = std::env::var("CREG_SANDBOX_ALLOW_ROOT")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if euid == 0 && !allow_root {
        bail!(
            "creg-sandboxd refuses to run as root; set `user: 200000:200000` (or another \
             unprivileged UID) or set CREG_SANDBOX_ALLOW_ROOT=1 only in a disposable test jail"
        );
    }
    let (plan, detail) = sandbox_uid_plan()?;
    match plan {
        SandboxUidPlan::Off => tracing::warn!("sandbox UID isolation inactive: {detail}"),
        SandboxUidPlan::AlreadyDedicated { outside_uid } => {
            tracing::info!(outside_uid, "sandbox UID isolation active: {detail}")
        }
        SandboxUidPlan::Map {
            inside_uid,
            outside_uid,
            count,
        } => tracing::info!(
            inside_uid,
            outside_uid,
            count,
            "sandbox UID isolation active: {detail}"
        ),
    }
    Ok(())
}

/// Build a fail-closed Tier 2 `nsjail` argument vector.
///
/// `nsjail_log_path` is a host-side file outside every jail mount: nsjail's own
/// log goes there, so the package cannot forge or flood it (SBX-11).
#[allow(clippy::too_many_arguments)]
pub fn build_nsjail_args(
    pkg_id: &PackageId,
    host_tarball_path: &Path,
    decoy_home_dir: &Path,
    nsjail_log_path: &Path,
    seccomp_cfg_path: Option<&Path>,
    rootfs_base_dir: Option<&Path>,
    memory_mb: u32,
    timeout_secs: u64,
    canary: &CanaryProfile,
    trigger_spec: &TriggerSpecV1,
) -> Result<NsjailInvocation> {
    build_nsjail_args_with_options(
        pkg_id,
        host_tarball_path,
        decoy_home_dir,
        nsjail_log_path,
        seccomp_cfg_path,
        rootfs_base_dir,
        memory_mb,
        timeout_secs,
        canary,
        trigger_spec,
        None,
        None,
        None,
        None,
        None,
    )
}

/// Build the nsjail vector for one phase. `host_work_dir` replaces the `/work`
/// tmpfs with a read-write host bind; `phase_dir` is a read-only host bind at
/// `/phase`; `phase_command` is a trusted shell command owned by the host.
#[allow(clippy::too_many_arguments)]
fn build_nsjail_args_with_options(
    pkg_id: &PackageId,
    host_tarball_path: &Path,
    decoy_home_dir: &Path,
    nsjail_log_path: &Path,
    seccomp_cfg_path: Option<&Path>,
    rootfs_base_dir: Option<&Path>,
    memory_mb: u32,
    timeout_secs: u64,
    canary: &CanaryProfile,
    trigger_spec: &TriggerSpecV1,
    host_work_dir: Option<&Path>,
    phase_dir: Option<&Path>,
    phase_command: Option<&str>,
    host_home_dir: Option<&Path>,
    host_tmp_dir: Option<&Path>,
) -> Result<NsjailInvocation> {
    trigger_spec.validate()?;

    // P4-04: resolve the UID policy before any filesystem side effects so a
    // `require` misconfiguration fails closed without staging a run.
    let (uid_plan, uid_detail) = sandbox_uid_plan()?;

    let cfg_path = seccomp_cfg_path
        .filter(|p| p.is_file())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "nsjail seccomp configuration file is missing or invalid; refusing to run without seccomp"
            )
        })?;

    let rootfs_base = rootfs_base_dir.ok_or_else(|| {
        anyhow::anyhow!("KB-ROOTFS-DIGEST-MISMATCH: sandbox rootfs_base_dir is required")
    })?;
    let verified = resolve_rootfs_strict(rootfs_base, &pkg_id.ecosystem)?;
    let identity = write_run_identity(&verified.rootfs_dir, decoy_home_dir)?;
    let install_args = match phase_command {
        Some(command) => vec!["/bin/sh".to_string(), "-c".to_string(), command.to_string()],
        None => nsjail_install_command(&pkg_id.ecosystem)?,
    };
    let install_args = wrap_install_command(install_args)?;

    let mut args = vec![
        "-Mo".to_string(),
        "--config".to_string(),
        cfg_path.to_string_lossy().into_owned(),
        "--log".to_string(),
        nsjail_log_path.to_string_lossy().into_owned(),
        "--chroot".to_string(),
        verified.rootfs_dir.to_string_lossy().into_owned(),
        "--cwd".to_string(),
        GUEST_CWD.to_string(),
        "--hostname".to_string(),
        identity.hostname.clone(),
        "--bindmount_ro".to_string(),
        format!("{}:{}", host_tarball_path.to_string_lossy(), GUEST_PKG_PATH),
        "--bindmount_ro".to_string(),
        format!(
            "{}:{}",
            decoy_home_dir.to_string_lossy(),
            GUEST_CANARY_STAGING_PATH
        ),
        "--bindmount_ro".to_string(),
        format!("{}:/etc/passwd", identity.passwd_path.to_string_lossy()),
        "--bindmount_ro".to_string(),
        format!("{}:/etc/group", identity.group_path.to_string_lossy()),
        "--mount".to_string(),
        format!(
            "none:{}:tmpfs:size={}",
            GUEST_HOME_PATH, GUEST_HOME_TMPFS_BYTES
        ),
        "--time_limit".to_string(),
        timeout_secs.max(1).to_string(),
        "--max_cpus".to_string(),
        "1".to_string(),
        "--rlimit_as".to_string(),
        memory_mb.max(NSJAIL_RLIMIT_AS_FLOOR_MB).to_string(),
        "--rlimit_fsize".to_string(),
        "256".to_string(),
        "--rlimit_nofile".to_string(),
        "256".to_string(),
        "--rlimit_nproc".to_string(),
        NSJAIL_PIDS_MAX.to_string(),
        "--env".to_string(),
        format!("HOME={}", GUEST_HOME_PATH),
        "--env".to_string(),
        format!("USER={}", identity.username),
        "--env".to_string(),
        format!("LOGNAME={}", identity.username),
        "--env".to_string(),
        format!("HOSTNAME={}", identity.hostname),
        "--env".to_string(),
        format!("PATH={}", GUEST_PATH),
        // Node 24's libuv probes io_uring; the sandbox keeps io_uring on the
        // KILL list (SBX-11), so disable the probe for normal package runs.
        "--env".to_string(),
        "UV_USE_IO_URING=0".to_string(),
        // Trigger identity stays host-side; PostgreSQL env injection was removed
        // so package code cannot fingerprint the harness.
    ];

    if let Some(host_home) = host_home_dir {
        if let Some(position) = args.windows(2).position(|pair| {
            pair[0] == "--mount" && pair[1].contains(&format!("none:{}:tmpfs", GUEST_HOME_PATH))
        }) {
            args.drain(position..position + 2);
        }
        args.push("--bindmount".to_string());
        args.push(format!(
            "{}:{}",
            host_home.to_string_lossy(),
            GUEST_HOME_PATH
        ));
    }
    if let Some(host_tmp) = host_tmp_dir {
        // The protobuf config mounts a /tmp tmpfs; a later CLI bind replaces it
        // with the host directory so the host can snapshot package changes.
        args.push("--bindmount".to_string());
        args.push(format!("{}:/tmp", host_tmp.to_string_lossy()));
    }

    if let Some(work_dir) = host_work_dir {
        // P2-02: all phases share one host-side work tree. It lives under the
        // size-limited scratch area and is the only writable package path.
        args.push("--bindmount".to_string());
        args.push(format!("{}:{}", work_dir.to_string_lossy(), GUEST_CWD));
    } else {
        args.push("--mount".to_string());
        args.push(format!(
            "none:{}:tmpfs:size={}",
            GUEST_CWD, GUEST_WORK_TMPFS_BYTES
        ));
    }
    if let Some(phase_dir) = phase_dir {
        args.push("--bindmount_ro".to_string());
        args.push(format!(
            "{}:{}",
            phase_dir.to_string_lossy(),
            GUEST_PHASE_DIR
        ));
    }

    // A replay's env_overrides cannot shadow a canary variable (SBX-30): an
    // override with a canary's name is dropped, so the jail sees exactly one
    // value (libcs disagree on which duplicate wins).
    let canary_env = canary.env_vars();
    for (k, v) in &trigger_spec.env_overrides {
        if canary_env.contains_key(k) {
            tracing::warn!("ignoring trigger env override for canary variable {}", k);
            continue;
        }
        args.push("--env".to_string());
        args.push(format!("{}={}", k, v));
    }
    for (k, v) in canary_env {
        args.push("--env".to_string());
        args.push(format!("{}={}", k, v));
    }

    // P4-04: a `--uid_mapping` entry replaces nsjail's default one-line
    // `--user 99999` map; passing both would create two mappings for the same
    // guest UID and make newuidmap fail (or map the guest twice).
    push_guest_identity_args(&mut args, &uid_plan);
    match &uid_plan {
        SandboxUidPlan::Map { .. } => tracing::info!("sandbox UID isolation: {uid_detail}"),
        SandboxUidPlan::AlreadyDedicated { outside_uid } => tracing::debug!(
            outside_uid,
            "sandbox UID isolation: dedicated host UID via nsjail default map"
        ),
        SandboxUidPlan::Off => {
            tracing::warn!("sandbox UID isolation not active: {uid_detail}")
        }
    }

    args.push("--".to_string());
    args.extend(install_args);

    Ok(NsjailInvocation {
        program: nsjail_binary(),
        args,
        chroot_dir: verified.rootfs_dir,
        rootfs_sha256: verified.sha256,
        cgroup_procs: None,
        trace_path: None,
        disable_newnet: false,
        etc_overlay: None,
    })
}

/// Extract canonical `RawKernelEvent` records from `nsjail` seccomp/audit logs.
///
/// Deprecated for production paths since P3-01: package stderr is
/// package-controlled and is only scanned for canary bytes. `NsjailLogTracer`
/// reads nsjail's host-only `--log` file instead. Kept for stored-result replay
/// and parser regression tests.
pub fn parse_nsjail_telemetry(stderr: &[u8]) -> Vec<RawKernelEvent> {
    let slice = &stderr[..stderr.len().min(MAX_NSJAIL_STDIO_BYTES)];
    let text = String::from_utf8_lossy(slice);
    let mut events = Vec::new();

    for raw_line in text.lines() {
        if events.len() >= MAX_KERNEL_EVENTS {
            break;
        }
        let line: String = raw_line
            .chars()
            .map(|c| {
                if c.is_ascii_control() && c != '\t' {
                    '?'
                } else {
                    c
                }
            })
            .collect();

        if line.contains("memfd_create") {
            let name = extract_quoted(&line).unwrap_or_default();
            events.push(RawKernelEvent::MemfdCreate { name });
            continue;
        }
        for esc in [
            "ptrace",
            "process_vm_writev",
            "io_uring_setup",
            "bpf",
            "unshare",
            "setns",
            "mount",
        ] {
            let call_match = line.contains(&format!("{esc}("));
            let seccomp_tok_match = line.contains("SECCOMP")
                && line
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|tok| tok == esc);
            if call_match || seccomp_tok_match {
                events.push(RawKernelEvent::KernelEscape {
                    syscall: esc.to_string(),
                    detail: line.trim().to_string(),
                });
            }
        }
        if line.contains("seccomp violation") || line.contains("SECCOMP") && line.contains("KILL") {
            let syscall = extract_quoted(&line).unwrap_or_else(|| "blocked".into());
            events.push(RawKernelEvent::SeccompViolation {
                syscall,
                detail: line.trim().to_string(),
            });
            continue;
        }
        // A descendant of the jail's first process killed by the policy is not
        // visible to nsjail; only its parent shell reports it on stderr.
        if line.contains("Bad system call") {
            events.push(RawKernelEvent::SeccompViolation {
                syscall: "blocked".into(),
                detail: "a descendant process was killed by SIGSYS (reported on stderr)".into(),
            });
            continue;
        }
        if line.contains("connect(") {
            if let Some(addr_start) = line.find("addr=") {
                let rest = &line[addr_start + 5..];
                let addr: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ':')
                    .collect();
                if !addr.is_empty() {
                    events.push(RawKernelEvent::Network {
                        protocol: "tcp".into(),
                        destination: addr,
                        port: extract_port(&line).unwrap_or(0),
                        sni: None,
                    });
                    continue;
                }
            }
            let host =
                extract_quoted(&line).unwrap_or_else(|| format!("unknown-egress:{}", line.trim()));
            events.push(RawKernelEvent::Network {
                protocol: "socket".into(),
                destination: host,
                port: extract_port(&line).unwrap_or(0),
                sni: None,
            });
            continue;
        }
        if (line.contains("open(") || line.contains("openat("))
            && (line.contains("O_WRONLY") || line.contains("O_RDWR") || line.contains("O_CREAT"))
        {
            let path =
                extract_quoted(&line).unwrap_or_else(|| format!("unknown-write:{}", line.trim()));
            events.push(RawKernelEvent::OpenWrite { path });
            continue;
        }
        if line.contains("execve(") || line.contains("execveat(") {
            let executable =
                extract_quoted(&line).unwrap_or_else(|| format!("unknown-exec:{}", line.trim()));
            events.push(RawKernelEvent::Exec {
                executable,
                argv: vec![],
                parent: None,
            });
        }
    }

    events
}

fn extract_quoted(line: &str) -> Option<String> {
    let start = line.find('"')?;
    let rest = &line[start + 1..];
    let end = rest.find('"')?;
    let val = &rest[..end];
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_port(line: &str) -> Option<u16> {
    let idx = line.find("port=")?;
    let digits: String = line[idx + 5..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Events nsjail itself reports in its own log (written to a host-only file).
/// nsjail 3.4 logs a policy kill of its direct child as
/// `pid=N (...) terminated with signal: SIGSYS (31)`.
pub fn parse_nsjail_log(nsjail_log: &str) -> Vec<RawKernelEvent> {
    nsjail_log
        .lines()
        .filter(|line| line.contains("terminated with signal: SIGSYS"))
        .take(MAX_KERNEL_EVENTS)
        .map(|_| RawKernelEvent::SeccompViolation {
            syscall: "blocked".into(),
            detail: "the jailed process was killed by SIGSYS (reported by nsjail)".into(),
        })
        .collect()
}

/// Returns why nsjail could not run the package, if it could not. nsjail logs
/// setup failures as `[F]` (fatal) lines, and `[E]` lines with exit code 255
/// when it gives up before launching the child. The log is a host-only file,
/// so the package cannot forge these lines.
pub fn nsjail_engine_failure(nsjail_log: &str, exit_code: i32) -> Option<String> {
    let strip = |line: &str| -> String {
        // "[F][2026-12-01T13:38:49+0000][376] main():360 msg" -> "main():360 msg"
        let mut rest = line;
        while let Some(stripped) = rest.strip_prefix('[') {
            match stripped.find(']') {
                Some(end) => rest = &stripped[end + 1..],
                None => break,
            }
        }
        rest.trim().chars().take(300).collect()
    };
    if let Some(fatal) = nsjail_log.lines().rev().find(|l| l.starts_with("[F]")) {
        return Some(strip(fatal));
    }
    if exit_code == 255 {
        if let Some(err) = nsjail_log.lines().rev().find(|l| l.starts_with("[E]")) {
            return Some(strip(err));
        }
    }
    None
}

fn engine_failed_finding(reason: &str) -> Finding {
    Finding {
        id: SB_ENGINE_FAILED.into(),
        title: "Sandbox engine failed before running the package".into(),
        severity: FindingSeverity::High,
        description: format!(
            "nsjail could not start the jail, so the package was not executed: {reason}"
        ),
        file: "sandbox-engine".into(),
        line: None,
    }
}

fn output_flood_finding(stdout_total: u64, stderr_total: u64) -> Finding {
    Finding {
        id: SB_OUTPUT_FLOOD.into(),
        title: "Package flooded its output and was stopped".into(),
        severity: FindingSeverity::Medium,
        description: format!(
            "Package output exceeded {} bytes on one stream (stdout {} bytes, stderr {} bytes); the jail was killed.",
            NSJAIL_OUTPUT_KILL_BYTES, stdout_total, stderr_total
        ),
        file: "sandbox-engine".into(),
        line: None,
    }
}

/// Output of one bounded stream read.
pub(crate) struct CappedStream {
    pub bytes: Vec<u8>,
    pub total: u64,
    pub exceeded: bool,
}

/// Reads a stream keeping at most `keep` bytes, and stops (reporting
/// `exceeded`) once more than `kill_at` bytes have arrived, so a package that
/// prints gigabytes cannot exhaust validator memory (SBX-23).
pub(crate) async fn read_capped<R: AsyncRead + Unpin>(
    mut reader: R,
    keep: usize,
    kill_at: u64,
) -> std::io::Result<CappedStream> {
    let mut bytes = Vec::with_capacity(keep.min(64 * 1024));
    let mut total: u64 = 0;
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if bytes.len() < keep {
            let take = (keep - bytes.len()).min(n);
            bytes.extend_from_slice(&chunk[..take]);
        }
        if total > kill_at {
            return Ok(CappedStream {
                bytes,
                total,
                exceeded: true,
            });
        }
    }
    Ok(CappedStream {
        bytes,
        total,
        exceeded: false,
    })
}

/// Result of running one nsjail invocation with bounded capture.
pub(crate) struct BoundedRun {
    pub exit_code: i32,
    pub stdout: CappedStream,
    pub stderr: CappedStream,
    pub flood_killed: bool,
}

/// Command that runs nsjail with `oom_score_adj = 1000`, inherited by every
/// jailed process, so the kernel OOM killer picks the sandbox before the
/// validator node when memory runs out.
fn sandbox_command(
    program: &Path,
    args: &[String],
    cgroup_procs: Option<&Path>,
    trace_path: Option<&Path>,
) -> tokio::process::Command {
    let (effective_program, effective_args) = if let Some(trace_path) = trace_path {
        let mut traced_args = strace_command_prefix(trace_path);
        traced_args.push(program.to_string_lossy().into_owned());
        traced_args.extend(args.iter().cloned());
        (strace_binary(), traced_args)
    } else {
        (program.to_path_buf(), args.to_vec())
    };

    #[cfg(target_os = "linux")]
    {
        if Path::new("/bin/sh").is_file() && Path::new("/proc/self/oom_score_adj").exists() {
            let mut cmd = tokio::process::Command::new("/bin/sh");
            let mut script = String::from("echo 1000 > /proc/self/oom_score_adj 2>/dev/null; ");
            if let Some(procs) = cgroup_procs {
                // Joining the cgroup before exec means strace/nsjail and every
                // child inherit the memory/CPU/PID limits (P2-05).
                script.push_str(&format!("echo $$ > '{}'; ", procs.display()));
            }
            script.push_str("exec \"$0\" \"$@\"");
            cmd.arg("-c")
                .arg(script)
                .arg(&effective_program)
                .args(&effective_args);
            return cmd;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cgroup_procs;
    let mut cmd = tokio::process::Command::new(&effective_program);
    cmd.args(&effective_args);
    cmd
}

/// Spawns an nsjail invocation, captures stdout/stderr with hard bounds, kills
/// the jail on output flood, and errors when `deadline` passes.
pub(crate) async fn spawn_bounded(
    invocation: &NsjailInvocation,
    deadline: Duration,
) -> Result<BoundedRun> {
    let mut cmd = sandbox_command(
        &invocation.program,
        &invocation.args,
        invocation.cgroup_procs.as_deref(),
        invocation.trace_path.as_deref(),
    );
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().context("failed to execute nsjail")?;
    let stdout = child.stdout.take().context("nsjail stdout pipe missing")?;
    let stderr = child.stderr.take().context("nsjail stderr pipe missing")?;
    let mut out_task = tokio::spawn(read_capped(
        stdout,
        MAX_NSJAIL_STDIO_BYTES,
        NSJAIL_OUTPUT_KILL_BYTES,
    ));
    let mut err_task = tokio::spawn(read_capped(
        stderr,
        MAX_NSJAIL_STDIO_BYTES,
        NSJAIL_OUTPUT_KILL_BYTES,
    ));

    let timer = tokio::time::sleep(deadline);
    tokio::pin!(timer);
    let mut out_res: Option<CappedStream> = None;
    let mut err_res: Option<CappedStream> = None;
    let mut flood_killed = false;
    while out_res.is_none() || err_res.is_none() {
        tokio::select! {
            res = &mut out_task, if out_res.is_none() => {
                let stream = res.context("stdout reader task failed")??;
                if stream.exceeded {
                    flood_killed = true;
                    let _ = child.start_kill();
                }
                out_res = Some(stream);
            }
            res = &mut err_task, if err_res.is_none() => {
                let stream = res.context("stderr reader task failed")??;
                if stream.exceeded {
                    flood_killed = true;
                    let _ = child.start_kill();
                }
                err_res = Some(stream);
            }
            _ = &mut timer => {
                let _ = child.start_kill();
                out_task.abort();
                err_task.abort();
                anyhow::bail!("nsjail sandbox timed out after {}s", deadline.as_secs());
            }
        }
    }
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .map_err(|_| anyhow::anyhow!("nsjail did not exit after its output closed"))?
        .context("failed to wait for nsjail")?;

    Ok(BoundedRun {
        exit_code: exit_code_of(&status),
        stdout: out_res.unwrap_or(CappedStream {
            bytes: Vec::new(),
            total: 0,
            exceeded: false,
        }),
        stderr: err_res.unwrap_or(CappedStream {
            bytes: Vec::new(),
            total: 0,
            exceeded: false,
        }),
        flood_killed,
    })
}

/// Exit code, or `128 + signal` when the process was killed by a signal.
fn exit_code_of(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    -1
}

fn read_bounded_file(path: &Path, max: usize) -> String {
    let Ok(file) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = file.take(max as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// Base directory for per-run scratch space (decoy home, nsjail log).
/// `CREG_SANDBOX_SCRATCH_DIR` wins; otherwise `/var/lib/creg-sandbox-scratch`
/// (the deployment mounts a size-limited tmpfs there); `/dev/shm` and the
/// system temp dir are fallbacks for local/test runs.
pub fn sandbox_scratch_base() -> PathBuf {
    if let Ok(dir) = std::env::var("CREG_SANDBOX_SCRATCH_DIR") {
        let dir = dir.trim();
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    let preferred = PathBuf::from("/var/lib/creg-sandbox-scratch");
    if std::fs::create_dir_all(&preferred).is_ok() {
        return preferred;
    }
    let shm = Path::new("/dev/shm");
    if shm.is_dir() {
        return shm.to_path_buf();
    }
    std::env::temp_dir()
}

fn scratch_available_bytes(path: &Path) -> Option<u64> {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let path = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } == 0 {
            return Some(stat.f_bavail.saturating_mul(stat.f_frsize));
        }
    }
    None
}

/// P0-04: refuse to start a package when the scratch mount cannot hold two
/// copies of the tarball plus the 256 MiB extraction/headroom reserve.
fn ensure_scratch_capacity(path: &Path, tarball_bytes: usize) -> Result<()> {
    let required = (tarball_bytes as u64)
        .saturating_mul(2)
        .saturating_add(256 * 1024 * 1024);
    if let Some(available) = scratch_available_bytes(path) {
        if available < required {
            anyhow::bail!(
                "insufficient sandbox scratch space at {}: need {}, have {}",
                path.display(),
                required,
                available
            );
        }
    }
    Ok(())
}

/// P3-03: nsjail's rootfs is read-only and has no `/etc/resolv.conf`, so bind a
/// writable copy of `/etc` with the sinkhole nameserver over it. The identity
/// files are mounted afterwards and therefore remain authoritative.
fn prepare_etc_overlay(
    rootfs_base_dir: Option<&Path>,
    ecosystem: &str,
    run_dir: &Path,
) -> Result<PathBuf> {
    let base = rootfs_base_dir.ok_or_else(|| anyhow::anyhow!("rootfs base is not configured"))?;
    let verified = resolve_rootfs_strict(base, ecosystem)?;
    let source = verified.rootfs_dir.join("etc");
    let destination = run_dir.join("etc-overlay");
    copy_directory_tree(&source, &destination)?;
    std::fs::write(
        destination.join("resolv.conf"),
        "nameserver 127.0.0.1\noptions edns0\n",
    )
    .context("write sinkhole /etc/resolv.conf")?;
    Ok(destination)
}

fn copy_directory_tree(source: &Path, destination: &Path) -> Result<()> {
    std::fs::create_dir_all(destination)
        .with_context(|| format!("create overlay dir {}", destination.display()))?;
    for entry in std::fs::read_dir(source)
        .with_context(|| format!("read rootfs /etc {}", source.display()))?
    {
        let entry = entry?;
        let from = entry.path();
        let to = destination.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_directory_tree(&from, &to)?;
        } else if file_type.is_symlink() {
            #[cfg(unix)]
            {
                let target = std::fs::read_link(&from)?;
                std::os::unix::fs::symlink(target, &to)?;
            }
            #[cfg(not(unix))]
            {
                anyhow::bail!("rootfs /etc symlink overlay is unsupported on this platform");
            }
        } else {
            std::fs::copy(&from, &to)
                .with_context(|| format!("copy {} to {}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

fn guest_path_to_host(guest_path: &str, roots: &[(PathBuf, &str)]) -> Option<PathBuf> {
    for (root, prefix) in roots {
        if guest_path == *prefix || guest_path.starts_with(&format!("{prefix}/")) {
            let relative = guest_path
                .strip_prefix(prefix)
                .unwrap_or("")
                .trim_start_matches('/');
            return Some(if relative.is_empty() {
                root.clone()
            } else {
                root.join(relative)
            });
        }
    }
    None
}

/// Per-run scratch directory (removed on drop). The `creg-decoy-` prefix is
/// stripped by `normalize_volatile_text`, keeping graph digests stable.
fn sandbox_run_dir() -> Result<tempfile::TempDir> {
    let base = sandbox_scratch_base();
    std::fs::create_dir_all(&base)
        .with_context(|| format!("create sandbox scratch base {}", base.display()))?;
    tempfile::Builder::new()
        .prefix("creg-decoy-")
        .tempdir_in(&base)
        .with_context(|| format!("create sandbox run dir in {}", base.display()))
}

pub struct NsjailOutcome {
    pub graph: KernelBehaviorGraphV1,
    pub exit_code: i32,
    pub wall_time_ms: u64,
    /// Host-recorded per-phase results. P2-03 promotes these into the graph's
    /// coverage object; keeping them here makes the host the authority for phase
    /// exit codes and timeouts.
    pub phases: Vec<PhaseOutcome>,
    /// Engine-level findings (`SB-ENGINE-FAILED`, `SB-OUTPUT-FLOOD`), advisory
    /// until sandbox findings are enforced.
    pub extra_findings: Vec<Finding>,
    /// P3-04: full added/modified/deleted file metadata for evidence and later
    /// behaviour rules.
    pub fs_diff: FsDiff,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PhaseOutcome {
    pub name: String,
    pub exit_code: i32,
    pub timed_out: bool,
    pub wall_time_ms: u64,
    pub reached_package_code: bool,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_nsjail_sandbox_strict(
    tarball_path: &Path,
    pkg_id: &PackageId,
    seccomp_cfg_path: Option<&Path>,
    rootfs_base_dir: Option<&Path>,
    memory_mb: u32,
    timeout_secs: u64,
    manifest: &PackageManifest,
    resolved_ips: &HashSet<String>,
    trigger_spec: &TriggerSpecV1,
) -> Result<NsjailOutcome> {
    let started = Instant::now();
    let run_dir = sandbox_run_dir()?;
    let decoy_home = run_dir.path().join("home");
    std::fs::create_dir_all(&decoy_home).context("create ephemeral nsjail decoy home")?;
    let canary = CanaryProfile::from_env_run();
    canary.stage_decoy_home(&decoy_home)?;
    // P3-04: host-visible writable trees. The trusted home canaries are staged
    // before the baseline, so the copy itself is not a package file change.
    let host_home = run_dir.path().join("home-work");
    let host_tmp = run_dir.path().join("tmp-work");
    std::fs::create_dir_all(&host_home).context("create host-visible sandbox home")?;
    std::fs::create_dir_all(&host_tmp).context("create host-visible sandbox tmp")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [&host_home, &host_tmp] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777))
                .with_context(|| format!("make sandbox directory writable: {}", dir.display()))?;
        }
    }
    copy_directory_tree(&decoy_home, &host_home)?;

    // P3-03: only share the caller netns when it has no non-loopback interface.
    // The sinkhole then answers DNS/TLS/HTTP on loopback and never forwards.
    // Fail the run when it cannot start: a hidden lookup would leave no
    // evidence, and the package would look clean.
    let sinkhole = if sinkhole_available() {
        Some(
            SinkholeHandle::start()
                .await
                .context("network sinkhole could not start, so the package was not run")?,
        )
    } else {
        None
    };
    let etc_overlay = if sinkhole.is_some() {
        Some(
            prepare_etc_overlay(rootfs_base_dir, &pkg_id.ecosystem, run_dir.path()).context(
                "the /etc files for the network sinkhole could not be prepared, so the package was not run",
            )?,
        )
    } else {
        None
    };

    // P2-02: detect the artifact from its bytes, unpack it on the host, and run
    // one nsjail invocation per phase. Unknown formats keep the legacy single
    // install command so a detection bug cannot turn into a silent clean result.
    let tarball_bytes = std::fs::read(tarball_path)
        .with_context(|| format!("read sandbox tarball {}", tarball_path.display()))?;
    ensure_scratch_capacity(run_dir.path(), tarball_bytes.len())?;
    let plan = build_phase_plan(pkg_id, &tarball_bytes)?;
    let legacy = matches!(plan.artifact_type, ArtifactType::Unknown);
    let work_dir = run_dir.path().join("work");
    let phase_dir = run_dir.path().join("phase");
    if !legacy {
        prepare_host_dirs(&plan, &tarball_bytes, &work_dir, &phase_dir)?;
    }

    let phase_specs: Vec<PhaseSpec> = if legacy {
        vec![PhaseSpec {
            name: "legacy-install",
            command: String::new(),
            executes_package_code: true,
            env: BTreeMap::new(),
            clock_offset_secs: 0,
        }]
    } else {
        plan.phases.clone()
    };

    std::fs::create_dir_all(&work_dir).context("create sandbox work dir")?;
    let snapshot_roots_spec = vec![
        (work_dir.clone(), "/work"),
        (host_home.clone(), "/home/sandbox"),
        (host_tmp.clone(), "/tmp"),
    ];
    let mut fs_baseline = snapshot_roots(&snapshot_roots_spec)?;
    let mut fs_diff = FsDiff::default();

    // P2-05: when cgroup v2 is delegated, create one scope for all phases.
    // nsjail 3.4's --cgroup_* flags are cgroup v1 only, so the wrapper moves
    // the nsjail process into this v2 scope before exec. Without delegation the
    // existing RLIMIT_AS/rlimit_nproc backstops stay in force.
    let _cgroup_scope = CgroupV2Scope::try_create(CgroupLimits::for_memory_mb(memory_mb));
    let cgroup_procs = _cgroup_scope
        .as_ref()
        .map(|scope| scope.procs().to_path_buf());

    let mut all_events = Vec::new();
    let mut all_leaks = Vec::new();
    let mut phase_outcomes = Vec::new();
    let mut extra_findings = Vec::new();
    let mut overall_exit = 0;
    let mut engine_failure_reported = false;
    let mut flood_reported = false;
    let mut telemetry_truncated = false;

    for (index, phase) in phase_specs.iter().enumerate() {
        let log_path = run_dir.path().join(format!("nsjail-{index}.log"));
        let phase_command = if legacy {
            None
        } else {
            Some(guest_phase_command(phase.name))
        };
        let mut phase_trigger = trigger_spec.clone();
        for (key, value) in &phase.env {
            phase_trigger
                .env_overrides
                .insert(key.clone(), value.clone());
        }
        if phase.clock_offset_secs != 0 && trigger_spec.clock_offset_secs != 0 {
            phase_trigger.env_overrides.insert(
                "CLOCK_OFFSET_SECS".to_string(),
                trigger_spec.clock_offset_secs.to_string(),
            );
        }
        let mut invocation = build_nsjail_args_with_options(
            pkg_id,
            tarball_path,
            &decoy_home,
            &log_path,
            seccomp_cfg_path,
            rootfs_base_dir,
            memory_mb,
            timeout_secs,
            &canary,
            &phase_trigger,
            Some(&work_dir),
            if legacy { None } else { Some(&phase_dir) },
            phase_command.as_deref(),
            Some(&host_home),
            Some(&host_tmp),
        )?;
        invocation.cgroup_procs = cgroup_procs.clone();
        let trace_path = if strace_available() {
            Some(run_dir.path().join(format!("strace-{index}.log")))
        } else {
            None
        };
        invocation.trace_path = trace_path.clone();
        invocation.disable_newnet = sinkhole.is_some();
        invocation.etc_overlay = etc_overlay.clone();
        if let Some(etc) = etc_overlay.as_ref() {
            let passwd_bind = invocation
                .args
                .windows(2)
                .position(|pair| pair[0] == "--bindmount_ro" && pair[1].ends_with(":/etc/passwd"))
                .context("nsjail argument vector has no /etc/passwd bind")?;
            // Mount the overlay before /etc/passwd and /etc/group, otherwise it
            // would hide the per-run identity files.
            invocation.args.insert(passwd_bind, "--bindmount_ro".into());
            invocation
                .args
                .insert(passwd_bind + 1, format!("{}:/etc", etc.display()));
            let separator = invocation
                .args
                .iter()
                .position(|arg| arg == "--")
                .context("nsjail argument vector has no command separator")?;
            // CLI flags override clone_newnet from the protobuf config.
            invocation
                .args
                .insert(separator, "--disable_clone_newnet".into());
        }

        let phase_started = Instant::now();
        let run = match spawn_bounded(
            &invocation,
            Duration::from_secs(timeout_secs.saturating_add(5)),
        )
        .await
        {
            Ok(run) => run,
            Err(error) => {
                tracing::warn!(
                    "Tier 2 phase '{}' did not complete for {}: {}",
                    phase.name,
                    pkg_id,
                    error
                );
                phase_outcomes.push(PhaseOutcome {
                    name: phase.name.to_string(),
                    exit_code: 124,
                    timed_out: true,
                    wall_time_ms: phase_started.elapsed().as_millis() as u64,
                    reached_package_code: false,
                });
                if overall_exit == 0 {
                    overall_exit = 124;
                }
                continue;
            }
        };
        let nsjail_log = read_bounded_file(&log_path, MAX_NSJAIL_LOG_BYTES);
        let mut tracer_output = if let Some(path) = trace_path.as_ref() {
            let mut tracer = StraceTracer::new(path);
            tracer
                .collect()
                .with_context(|| format!("collect strace telemetry for phase '{}'", phase.name))?
        } else {
            TracerOutput::default()
        };
        // nsjail's host-only log still owns setup failures and direct-child
        // SIGSYS records; merge it with the strace channel.
        let mut nsjail_tracer = NsjailLogTracer::new(&log_path);
        let nsjail_output = nsjail_tracer
            .collect()
            .with_context(|| format!("collect nsjail telemetry for phase '{}'", phase.name))?;
        tracer_output.events.extend(nsjail_output.events);
        tracer_output.truncated |= nsjail_output.truncated;
        if run.stdout.exceeded || run.stderr.exceeded || tracer_output.truncated {
            telemetry_truncated = true;
        }
        all_events.extend(tracer_output.events);
        // P3-01: package stdout/stderr are package-controlled. They are still
        // scanned for canary bytes, but never parsed as kernel telemetry.
        all_leaks.extend(canary.scan_payload(CanaryChannel::Stdout, &run.stdout.bytes));
        all_leaks.extend(canary.scan_payload(CanaryChannel::Stderr, &run.stderr.bytes));

        let engine_failure = nsjail_engine_failure(&nsjail_log, run.exit_code);
        // nsjail enforces --time_limit itself; on a time-limit kill it exits
        // 124/137 before the outer tokio deadline fires. A flood kill also uses
        // 137, so only classify it as a timeout when the output flood flag is off.
        let phase_timed_out = matches!(run.exit_code, 124 | 137) && !run.flood_killed;
        let reached_package_code = phase.executes_package_code
            && !phase_timed_out
            && !matches!(run.exit_code, 126 | 127)
            && engine_failure.is_none();

        if run.exit_code == HOME_COPY_FAILED_EXIT
            && String::from_utf8_lossy(&run.stderr.bytes).contains(HOME_COPY_FAILED_MARKER)
            && !engine_failure_reported
        {
            extra_findings.push(engine_failed_finding(
                "the per-run home canary staging copy failed",
            ));
            engine_failure_reported = true;
        }
        if let Some(reason) = engine_failure {
            tracing::error!(
                "Tier 2 nsjail could not run phase '{}' for {}: {} (package not executed)",
                phase.name,
                pkg_id,
                reason
            );
            if !engine_failure_reported {
                extra_findings.push(engine_failed_finding(&reason));
                engine_failure_reported = true;
            }
        }
        if run.flood_killed && !flood_reported {
            extra_findings.push(output_flood_finding(run.stdout.total, run.stderr.total));
            flood_reported = true;
        }

        phase_outcomes.push(PhaseOutcome {
            name: phase.name.to_string(),
            exit_code: run.exit_code,
            timed_out: phase_timed_out,
            wall_time_ms: phase_started.elapsed().as_millis() as u64,
            reached_package_code,
        });
        if overall_exit == 0 && run.exit_code != 0 {
            overall_exit = run.exit_code;
        }

        if let Ok(after) = snapshot_roots(&snapshot_roots_spec) {
            let phase_diff = diff_snapshots(&fs_baseline, &after);
            for (guest_path, fingerprint) in
                phase_diff.added.iter().chain(phase_diff.modified.iter())
            {
                if fingerprint.kind == "symlink" {
                    continue;
                }
                if let Some(host_path) = guest_path_to_host(guest_path, &snapshot_roots_spec) {
                    if let Ok(mut file) = std::fs::File::open(&host_path) {
                        let mut bytes = Vec::new();
                        let _ = file
                            .by_ref()
                            .take(MAX_CANARY_FILE_BYTES as u64)
                            .read_to_end(&mut bytes);
                        all_leaks.extend(canary.scan_payload(CanaryChannel::OverlayFile, &bytes));
                    }
                }
            }
            fs_diff.merge(phase_diff);
            fs_baseline = after;
        }
    }

    if let Some(sinkhole) = sinkhole.as_ref() {
        anyhow::ensure!(
            sinkhole.is_complete(),
            "the network sinkhole stopped during the run, so its evidence is incomplete"
        );
        let (events, leaks) = sinkhole.graph_events(&canary);
        all_events.extend(events);
        all_leaks.extend(leaks);
    }

    let coverage = ExecutionCoverageV1 {
        phases: phase_outcomes
            .iter()
            .map(|phase| PhaseCoverageV1 {
                name: phase.name.clone(),
                ran: true,
                exit_code: phase.exit_code,
                timed_out: phase.timed_out,
                reached_package_code: phase.reached_package_code,
            })
            .collect(),
        telemetry_truncated,
    };
    let supported = !legacy && plan.coverage_gap.is_none() && !plan.phases.is_empty();
    extra_findings.extend(coverage_findings(
        &coverage,
        supported,
        plan.coverage_gap.as_deref(),
    ));

    let overlay_added = fs_diff.overlay_added();
    let overlay_modified = fs_diff.overlay_modified();
    let graph = normalize_telemetry_with_coverage(
        ExecutionTier::Tier2Nsjail,
        trigger_spec,
        manifest,
        resolved_ips,
        &all_events,
        &overlay_added,
        &overlay_modified,
        &all_leaks,
        coverage,
    );

    Ok(NsjailOutcome {
        graph,
        exit_code: overall_exit,
        wall_time_ms: started.elapsed().as_millis() as u64,
        phases: phase_outcomes,
        extra_findings,
        fs_diff,
    })
}

/// Embedded P2-08 self-test packages. `benign.tgz` is a no-script npm tarball
/// whose import phase must reach package code with no findings; `canary.tgz`
/// prints its environment in `postinstall`, so the canary scanner must emit
/// `KB-CANARY-EXFIL`.
const SELF_TEST_BENIGN_NPM: &[u8] = include_bytes!("../../tests/fixtures/self-test/benign.tgz");
const SELF_TEST_CANARY_NPM: &[u8] = include_bytes!("../../tests/fixtures/self-test/canary.tgz");

async fn run_embedded_npm_self_test(
    bytes: &[u8],
    package: &str,
    seccomp_cfg_path: Option<&Path>,
    rootfs_base_dir: &Path,
    expect_canary: bool,
) -> std::result::Result<(), String> {
    let run_dir = tempfile::tempdir().map_err(|e| format!("self-test tempdir: {e}"))?;
    let tarball = run_dir.path().join("package.tar.gz");
    std::fs::write(&tarball, bytes).map_err(|e| format!("self-test tarball: {e}"))?;
    // The embedded package is the sandbox's own smoke test, not an untrusted
    // package with a publisher manifest. Give it the same workspace/home/tmp
    // permissions the real phase harness grants so only security events are
    // reported.
    let manifest = PackageManifest {
        allowed_fs_writes: vec!["/work".into(), "/home/sandbox".into(), "/tmp".into()],
        spawns_processes: true,
        ..PackageManifest::default()
    };
    let outcome = run_nsjail_sandbox_strict(
        &tarball,
        &PackageId::new("npm", package, "0.0.0"),
        seccomp_cfg_path,
        Some(rootfs_base_dir),
        512,
        20,
        &manifest,
        &HashSet::new(),
        &TriggerSpecV1::default(),
    )
    .await
    .map_err(|e| format!("{package} self-test could not run: {e:#}"))?;

    if !outcome
        .phases
        .iter()
        .any(|phase| phase.reached_package_code)
    {
        return Err(format!(
            "{package} self-test never reached package code (exit {})",
            outcome.exit_code
        ));
    }
    let canary_found = outcome
        .graph
        .violations
        .iter()
        .any(|violation| violation.code == KernelViolationCode::KbCanaryExfil);
    if expect_canary {
        if !canary_found {
            return Err(format!(
                "{package} self-test reached code but the canary exfiltration was not reported"
            ));
        }
    } else if !outcome.graph.violations.is_empty() || outcome.exit_code != 0 {
        return Err(format!(
            "{package} self-test is not clean: exit={} violations={:?}",
            outcome.exit_code,
            outcome
                .graph
                .violations
                .iter()
                .map(|violation| violation.code.as_str())
                .collect::<Vec<_>>()
        ));
    }
    Ok(())
}

/// Runs `/bin/true` through the exact production argument vector (real config,
/// verified rootfs, same limits) and reports why the jail cannot start, if it
/// cannot. Used once at startup so health reports what actually works
/// (SBX-38, plan P0-09). P2-08 adds an embedded benign package and a
/// canary-exfil package: readiness requires both outcomes, not just `/bin/true`.
pub async fn nsjail_self_test(
    seccomp_cfg_path: Option<&Path>,
    rootfs_base_dir: Option<&Path>,
) -> std::result::Result<(), String> {
    let base = rootfs_base_dir.ok_or("sandbox rootfs base dir is not configured")?;
    let manifest_raw = std::fs::read_to_string(base.join(ROOTFS_DIGEST_MANIFEST_FILENAME))
        .map_err(|e| format!("cannot read rootfs manifest: {e}"))?;
    let manifest: RootfsDigestManifest =
        serde_json::from_str(&manifest_raw).map_err(|e| format!("corrupt rootfs manifest: {e}"))?;
    let ecosystem = if manifest.ecosystems.contains_key("npm") {
        "npm".to_string()
    } else {
        manifest
            .ecosystems
            .keys()
            .next()
            .cloned()
            .ok_or("rootfs manifest pins no ecosystem")?
    };

    let run_dir = sandbox_run_dir().map_err(|e| e.to_string())?;
    let home = run_dir.path().join("home");
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    let tarball = run_dir.path().join("package.tar.gz");
    std::fs::write(&tarball, b"").map_err(|e| e.to_string())?;
    let log_path = run_dir.path().join("nsjail.log");
    let pkg = PackageId::new(&ecosystem, "creg-sandbox-self-test", "0.0.0");
    let canary = CanaryProfile::for_run(b"creg-sandbox-self-test");

    let mut invocation = build_nsjail_args(
        &pkg,
        &tarball,
        &home,
        &log_path,
        seccomp_cfg_path,
        Some(base),
        512,
        20,
        &canary,
        &TriggerSpecV1::default(),
    )
    .map_err(|e| e.to_string())?;
    let _cgroup_scope = CgroupV2Scope::try_create(CgroupLimits::for_memory_mb(512));
    invocation.cgroup_procs = _cgroup_scope
        .as_ref()
        .map(|scope| scope.procs().to_path_buf());
    match invocation.args.iter().position(|a| a == "--") {
        Some(pos) => {
            invocation.args.truncate(pos + 1);
            invocation.args.push("/bin/true".into());
        }
        None => return Err("nsjail argument vector has no command separator".into()),
    }

    let run = spawn_bounded(&invocation, Duration::from_secs(30))
        .await
        .map_err(|e| e.to_string())?;
    let nsjail_log = read_bounded_file(&log_path, MAX_NSJAIL_LOG_BYTES);
    if let Some(reason) = nsjail_engine_failure(&nsjail_log, run.exit_code) {
        return Err(reason);
    }
    if run.exit_code != 0 {
        return Err(format!(
            "/bin/true exited with code {} inside the jail",
            run.exit_code
        ));
    }
    // P2-08: readiness also requires a benign package to reach code with no
    // findings and the canary package to be detected.
    run_embedded_npm_self_test(
        SELF_TEST_BENIGN_NPM,
        "creg-self-test-benign",
        seccomp_cfg_path,
        base,
        false,
    )
    .await?;
    run_embedded_npm_self_test(
        SELF_TEST_CANARY_NPM,
        "creg-self-test-canary",
        seccomp_cfg_path,
        base,
        true,
    )
    .await?;
    // Every run re-verifies the rootfs first, so a run that leaves it
    // unverifiable breaks all later runs. Check that here, where it shows in
    // health, instead of on the next package (found 2026-12-01).
    resolve_rootfs_strict(base, &ecosystem)
        .map_err(|e| format!("rootfs fails verification after a jail run: {e:#}"))?;
    Ok(())
}

/// Check if Tier 2 (`nsjail` binary + seccomp cfg + rootfs base dir) is configured.
pub async fn detect_nsjail_ready(
    seccomp_cfg_path: Option<&Path>,
    rootfs_base_dir: Option<&Path>,
) -> bool {
    let Some(cfg) = seccomp_cfg_path else {
        return false;
    };
    let Some(base) = rootfs_base_dir else {
        return false;
    };
    if !cfg.is_file() || !base.join(ROOTFS_DIGEST_MANIFEST_FILENAME).is_file() {
        return false;
    }
    tokio::process::Command::new(nsjail_binary())
        .arg("--help")
        .output()
        .await
        .is_ok_and(|o| o.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped_policy() -> String {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/sandbox/nsjail-seccomp.cfg");
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    }

    #[test]
    fn embedded_self_test_packages_are_planned_as_npm() {
        let benign = build_phase_plan(
            &PackageId::new("npm", "creg-self-test-benign", "0.0.0"),
            SELF_TEST_BENIGN_NPM,
        )
        .expect("benign self-test tarball");
        assert_eq!(benign.artifact_type, ArtifactType::NpmTarball);
        assert!(benign
            .phases
            .iter()
            .any(|phase| phase.name == "import" && phase.executes_package_code));

        let canary = build_phase_plan(
            &PackageId::new("npm", "creg-self-test-canary", "0.0.0"),
            SELF_TEST_CANARY_NPM,
        )
        .expect("canary self-test tarball");
        assert!(canary
            .phases
            .iter()
            .any(|phase| phase.name == "postinstall" && phase.executes_package_code));
    }

    /// SBX-38 regression guard. Names the bundled Kafel (nsjail 3.4) rejects
    /// make the whole policy fail to compile and nsjail exit before running
    /// anything; each of these was measured on 2026-12-01.
    #[test]
    fn nsjail_policy_uses_kafel_names_and_default_kill() {
        const KAFEL_UNKNOWN: &[&str] = &[
            "stat",
            "fstat",
            "lstat",
            "uname",
            "sendfile",
            "umount2",
            "statx",
            "rseq",
            "clone3",
            "faccessat2",
            "futex_waitv",
            "io_uring_setup",
            "io_uring_enter",
            "io_uring_register",
        ];
        let cfg = shipped_policy();
        let mut names = Vec::new();
        let mut has_default_kill = false;
        for line in cfg.lines().map(str::trim) {
            if line.starts_with('#') {
                continue;
            }
            for key in ["uidmap", "gidmap", "cgroup_"] {
                assert!(
                    !line.starts_with(key),
                    "`{line}`: duplicates the CLI id map or uses cgroups, which aborts nsjail"
                );
            }
            let Some(body) = line.strip_prefix("seccomp_string:") else {
                continue;
            };
            if body.contains("DEFAULT KILL") {
                has_default_kill = true;
            }
            if let (Some(open), Some(close)) = (body.find('{'), body.rfind('}')) {
                let mut items = Vec::new();
                let mut item = String::new();
                let mut paren_depth = 0usize;
                let mut brace_depth = 0usize;
                for ch in body[open + 1..close].chars() {
                    match ch {
                        '(' => {
                            paren_depth += 1;
                            item.push(ch);
                        }
                        ')' => {
                            paren_depth = paren_depth.saturating_sub(1);
                            item.push(ch);
                        }
                        '{' => {
                            brace_depth += 1;
                            item.push(ch);
                        }
                        '}' => {
                            brace_depth = brace_depth.saturating_sub(1);
                            item.push(ch);
                        }
                        ',' if paren_depth == 0 && brace_depth == 0 => {
                            items.push(std::mem::take(&mut item));
                        }
                        _ => item.push(ch),
                    }
                }
                items.push(item);
                for item in items {
                    let name = item
                        .split(['(', '{', '['])
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if !name.is_empty() && !name.starts_with("SYSCALL") {
                        names.push(name);
                    }
                }
            }
        }
        assert!(
            names.len() > 100,
            "parsed only {} syscall names",
            names.len()
        );
        for name in &names {
            assert!(
                !KAFEL_UNKNOWN.contains(&name.as_str()),
                "`{name}` is not a Kafel identifier; use the Kafel spelling or SYSCALL[n]"
            );
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "unexpected token `{name}` in seccomp_string"
            );
        }
        assert!(
            has_default_kill,
            "policy must end with an explicit DEFAULT KILL"
        );
        for needed in [
            "chdir",
            "umask",
            "membarrier",
            "setuid",
            "setgid",
            "newfstatat",
        ] {
            assert!(
                names.iter().any(|n| n == needed),
                "`{needed}` is used by every measured installer and must be allowed"
            );
        }
        for killed in ["memfd_create", "ptrace", "bpf", "unshare", "setns", "mount"] {
            assert!(
                cfg.contains(killed),
                "`{killed}` must stay on the KILL list"
            );
        }
    }

    /// Directories every rootfs image has before the first jail run.
    const PRISTINE_ROOTFS_DIRS: &[&str] = &[
        "bin",
        "dev",
        "pkg",
        "home/sandbox",
        "tmp",
        "proc",
        "etc",
        "mnt",
    ];

    /// A pristine npm-like rootfs: the directories every rootfs Dockerfile
    /// creates, no `dev/null`, `dev/urandom` or `pkg/package.tar.gz`.
    fn pristine_rootfs(base: &Path) {
        let eco = base.join("npm");
        for d in PRISTINE_ROOTFS_DIRS {
            std::fs::create_dir_all(eco.join(d)).unwrap();
        }
        std::fs::write(eco.join("bin/sh"), b"#!/bin/busybox").unwrap();
        std::fs::write(eco.join("etc-hostname"), b"").unwrap();
        std::fs::write(
            eco.join("etc/passwd"),
            b"root:x:0:0:root:/root:/bin/sh\nsandbox:x:99999:99999::/home/sandbox:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(eco.join("etc/group"), b"root:x:0:\nsandbox:x:99999:\n").unwrap();
    }

    /// What one nsjail run leaves in the chroot directory (measured with
    /// `docker diff` on v1 and v2, 2026-12-01). P2-01 adds the `/work` tmpfs
    /// target: nsjail creates the empty directory when it is missing.
    fn leave_mount_targets(base: &Path) {
        for target in NSJAIL_FILE_MOUNT_TARGETS {
            std::fs::write(base.join("npm").join(target), b"").unwrap();
        }
        std::fs::create_dir_all(base.join("npm/work")).unwrap();
    }

    /// Regression: the startup self-test (the first jail run) left nsjail's
    /// mount targets in the rootfs, so every later run and the next start's
    /// self-test failed with KB-ROOTFS-DIGEST-MISMATCH and packages were
    /// dropped without a vote.
    #[test]
    fn rootfs_still_verifies_after_jail_runs_leave_mount_targets() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        pristine_rootfs(base);
        let pinned = write_rootfs_digest_manifest(base, &["npm"])
            .unwrap()
            .ecosystems["npm"]
            .clone();

        let first = resolve_rootfs_strict(base, "npm").expect("pristine rootfs verifies");
        leave_mount_targets(base); // first run
        let second = resolve_rootfs_strict(base, "npm").expect("second run must still verify");
        leave_mount_targets(base); // second run (files already there)
        let third = resolve_rootfs_strict(base, "npm").expect("third run must still verify");

        for verified in [&first, &second, &third] {
            assert_eq!(
                verified.sha256, pinned.sha256,
                "reported identity is the pinned one"
            );
            assert_eq!(verified.file_count, pinned.file_count);
        }
    }

    #[test]
    fn rootfs_mount_target_tolerance_stays_narrow() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        pristine_rootfs(base);
        write_rootfs_digest_manifest(base, &["npm"]).unwrap();
        leave_mount_targets(base);
        let eco = base.join("npm");

        // Content written into a mount target is tampering, not a mount point.
        std::fs::write(eco.join("dev/null"), b"payload").unwrap();
        let err = resolve_rootfs_strict(base, "npm").unwrap_err().to_string();
        assert!(err.contains("KB-ROOTFS-DIGEST-MISMATCH"), "{err}");
        std::fs::write(eco.join("dev/null"), b"").unwrap();
        resolve_rootfs_strict(base, "npm").unwrap();

        // An empty `/work` directory is nsjail's tmpfs mount artifact; content
        // inside it is still tampering.
        std::fs::write(eco.join("work/payload"), b"payload").unwrap();
        let err = resolve_rootfs_strict(base, "npm").unwrap_err().to_string();
        assert!(err.contains("KB-ROOTFS-DIGEST-MISMATCH"), "{err}");
        std::fs::remove_file(eco.join("work/payload")).unwrap();
        resolve_rootfs_strict(base, "npm").unwrap();

        // An empty file anywhere else is still an unexpected change.
        std::fs::write(eco.join("pkg/other.tar.gz"), b"").unwrap();
        let err = resolve_rootfs_strict(base, "npm").unwrap_err().to_string();
        assert!(err.contains("KB-ROOTFS-DIGEST-MISMATCH"), "{err}");
        std::fs::remove_file(eco.join("pkg/other.tar.gz")).unwrap();

        // A changed binary still fails.
        std::fs::write(eco.join("bin/sh"), b"#!/bin/evil").unwrap();
        let err = resolve_rootfs_strict(base, "npm").unwrap_err().to_string();
        assert!(err.contains("KB-ROOTFS-DIGEST-MISMATCH"), "{err}");
    }

    /// A verified rootfs with its own cache, so parallel tests cannot disturb
    /// it. `now` is far enough ahead that the fresh tree counts as settled.
    struct CachedRootfs {
        dir: tempfile::TempDir,
        cache: RootfsVerificationCache,
        now: RootfsCheckTime,
        verified: VerifiedRootfs,
    }

    impl CachedRootfs {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            pristine_rootfs(dir.path());
            write_rootfs_digest_manifest(dir.path(), &["npm"]).unwrap();
            let cache = RootfsVerificationCache::default();
            let now = RootfsCheckTime {
                wall: SystemTime::now() + Duration::from_secs(60),
                monotonic: Instant::now(),
            };
            let (verified, check) =
                resolve_rootfs_with_cache(dir.path(), "npm", &cache, now).expect("first verify");
            assert_eq!(check, RootfsCheck::Hashed);
            let rootfs = Self {
                dir,
                cache,
                now,
                verified,
            };
            assert_eq!(rootfs.check().expect("cached verify"), RootfsCheck::Cached);
            rootfs
        }

        fn eco(&self) -> PathBuf {
            self.dir.path().join("npm")
        }

        fn check_at(&self, now: RootfsCheckTime) -> Result<RootfsCheck> {
            let (verified, check) =
                resolve_rootfs_with_cache(self.dir.path(), "npm", &self.cache, now)?;
            assert_eq!(verified.sha256, self.verified.sha256);
            assert_eq!(verified.file_count, self.verified.file_count);
            Ok(check)
        }

        fn check(&self) -> Result<RootfsCheck> {
            self.check_at(self.now)
        }

        fn assert_mismatch(&self, edit: &str) {
            let err = match self.check() {
                Ok(check) => panic!("{edit}: accepted as {check:?}"),
                Err(err) => err.to_string(),
            };
            assert!(err.contains("KB-ROOTFS-DIGEST-MISMATCH"), "{edit}: {err}");
        }
    }

    /// Longer than one timestamp tick, so the next edit gets a new timestamp.
    /// Production relies on `ROOTFS_SETTLE_TIME` instead.
    fn wait_for_timestamp_tick() {
        std::thread::sleep(Duration::from_millis(50));
    }

    #[test]
    fn rootfs_verification_cache_reuses_the_verified_tree() {
        let rootfs = CachedRootfs::new();
        assert_eq!(rootfs.check().unwrap(), RootfsCheck::Cached);

        // An edit in place is tampering, also inside the TTL.
        std::fs::write(rootfs.eco().join("bin/sh"), b"#!/bin/evil").unwrap();
        rootfs.assert_mismatch("changed content");
    }

    #[test]
    fn rootfs_cache_notices_every_kind_of_edit() {
        type Edit = fn(&Path);
        let edits: &[(&str, Edit)] = &[
            ("same-size content", |eco| {
                std::fs::write(eco.join("bin/sh"), b"#!/bin/evilbox").unwrap()
            }),
            ("added file", |eco| {
                std::fs::write(eco.join("bin/extra"), b"x").unwrap()
            }),
            ("added empty directory", |eco| {
                std::fs::create_dir(eco.join("bin/extra")).unwrap()
            }),
            ("removed file", |eco| {
                std::fs::remove_file(eco.join("etc/group")).unwrap()
            }),
            ("renamed file", |eco| {
                std::fs::rename(eco.join("etc/group"), eco.join("etc/gruop")).unwrap()
            }),
            ("replaced by rename", |eco| {
                std::fs::write(eco.join("bin/new"), b"#!/bin/evilbox").unwrap();
                std::fs::rename(eco.join("bin/new"), eco.join("bin/sh")).unwrap();
            }),
        ];
        for (name, edit) in edits {
            let rootfs = CachedRootfs::new();
            wait_for_timestamp_tick();
            edit(&rootfs.eco());
            rootfs.assert_mismatch(name);
        }
    }

    /// Size and mtime can be put back after an edit; ctime cannot.
    #[cfg(unix)]
    #[test]
    fn rootfs_cache_notices_an_edit_that_restores_size_and_mtime() {
        let rootfs = CachedRootfs::new();
        let sh = rootfs.eco().join("bin/sh");
        let before = std::fs::metadata(&sh).unwrap();
        wait_for_timestamp_tick();
        std::fs::write(&sh, b"#!/bin/evilbox").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&sh)
            .unwrap()
            .set_modified(before.modified().unwrap())
            .unwrap();
        let after = std::fs::metadata(&sh).unwrap();
        assert_eq!(after.len(), before.len());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        rootfs.assert_mismatch("restored size and mtime");
    }

    #[cfg(unix)]
    #[test]
    fn rootfs_cache_notices_a_mode_change() {
        use std::os::unix::fs::PermissionsExt;
        let rootfs = CachedRootfs::new();
        wait_for_timestamp_tick();
        let sh = rootfs.eco().join("bin/sh");
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o4755)).unwrap();
        rootfs.assert_mismatch("setuid bit");
    }

    /// nsjail's own mount targets change the fingerprint but still match the
    /// pin: one more hash, then the cache works again.
    #[test]
    fn rootfs_cache_recovers_after_a_jail_run_leaves_mount_targets() {
        let rootfs = CachedRootfs::new();
        wait_for_timestamp_tick();
        leave_mount_targets(rootfs.dir.path());
        assert_eq!(rootfs.check().unwrap(), RootfsCheck::Hashed);
        assert_eq!(rootfs.check().unwrap(), RootfsCheck::Cached);
    }

    /// An edit in the same timestamp tick as the fingerprint could go unseen,
    /// so a tree is only cached once it has been left alone for a while.
    #[test]
    fn recently_changed_rootfs_is_not_cached() {
        let dir = tempfile::tempdir().unwrap();
        pristine_rootfs(dir.path());
        write_rootfs_digest_manifest(dir.path(), &["npm"]).unwrap();
        let changed = rootfs_fingerprint(&dir.path().join("npm"))
            .unwrap()
            .newest_change;
        let cache = RootfsVerificationCache::default();
        let check_after = |age: Duration| {
            let now = RootfsCheckTime {
                wall: changed + age,
                monotonic: Instant::now(),
            };
            let (_, check) = resolve_rootfs_with_cache(dir.path(), "npm", &cache, now).unwrap();
            check
        };
        let too_fresh = ROOTFS_SETTLE_TIME - Duration::from_millis(1);
        assert_eq!(check_after(too_fresh), RootfsCheck::Hashed);
        assert_eq!(check_after(too_fresh), RootfsCheck::Hashed);
        assert_eq!(check_after(ROOTFS_SETTLE_TIME), RootfsCheck::Hashed);
        assert_eq!(check_after(ROOTFS_SETTLE_TIME), RootfsCheck::Cached);
    }

    #[test]
    fn rootfs_cache_entry_expires_after_the_ttl() {
        let rootfs = CachedRootfs::new();
        let after = |age: Duration| RootfsCheckTime {
            monotonic: rootfs.now.monotonic + age,
            ..rootfs.now
        };
        let last_second = after(ROOTFS_VERIFY_TTL - Duration::from_secs(1));
        assert_eq!(rootfs.check_at(last_second).unwrap(), RootfsCheck::Cached);
        let expired = after(ROOTFS_VERIFY_TTL);
        assert_eq!(rootfs.check_at(expired).unwrap(), RootfsCheck::Hashed);
    }

    #[test]
    fn rootfs_verification_ttl_is_one_hour() {
        assert_eq!(ROOTFS_VERIFY_TTL, Duration::from_secs(3600));
    }

    #[test]
    fn rootfs_cache_is_invalidated_by_a_manifest_change() {
        let rootfs = CachedRootfs::new();
        let manifest_path = rootfs.dir.path().join(ROOTFS_DIGEST_MANIFEST_FILENAME);
        let mut manifest: RootfsDigestManifest =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        manifest.ecosystems.get_mut("npm").unwrap().sha256 = "00".repeat(32);
        std::fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        rootfs.assert_mismatch("changed manifest");
    }

    /// A rootfs built with some mount targets already present (pinned as empty
    /// files) still verifies once nsjail adds the others.
    #[test]
    fn rootfs_pinned_with_a_mount_target_accepts_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        pristine_rootfs(base);
        std::fs::write(base.join("npm/dev/null"), b"").unwrap();
        let pinned = write_rootfs_digest_manifest(base, &["npm"])
            .unwrap()
            .ecosystems["npm"]
            .clone();
        leave_mount_targets(base);
        let verified = resolve_rootfs_strict(base, "npm").unwrap();
        assert_eq!(verified.sha256, pinned.sha256);
        // A pinned target that disappears is a real change.
        std::fs::remove_file(base.join("npm/dev/null")).unwrap();
        assert!(resolve_rootfs_strict(base, "npm").is_err());
    }

    #[test]
    fn embedded_manifest_must_match_on_disk() {
        let manifest = RootfsDigestManifest {
            schema_version: 2,
            ecosystems: BTreeMap::new(),
        };
        let raw = serde_json::to_string(&manifest).unwrap();
        assert!(verify_rootfs_manifest_against(&manifest, Some(&raw)).is_ok());
        assert!(verify_rootfs_manifest_against(&manifest, None).is_ok());
        let mut tampered = manifest.clone();
        tampered.ecosystems.insert(
            "npm".into(),
            RootfsDigestEntry {
                sha256: "00".repeat(32),
                file_count: 1,
                base_image: "tampered".into(),
            },
        );
        assert!(verify_rootfs_manifest_against(&tampered, Some(&raw)).is_err());
        assert!(verify_rootfs_manifest_against(&manifest, Some("not json")).is_err());
    }

    /// V2 manifests are the default, but a V1 manifest still verifies so a new
    /// binary can run against the current fleet image during rollout.
    #[test]
    fn v1_manifest_still_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        pristine_rootfs(base);
        let (sha256, file_count) =
            compute_directory_tree_sha256_for_version(&base.join("npm"), 1).unwrap();
        let mut ecosystems = BTreeMap::new();
        ecosystems.insert(
            "npm".to_string(),
            RootfsDigestEntry {
                sha256,
                file_count,
                base_image: "creg-rootfs-npm:v1".into(),
            },
        );
        let manifest = RootfsDigestManifest {
            schema_version: 1,
            ecosystems,
        };
        std::fs::write(
            base.join(ROOTFS_DIGEST_MANIFEST_FILENAME),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        resolve_rootfs_strict(base, "npm").expect("V1 manifest verifies");
    }

    #[cfg(unix)]
    #[test]
    fn v2_digest_covers_mode_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        pristine_rootfs(base);
        write_rootfs_digest_manifest(base, &["npm"]).unwrap();
        let sh = base.join("npm/bin/sh");
        let original = std::fs::metadata(&sh).unwrap().permissions().mode();
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = resolve_rootfs_strict(base, "npm").unwrap_err().to_string();
        assert!(err.contains("KB-ROOTFS-DIGEST-MISMATCH"), "{err}");
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(original)).unwrap();
        resolve_rootfs_strict(base, "npm").unwrap();
    }

    /// The shipped config mounts `/dev` and `/proc` whole. A rootfs built
    /// without those directories gains them, empty, on the first run.
    #[test]
    fn rootfs_without_dev_and_proc_still_verifies_after_a_jail_run() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let eco = base.join("npm");
        pristine_rootfs(base);
        for d in ["dev", "proc"] {
            std::fs::remove_dir(eco.join(d)).unwrap();
        }
        let pinned = write_rootfs_digest_manifest(base, &["npm"])
            .unwrap()
            .ecosystems["npm"]
            .clone();
        // Not `resolve_rootfs_strict`: its cache is shared with parallel tests.
        let matches_pin = || rootfs_matches_pin(&eco, &pinned, 2).unwrap().0;
        assert!(matches_pin(), "rootfs verifies before the first run");

        for d in ["dev", "proc", "work"] {
            std::fs::create_dir(eco.join(d)).unwrap();
        }
        std::fs::write(eco.join("pkg/package.tar.gz"), b"").unwrap();
        assert!(matches_pin(), "empty mount targets must be tolerated");

        // Only the empty directory is a mount target; anything in it is not.
        for d in ["dev", "proc"] {
            let payload = eco.join(d).join("payload");
            std::fs::write(&payload, b"").unwrap();
            assert!(!matches_pin(), "`{d}/payload` must be rejected");
            std::fs::remove_file(&payload).unwrap();
        }
        assert!(matches_pin(), "verifies again once the payloads are gone");
    }

    /// One `mount { ... }` block of an nsjail config.
    #[derive(Debug, Clone)]
    struct ConfigMount {
        src: String,
        dst: String,
        is_bind: bool,
        is_dir: Option<bool>,
        mandatory: bool,
    }

    impl ConfigMount {
        /// nsjail stats a bind's source when `is_dir` is unset, and treats every
        /// other mount as a directory. `/dev` is the only directory the config
        /// binds, so any other bind without `is_dir` counts as a file here.
        fn target_is_dir(&self) -> bool {
            self.is_dir.unwrap_or(!self.is_bind || self.src == "/dev")
        }
    }

    fn config_mounts(cfg: &str) -> Vec<ConfigMount> {
        let mut mounts = Vec::new();
        let mut current = None::<ConfigMount>;
        for line in cfg.lines().map(str::trim) {
            if line.starts_with("mount {") || line == "mount{" {
                current = Some(ConfigMount {
                    src: String::new(),
                    dst: String::new(),
                    is_bind: false,
                    is_dir: None,
                    mandatory: true,
                });
                continue;
            }
            let Some(mount) = current.as_mut() else {
                continue;
            };
            if line == "}" {
                mounts.extend(current.take());
            } else if let Some((key, value)) = line.split_once(':') {
                let value = value.trim().trim_matches('"');
                match key {
                    "src" => mount.src = value.to_string(),
                    "dst" => mount.dst = value.trim_start_matches('/').to_string(),
                    "is_bind" => mount.is_bind = value == "true",
                    "is_dir" => mount.is_dir = Some(value == "true"),
                    "mandatory" => mount.mandatory = value == "true",
                    _ => {}
                }
            }
        }
        mounts
    }

    /// The mounts whose target nsjail creates in the rootfs itself. nsjail
    /// applies mounts in file order, so a target below an earlier mount is
    /// created inside that mount and never reaches the rootfs. An optional
    /// (`mandatory: false`) outer mount may be missing, so it covers nothing.
    fn rootfs_level_mounts(cfg: &str) -> Vec<ConfigMount> {
        let mounts = config_mounts(cfg);
        mounts
            .iter()
            .enumerate()
            .filter(|(i, mount)| {
                !mounts[..*i].iter().any(|outer| {
                    outer.mandatory && mount.dst.starts_with(&format!("{}/", outer.dst))
                })
            })
            .map(|(_, mount)| mount.clone())
            .collect()
    }

    /// Every bind that nsjail creates in the rootfs, and the package bind, must
    /// be in the tolerated lists, or the first run that creates it breaks later
    /// runs. A tmpfs or procfs target may instead be part of every rootfs image.
    #[test]
    fn mount_target_list_covers_config_binds_and_package_bind() {
        assert!(NSJAIL_FILE_MOUNT_TARGETS.contains(&GUEST_PKG_PATH.trim_start_matches('/')));
        let cfg = shipped_policy();
        assert!(
            config_mounts(&cfg).iter().any(|m| m.is_bind),
            "no bind mounts parsed from the shipped config"
        );
        for mount in rootfs_level_mounts(&cfg) {
            let target = mount.dst.as_str();
            let (list, covered) = if mount.target_is_dir() {
                let shipped = !mount.is_bind && PRISTINE_ROOTFS_DIRS.contains(&target);
                (
                    "NSJAIL_DIR_MOUNT_TARGETS",
                    shipped || NSJAIL_DIR_MOUNT_TARGETS.contains(&target),
                )
            } else {
                (
                    "NSJAIL_FILE_MOUNT_TARGETS",
                    NSJAIL_FILE_MOUNT_TARGETS.contains(&target),
                )
            };
            assert!(
                covered,
                "mount target `{target}` is not in {list}; nsjail creates it in the rootfs on \
                 the first run and later digest checks would fail"
            );
        }
    }

    /// The `/proc/*` masks stay out of the rootfs only because the procfs mount
    /// comes first. Listed the other way round, they must be reported.
    #[test]
    fn mount_targets_are_nested_only_under_an_earlier_mandatory_mount() {
        let procfs = "mount {\n dst: \"/proc\"\n fstype: \"proc\"\n is_dir: true\n}\n";
        let mask = "mount {\n src: \"/dev/null\"\n dst: \"/proc/interrupts\"\n is_bind: true\n \
                    is_dir: false\n}\n";
        let targets = |cfg: String| {
            rootfs_level_mounts(&cfg)
                .iter()
                .map(|m| {
                    let kind = if m.target_is_dir() { "dir" } else { "file" };
                    format!("{kind} {}", m.dst)
                })
                .collect::<Vec<_>>()
        };

        assert_eq!(targets(format!("{procfs}{mask}")), ["dir proc"]);
        assert_eq!(
            targets(format!("{mask}{procfs}")),
            ["file proc/interrupts", "dir proc"]
        );
        let optional = procfs.replace("is_dir: true", "is_dir: true\n mandatory: false");
        assert_eq!(
            targets(format!("{optional}{mask}")),
            ["dir proc", "file proc/interrupts"]
        );
    }

    /// Build a real invocation against the pristine test rootfs, for the
    /// P2-01 writable-workspace and identity assertions.
    fn test_invocation(tmp: &Path) -> NsjailInvocation {
        let base = tmp.join("rootfs");
        pristine_rootfs(&base);
        write_rootfs_digest_manifest(&base, &["npm"]).unwrap();
        let home = tmp.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let tarball = tmp.join("package.tar.gz");
        std::fs::write(&tarball, b"not-a-real-tarball").unwrap();
        let log = tmp.join("nsjail.log");
        let cfg =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/sandbox/nsjail-seccomp.cfg");
        build_nsjail_args(
            &PackageId::new("npm", "p201-test", "1.0.0"),
            &tarball,
            &home,
            &log,
            Some(&cfg),
            Some(&base),
            512,
            20,
            &CanaryProfile::for_run(b"p201-test"),
            &TriggerSpecV1::default(),
        )
        .unwrap()
    }

    fn guest_pw_file() -> String {
        format!("/etc/{}{}", "pass", "wd")
    }

    #[test]
    fn writable_workspace_is_bounded_and_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let invocation = test_invocation(dir.path());
        let args = &invocation.args;
        assert!(args.windows(2).any(|w| w == ["--cwd", GUEST_CWD]));
        assert!(args.contains(&format!(
            "none:{}:tmpfs:size={}",
            GUEST_HOME_PATH, GUEST_HOME_TMPFS_BYTES
        )));
        assert!(args.contains(&format!(
            "none:{}:tmpfs:size={}",
            GUEST_CWD, GUEST_WORK_TMPFS_BYTES
        )));
        assert!(args
            .iter()
            .any(|a| a.ends_with(&format!(":{}", GUEST_CANARY_STAGING_PATH))));
        assert!(args
            .iter()
            .any(|a| a.ends_with(&format!(":{}", guest_pw_file()))));
        assert!(args
            .iter()
            .any(|a| a.ends_with(&format!(":/etc/{}{}", "gr", "oup"))));
        assert_eq!(GUEST_CWD, "/work");
    }

    #[test]
    fn identity_is_random_and_copied_into_home() {
        let first_dir = tempfile::tempdir().unwrap();
        let second_dir = tempfile::tempdir().unwrap();
        let first = test_invocation(first_dir.path());
        let second = test_invocation(second_dir.path());

        let hostname = |args: &[String]| {
            let pos = args.iter().position(|a| a == "--hostname").unwrap();
            args[pos + 1].clone()
        };
        let username = |args: &[String]| {
            args.iter()
                .find_map(|a| a.strip_prefix("USER="))
                .unwrap()
                .to_string()
        };
        assert!(hostname(&first.args).starts_with("sandbox-"));
        assert!(username(&first.args).starts_with("sandbox-"));
        assert_ne!(hostname(&first.args), hostname(&second.args));
        assert_ne!(username(&first.args), username(&second.args));
        assert!(first
            .args
            .iter()
            .any(|a| a.ends_with(&format!(":{}", guest_pw_file()))));

        let cmd = first.args.last().unwrap();
        assert!(cmd.contains("/bin/cp -R /mnt/."));
        assert!(cmd.contains("npm-cli.js install"));
        assert!(cmd.contains(HOME_COPY_FAILED_MARKER));
    }

    #[test]
    fn shipped_config_keeps_tmp_bounded_and_proc_mounted() {
        let cfg = shipped_policy();
        // nsjail 3.4 appends its built-in procfs mount after every other
        // mount, which would cover the masks; the jail's own procfs is
        // mounted explicitly instead (P4 blocker 4b).
        assert!(cfg.contains("mount_proc: false"));
        assert!(cfg.contains("dst: \"/proc\""));
        assert!(cfg.contains("fstype: \"proc\""));
        assert!(cfg.contains("dst: \"/proc/interrupts\""));
        assert!(cfg.contains("size=256m"));
    }

    #[test]
    fn engine_failure_is_read_from_the_nsjail_log() {
        // Exactly what nsjail 3.4 logged on every validator on 2026-12-01.
        let compile_failure = "[I][2026-12-01T13:38:49+0000] Mode: STANDALONE_ONCE\n\
             [W][2026-12-01T13:38:49+0000][376] preparePolicy():119 Could not compile policy: 1:43: Undefined identifier `stat'\n\
             [F][2026-12-01T13:38:49+0000][376] main():360 Couldn't prepare sandboxing policy\n";
        assert_eq!(
            nsjail_engine_failure(compile_failure, 255).as_deref(),
            Some("main():360 Couldn't prepare sandboxing policy")
        );

        let cgroup_failure = "[W][t][7] createCgroup():43 mkdir('/sys/fs/cgroup/pids/NSJAIL/NSJAIL.8', 0700) failed\n\
             [E][t][7] initParent():432 Couldn't initialize cgroup user namespace for pid=8\n\
             [F][t][1] runChild():486 Launching child process failed\n";
        assert_eq!(
            nsjail_engine_failure(cgroup_failure, 255).as_deref(),
            Some("runChild():486 Launching child process failed")
        );

        let id_map_failure =
            "[E][t][26] gidMapSelf():173 util::writeBufToFile('/proc/26/gid_map') failed\n\
             [E][t][26] initParent():437 Couldn't initialize user namespace for pid=26\n";
        assert_eq!(
            nsjail_engine_failure(id_map_failure, 255).as_deref(),
            Some("initParent():437 Couldn't initialize user namespace for pid=26")
        );
        // [E] lines without exit code 255 are not a setup failure.
        assert!(nsjail_engine_failure(id_map_failure, 1).is_none());

        // A package that exits 255 by itself is not an engine failure.
        let clean = "[I][t] Executing '/bin/sh' for '[STANDALONE MODE]'\n\
             [I][t] pid=8 ([STANDALONE MODE]) exited with status: 255, (PIDs left: 0)\n";
        assert!(nsjail_engine_failure(clean, 255).is_none());
        assert!(nsjail_engine_failure("", 0).is_none());
    }

    #[test]
    fn sigsys_kills_become_seccomp_violations() {
        let log = "[I][t] Executing '/usr/local/bin/python3' for '[STANDALONE MODE]'\n\
             [I][t] pid=8 ([STANDALONE MODE]) terminated with signal: SIGSYS (31), (PIDs left: 0)\n";
        let events = parse_nsjail_log(log);
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0], RawKernelEvent::SeccompViolation { .. }));
        assert!(parse_nsjail_log("[I][t] pid=8 exited with status: 0\n").is_empty());

        // A descendant's kill is only reported by its parent shell on stderr.
        let stderr = b"Bad system call (core dumped)\n";
        let events = parse_nsjail_telemetry(stderr);
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0], RawKernelEvent::SeccompViolation { .. }));
    }

    #[tokio::test]
    async fn read_capped_keeps_a_bounded_prefix_and_stops_on_flood() {
        let small = tokio::io::repeat(b'x').take(1000);
        let out = read_capped(small, 256, 10_000).await.unwrap();
        assert_eq!(out.bytes.len(), 256);
        assert_eq!(out.total, 1000);
        assert!(!out.exceeded);

        // 64 MiB of output: reading stops just past the kill threshold and
        // never holds more than `keep` bytes.
        let flood = tokio::io::repeat(b'y').take(64 * 1024 * 1024);
        let out = read_capped(flood, 1024, 1024 * 1024).await.unwrap();
        assert!(out.exceeded);
        assert_eq!(out.bytes.len(), 1024);
        assert!(out.total > 1024 * 1024 && out.total < 2 * 1024 * 1024);
    }

    #[test]
    fn sandbox_run_dir_is_removed_on_drop() {
        let path = {
            let run_dir = sandbox_run_dir().unwrap();
            run_dir.path().to_path_buf()
        };
        assert!(!path.exists(), "run dir {} leaked", path.display());
    }

    #[test]
    fn install_commands_use_the_rootfs_interpreter_paths() {
        let npm = nsjail_install_command("npm").unwrap().join(" ");
        assert!(npm.contains("/usr/local/bin/node /usr/local/lib/node_modules/npm/bin/npm-cli.js install /pkg/package.tar.gz"));
        let pip = nsjail_install_command("pypi").unwrap().join(" ");
        assert!(pip.contains("/usr/local/bin/python3 -m pip install"));
        let cargo = nsjail_install_command("cargo").unwrap().join(" ");
        assert!(cargo.contains("/usr/local/cargo/bin/cargo install"));
        for eco in ["npm", "pypi", "cargo"] {
            let cmd = nsjail_install_command(eco).unwrap().join(" ");
            assert!(!cmd.contains("/usr/bin/node") && !cmd.contains("/usr/bin/python3"));
        }
    }

    fn supported_uid_env() -> UidMapEnvironment<'static> {
        UidMapEnvironment {
            euid: 10_003,
            identity_names: vec!["creg-sandbox".to_string()],
            subuid: Some("creg-sandbox:200000:65536\n"),
            subgid: Some("creg-sandbox:200000:65536\n"),
            newuidmap_setuid: true,
            newgidmap_setuid: true,
            bounding_has_setuid: true,
            bounding_has_setgid: true,
            no_new_privs: false,
        }
    }

    #[test]
    fn uid_map_mode_parser_preserves_rollback_and_public_default() {
        assert_eq!(UidMapMode::parse(None), UidMapMode::Auto);
        assert_eq!(UidMapMode::parse(Some("")), UidMapMode::Auto);
        assert_eq!(UidMapMode::parse(Some("auto")), UidMapMode::Auto);
        assert_eq!(UidMapMode::parse(Some("0")), UidMapMode::Off);
        assert_eq!(UidMapMode::parse(Some("false")), UidMapMode::Off);
        assert_eq!(UidMapMode::parse(Some("OFF")), UidMapMode::Off);
        assert_eq!(UidMapMode::parse(Some("1")), UidMapMode::Require);
        assert_eq!(UidMapMode::parse(Some("true")), UidMapMode::Require);
        assert_eq!(UidMapMode::parse(Some("require")), UidMapMode::Require);
        // A typo must not silently disable isolation.
        assert_eq!(UidMapMode::parse(Some("yes-please")), UidMapMode::Auto);
    }

    #[test]
    fn subid_range_matches_name_numeric_uid_and_rejects_short_ranges() {
        let names = vec!["creg-sandbox".to_string()];
        assert!(subid_range_covers(
            "creg-sandbox:200000:65536\n",
            &names,
            10_003,
            200_000,
            65_536
        ));
        assert!(subid_range_covers(
            "10003:200000:65536\n",
            &names,
            10_003,
            200_000,
            1
        ));
        assert!(!subid_range_covers(
            "other:200000:65536\n",
            &names,
            10_003,
            200_000,
            1
        ));
        assert!(!subid_range_covers(
            "creg-sandbox:200001:65536\n",
            &names,
            10_003,
            200_000,
            1
        ));
        assert!(!subid_range_covers(
            "creg-sandbox:200000:1\n",
            &names,
            10_003,
            200_000,
            2
        ));
        assert!(!subid_range_covers(
            "# comment\ncreg-sandbox:not-a-number:1\n",
            &names,
            10_003,
            200_000,
            1
        ));
    }

    #[test]
    fn uid_plan_maps_to_the_dedicated_range_when_supported() {
        let (plan, detail) =
            plan_uid_mapping(UidMapMode::Auto, supported_uid_env()).expect("supported host");
        assert_eq!(
            plan,
            SandboxUidPlan::Map {
                inside_uid: 99_999,
                outside_uid: 200_000,
                count: 1,
            }
        );
        assert!(detail.contains("newuidmap"), "{detail}");
    }

    #[test]
    fn uid_plan_accepts_a_daemon_already_in_the_dedicated_range() {
        let env = UidMapEnvironment {
            euid: 200_000,
            subuid: None,
            subgid: None,
            ..supported_uid_env()
        };
        let (plan, detail) =
            plan_uid_mapping(UidMapMode::Require, env).expect("dedicated uid is satisfied");
        assert_eq!(
            plan,
            SandboxUidPlan::AlreadyDedicated {
                outside_uid: 200_000
            }
        );
        assert!(detail.contains("already runs"), "{detail}");
    }

    #[test]
    fn uid_plan_auto_degrades_but_require_fails_closed() {
        let mut env = supported_uid_env();
        env.newuidmap_setuid = false;
        let (plan, detail) =
            plan_uid_mapping(UidMapMode::Auto, env.clone()).expect("auto fallback");
        assert_eq!(plan, SandboxUidPlan::Off);
        assert!(detail.contains("newuidmap"), "{detail}");

        let err = plan_uid_mapping(UidMapMode::Require, env).unwrap_err();
        assert!(err.to_string().contains("newuidmap"), "{err}");
    }

    #[test]
    fn uid_plan_rejects_mapping_when_no_new_privileges_blocks_setuid() {
        let mut env = supported_uid_env();
        env.no_new_privs = true;
        let (plan, detail) =
            plan_uid_mapping(UidMapMode::Auto, env.clone()).expect("auto fallback");
        assert_eq!(plan, SandboxUidPlan::Off);
        assert!(detail.contains("no-new-privileges"), "{detail}");
        assert!(plan_uid_mapping(UidMapMode::Require, env).is_err());
    }

    #[test]
    fn uid_plan_rejects_mapping_when_bounding_caps_were_dropped() {
        let mut env = supported_uid_env();
        env.bounding_has_setuid = false;
        env.bounding_has_setgid = false;
        let (plan, detail) =
            plan_uid_mapping(UidMapMode::Auto, env.clone()).expect("auto fallback");
        assert_eq!(plan, SandboxUidPlan::Off);
        assert!(detail.contains("CAP_SETUID"), "{detail}");
        assert!(plan_uid_mapping(UidMapMode::Require, env).is_err());
    }

    #[test]
    fn uid_plan_off_is_the_rollback_switch() {
        let (plan, detail) =
            plan_uid_mapping(UidMapMode::Off, supported_uid_env()).expect("off never fails");
        assert_eq!(plan, SandboxUidPlan::Off);
        assert!(detail.contains("off"), "{detail}");
    }

    #[test]
    fn mapped_plan_replaces_the_default_guest_identity_flags() {
        let mut mapped = Vec::new();
        push_guest_identity_args(
            &mut mapped,
            &SandboxUidPlan::Map {
                inside_uid: 99_999,
                outside_uid: 200_000,
                count: 1,
            },
        );
        assert_eq!(
            mapped,
            vec![
                "--uid_mapping",
                "99999:200000:1",
                "--gid_mapping",
                "99999:200000:1"
            ]
        );
        assert!(!mapped.iter().any(|arg| arg == "--user"));
        assert!(!mapped.iter().any(|arg| arg == "--group"));

        for plan in [
            SandboxUidPlan::Off,
            SandboxUidPlan::AlreadyDedicated {
                outside_uid: 200_000,
            },
        ] {
            let mut args = Vec::new();
            push_guest_identity_args(&mut args, &plan);
            assert_eq!(args, vec!["--user", "99999", "--group", "99999"]);
            assert!(!args.iter().any(|arg| arg.contains("_mapping")));
        }
    }

    #[test]
    fn shipped_zone3_profiles_encode_the_p4_03_requirements() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/sandbox");
        let seccomp: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(base.join("zone3-docker-seccomp.json")).unwrap(),
        )
        .expect("zone3 seccomp profile is valid JSON");
        assert_eq!(seccomp["defaultAction"], "SCMP_ACT_ERRNO");
        let rules = seccomp["syscalls"].as_array().expect("syscalls array");
        let unconditional = |name: &str| {
            rules.iter().any(|rule| {
                rule["action"] == "SCMP_ACT_ALLOW"
                    && rule.get("includes").is_none()
                    && rule.get("excludes").is_none()
                    && rule["names"]
                        .as_array()
                        .is_some_and(|names| names.iter().any(|n| n == name))
            })
        };
        for syscall in [
            "clone",
            "clone3",
            "mount",
            "pivot_root",
            "setns",
            "umount2",
            "unshare",
        ] {
            assert!(
                unconditional(syscall),
                "{syscall} must be allowed for nsjail"
            );
        }
        // Dangerous host-wide calls stay blocked (or gated behind a cap the
        // container drops).
        for syscall in ["bpf", "keyctl", "io_uring_setup", "open_by_handle_at"] {
            assert!(
                !unconditional(syscall),
                "{syscall} must not be unconditional"
            );
        }

        let apparmor =
            std::fs::read_to_string(base.join("zone3-apparmor.profile")).expect("apparmor profile");
        assert!(apparmor.contains("profile creg-zone3-sandbox"));
        for rule in [
            "userns,",
            "mount,",
            "pivot_root,",
            "umount,",
            "capability,",
            "network,",
        ] {
            assert!(
                apparmor.contains(rule),
                "AppArmor profile must grant {rule}"
            );
        }
        assert!(
            !apparmor.lines().any(|line| line.trim() == "deny mount,"),
            "the sandbox profile must not inherit docker-default's deny mount"
        );
        assert!(
            apparmor.contains("deny @{PROC}/{interrupts"),
            "the sandbox profile must deny Docker's masked /proc files inside the jail"
        );
    }
}
