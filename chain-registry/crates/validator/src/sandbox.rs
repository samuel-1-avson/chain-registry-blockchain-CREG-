//! Stage 2: 3-Tier Behavioral Kernel Sandbox (`VNA-14` – `VNA-17`).
//!
//! Engine waterfall:
//!   1. Tier 1 — Firecracker microVM + `jailer` + in-guest eBPF CO-RE + host sinkhole (Linux `/dev/kvm`)
//!   2. Tier 2 — Hardened `nsjail` + SHA-256 digest-pinned Alpine rootfs + required seccomp-BPF
//!   3. Tier 3 — Standalone WASM/WASI only (`wasmtime >= 40`, 64 KiB stdio cap, fuel + epoch timeout)
//!   4. Dev bypass — explicit `CREG_DEV_SANDBOX=true` + `CREG_TESTNET=true` (never public/production)
//!   5. Fail closed — refuse to vote without isolated behavioral verification

use crate::bundle::AnalysisBundleSet;
use crate::kernel_sandbox::{
    detect_cgroup_v2, detect_firecracker_ready, detect_nsjail_ready, nsjail_self_test,
    run_firecracker_sandbox, run_nsjail_sandbox_strict, CgroupV2Status, KernelBehaviorGraphV1,
    TriggerSpecV1, ROOTFS_DIGEST_MANIFEST_FILENAME, SB_ENGINE_FAILED, SB_OUTPUT_FLOOD,
};
use anyhow::Result;
use common::{Finding, FindingSeverity, PackageManifest};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// SHA-256 of the seccomp policy file, reported in the sandbox health note so
/// an operator can pin the exact policy version a validator loaded (D5).
fn seccomp_policy_sha256(path: Option<&Path>) -> String {
    match path.and_then(|p| std::fs::read(p).ok()) {
        Some(bytes) => hex::encode(Sha256::digest(&bytes)),
        None => "unavailable".to_string(),
    }
}

fn firecracker_requested() -> bool {
    std::env::var("CREG_SANDBOX_ENGINE")
        .map(|value| value.trim().eq_ignore_ascii_case("firecracker"))
        .unwrap_or(false)
}

async fn command_ready(program: &str, args: &[&str]) -> bool {
    match tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
    {
        Ok(output) if output.status.success() => true,
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(
                "Sandbox engine '{}' unavailable: exit={} stderr={}",
                program,
                output.status,
                stderr.trim()
            );
            false
        }
        Err(err) => {
            tracing::debug!("Sandbox engine '{}' not found: {}", program, err);
            false
        }
    }
}

// ── Public Types ────────────────────────────────────────────────────────────

/// Reported sandbox engine status for health/runtime-config surfaces (`MAL-001`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SandboxStatus {
    /// Engine that will be used for behavioural analysis:
    /// "firecracker", "nsjail", "dev-bypass", or "none".
    pub engine: String,
    /// True when `CREG_DEV_SANDBOX=true` is active for local testnet development.
    pub dev_bypass: bool,
    /// True when the active engine provides hardware/kernel isolation (`firecracker` or `nsjail`).
    pub isolated: bool,
    /// True when isolated native execution is unavailable.
    pub degraded: bool,
    /// Human-readable status note for operators.
    pub note: String,
    /// cgroup v2 delegation probe (P2-05); always populated at startup.
    #[serde(default)]
    pub cgroup_v2: CgroupV2Status,
    /// Set when an engine is installed but its startup self-test failed, so it
    /// cannot run packages (SBX-38). `isolated` is false in that case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_test_error: Option<String>,
}

static SANDBOX_STATUS: tokio::sync::OnceCell<SandboxStatus> = tokio::sync::OnceCell::const_new();
static NSJAIL_SELF_TEST_LOOP: OnceLock<()> = OnceLock::new();

/// P2-08: keep the embedded benign/canary self-test fresh while the validator
/// is running. The startup probe already ran it once; this repeats every six
/// hours and only logs failures, because health/metrics already reflect the
/// startup result and a later failure must not silently change the vote.
fn spawn_nsjail_self_test_loop(
    seccomp_cfg_path: Option<PathBuf>,
    rootfs_base_dir: Option<PathBuf>,
) {
    if NSJAIL_SELF_TEST_LOOP.set(()).is_err() {
        return;
    }
    tokio::spawn(async move {
        let interval = Duration::from_secs(6 * 60 * 60);
        loop {
            tokio::time::sleep(interval).await;
            if let Err(reason) =
                nsjail_self_test(seccomp_cfg_path.as_deref(), rootfs_base_dir.as_deref()).await
            {
                tracing::error!("periodic sandbox self-test failed: {reason}");
            }
        }
    });
}

/// Policy bundles under which sandbox findings count toward the vote. Empty
/// until a sandbox build has passed the corpus gates and the coordinated
/// promotion (implementation plan, section 2): until then every validator
/// treats sandbox findings as advisory, so they cannot split `evidence_digest`.
pub const SANDBOX_ENFORCING_POLICY_BUNDLES: &[&str] = &[];

/// Engine-level sandbox finding ids that are advisory while sandbox findings
/// are not enforced. All `KB-*` and `SB-*` findings are covered as well, and
/// so is `DF004`, which the diff stage derives from the hosts a run contacted.
pub const SHADOW_SANDBOX_FINDING_IDS: &[&str] = &[
    SB_ENGINE_FAILED,
    SB_OUTPUT_FLOOD,
    "SB-NOT-EXECUTED",
    "SB-INSTALL-FAILED",
    "SB-TIMEOUT",
    "SB-TELEMETRY-TRUNCATED",
    "SB-COVERAGE-GAP",
    "DF004",
];

/// True when the active policy bundle enforces sandbox findings.
pub fn sandbox_findings_enforced() -> bool {
    let bundle = AnalysisBundleSet::current().policy_bundle_id;
    SANDBOX_ENFORCING_POLICY_BUNDLES.contains(&bundle.trim())
}

/// True for sandbox findings that are advisory under the active policy bundle:
/// reported, but excluded from the deterministic score, the evidence digest and
/// rejection reasons.
pub fn is_shadow_sandbox_finding(id: &str) -> bool {
    is_sandbox_evidence(id) && !sandbox_findings_enforced()
}

/// True for findings that report what a sandbox run observed. They count
/// toward the vote only under an enforcing policy bundle.
pub fn is_sandbox_evidence(id: &str) -> bool {
    id.starts_with("KB-") || SHADOW_SANDBOX_FINDING_IDS.contains(&id)
}

/// Detect (once per process) which sandbox engine this process can run.
///
/// A node with `CREG_SANDBOX_BACKEND=zone3` runs packages in another
/// container; use [`crate::sandbox_backend::active_engine_status`] there.
pub async fn engine_status() -> SandboxStatus {
    SANDBOX_STATUS
        .get_or_init(detect_engine_status)
        .await
        .clone()
}

/// P0-06: one readiness view for health, metrics, sandboxd capabilities and
/// tier selection. It reports what actually exists, not just the selected
/// engine. `ecosystems` is empty when packages run in a separate sandbox
/// container, because this process cannot see that container's rootfs.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SandboxReadiness {
    pub engine: String,
    pub isolated: bool,
    pub degraded: bool,
    pub telemetry_sources: Vec<String>,
    pub ecosystems: BTreeMap<String, String>,
    pub last_self_test: Option<String>,
}

pub async fn readiness() -> SandboxReadiness {
    let status = crate::sandbox_backend::active_engine_status().await;
    let config = SandboxConfig::default();
    let mut ecosystems = BTreeMap::new();
    let local_ecosystems: &[&str] = if crate::sandbox_backend::runs_in_zone3() {
        &[]
    } else {
        &["npm", "pip", "cargo", "rubygems", "maven"]
    };
    for ecosystem in local_ecosystems {
        let state = match config.rootfs_base_dir.as_deref() {
            None => "not_configured",
            Some(base) if !base.join(ecosystem).is_dir() => "missing_rootfs",
            Some(base) if !base.join(ROOTFS_DIGEST_MANIFEST_FILENAME).is_file() => {
                "missing_manifest"
            }
            Some(_) => "ready",
        };
        ecosystems.insert(ecosystem.to_string(), state.to_string());
    }
    let telemetry_sources = match status.engine.as_str() {
        "firecracker" => vec!["vsock-ebpf".to_string()],
        "nsjail" => vec!["seccomp-kill".to_string(), "stdio-canary".to_string()],
        "wasm" => vec!["wasm-stdio".to_string()],
        _ => Vec::new(),
    };
    let last_self_test = status
        .self_test_error
        .as_ref()
        .map(|reason| format!("failed: {reason}"))
        .or_else(|| status.isolated.then(|| "passed".to_string()));
    SandboxReadiness {
        engine: status.engine,
        isolated: status.isolated,
        degraded: status.degraded,
        telemetry_sources,
        ecosystems,
        last_self_test,
    }
}

/// For read-only observer nodes, probe validator HTTP peers for fleet sandbox posture.
pub async fn fleet_sandbox_from_peers(peer_urls: &[String]) -> Option<SandboxStatus> {
    if peer_urls.is_empty() {
        return None;
    }

    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
    {
        Ok(c) => c,
        Err(_) => return None,
    };

    #[derive(serde::Deserialize)]
    struct PeerHealth {
        sandbox: Option<SandboxStatus>,
    }

    for url in peer_urls {
        let health_url = format!("{}/v1/health", url.trim_end_matches('/'));
        let Ok(resp) = client.get(&health_url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.json::<PeerHealth>().await else {
            continue;
        };
        if let Some(sandbox) = body.sandbox.filter(|s| s.engine != "none") {
            return Some(sandbox);
        }
    }

    None
}

fn env_flag_true(key: &str) -> bool {
    matches!(
        std::env::var(key).as_deref(),
        Ok("true") | Ok("1") | Ok("TRUE")
    )
}

/// `CREG_DEV_SANDBOX` is permitted only on explicit non-public, non-production
/// testnet/dev profiles (`ISSUE-013`).
fn dev_sandbox_bypass_allowed(
    dev_sandbox: bool,
    testnet: bool,
    public_validator: bool,
    production: bool,
) -> bool {
    dev_sandbox && testnet && !public_validator && !production
}

fn dev_sandbox_bypass_active() -> bool {
    dev_sandbox_bypass_allowed(
        env_flag_true("CREG_DEV_SANDBOX"),
        env_flag_true("CREG_TESTNET"),
        env_flag_true("CREG_PUBLIC_VALIDATOR"),
        env_flag_true("CREG_PRODUCTION"),
    )
}

async fn detect_engine_status() -> SandboxStatus {
    let dev_bypass = dev_sandbox_bypass_active();
    let cfg = SandboxConfig::default();
    let cgroup_v2 = detect_cgroup_v2();

    if firecracker_requested() && detect_firecracker_ready().await {
        return SandboxStatus {
            engine: "firecracker".into(),
            dev_bypass,
            isolated: true,
            degraded: false,
            note: "Tier 1 Firecracker microVM + jailer + in-guest eBPF CO-RE".into(),
            cgroup_v2: cgroup_v2.clone(),
            self_test_error: None,
        };
    }

    if detect_nsjail_ready(
        cfg.nsjail_config_path.as_deref(),
        cfg.rootfs_base_dir.as_deref(),
    )
    .await
    {
        let advisory = if sandbox_findings_enforced() {
            "sandbox findings are enforced"
        } else {
            "sandbox findings are advisory"
        };
        let policy_sha = seccomp_policy_sha256(cfg.nsjail_config_path.as_deref());
        let cgroup_note = cgroup_v2.summary();
        return match nsjail_self_test(
            cfg.nsjail_config_path.as_deref(),
            cfg.rootfs_base_dir.as_deref(),
        )
        .await
        {
            Ok(()) => {
                spawn_nsjail_self_test_loop(
                    cfg.nsjail_config_path.clone(),
                    cfg.rootfs_base_dir.clone(),
                );
                SandboxStatus {
                    engine: "nsjail".into(),
                    dev_bypass,
                    isolated: true,
                    degraded: false,
                    note: format!(
                        "Tier 2 nsjail self-test passed (seccomp policy compiles, jail starts, digest-pinned rootfs; seccomp_policy_sha256={policy_sha}; cgroup v2 {cgroup_note}). \
                         Behavioural telemetry: host-side strace syscalls when installed, loopback network sinkhole when the container has only lo, seccomp kills and stdio canaries; {advisory}."
                    ),
                    cgroup_v2: cgroup_v2.clone(),
                    self_test_error: None,
                }
            }
            Err(reason) => {
                tracing::error!(
                    "Tier 2 nsjail is installed but its self-test failed; packages will not execute: {}",
                    reason
                );
                SandboxStatus {
                    engine: "nsjail".into(),
                    dev_bypass,
                    isolated: false,
                    degraded: true,
                    note: format!(
                        "Tier 2 nsjail is installed but its self-test failed, so packages are not executed \
                         (each run records SB-ENGINE-FAILED; seccomp_policy_sha256={policy_sha}; cgroup v2 {cgroup_note}; {advisory}): {reason}"
                    ),
                    cgroup_v2: cgroup_v2.clone(),
                    self_test_error: Some(reason),
                }
            }
        };
    }

    if dev_bypass {
        return SandboxStatus {
            engine: "dev-bypass".into(),
            dev_bypass,
            isolated: false,
            degraded: true,
            note: "CREG_DEV_SANDBOX=true — behavioural analysis skipped; every package receives SB012 (High). Local development only.".into(),
            cgroup_v2: cgroup_v2.clone(),
            self_test_error: None,
        };
    }

    SandboxStatus {
        engine: "none".into(),
        dev_bypass,
        isolated: false,
        degraded: true,
        note: "no isolated sandbox engine available (Firecracker/hardened nsjail missing) — non-WASM packages fail closed and this validator abstains".into(),
        cgroup_v2,
        self_test_error: None,
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SandboxResult {
    pub findings: Vec<Finding>,
    pub observed_network_hosts: Vec<String>,
    pub observed_fs_writes: Vec<String>,
    pub observed_process_spawns: Vec<String>,
    /// Canonical normalized kernel behavior graph (Tier 1 / Tier 2).
    #[serde(default)]
    pub kernel_graph: Option<KernelBehaviorGraphV1>,
    /// Execution metrics for observability.
    pub metrics: SandboxMetrics,
}

/// Execution metrics collected during sandbox run.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SandboxMetrics {
    /// Engine used: "firecracker", "nsjail", "wasm", "dev-bypass", or "none".
    pub engine_used: String,
    /// Wall-clock time in milliseconds.
    pub wall_time_ms: u64,
    /// Process exit code (0 = success).
    pub exit_code: i32,
    /// Total number of behavioural observations recorded.
    pub observations_count: usize,
    /// Total number of findings produced.
    pub findings_count: usize,
}

/// Sandbox configuration limits & deterministic cache inputs.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// Wall-clock timeout for install + hooks (seconds).
    pub timeout_secs: u64,
    /// Max memory for the sandbox (megabytes).
    pub memory_mb: u32,
    /// Network containment mode.
    pub network_mode: NetworkMode,
    /// Path to the required `nsjail` seccomp config file (protobuf text format).
    pub nsjail_config_path: Option<PathBuf>,
    /// Base directory containing digest-pinned per-ecosystem rootfs trees and `rootfs-digests.json`.
    pub rootfs_base_dir: Option<PathBuf>,
    /// Cached tarball + policy + manifest + trigger digest key.
    pub tarball_hash: Option<String>,
    /// Active policy bundle identifier (`VNA-17`).
    pub policy_bundle_id: String,
    /// Deterministic trigger input vector (`VNA-17`).
    pub trigger_spec: TriggerSpecV1,
    /// Skip the in-process result cache. Corpus/benchmark runs need to observe
    /// every execution; production callers keep this `false`.
    pub bypass_cache: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    /// No outbound connections at all.
    Isolated,
    /// Allow only hosts declared in the manifest (captured via sinkhole).
    ManifestOnly,
    /// Full network (local testing only — never in production validators).
    Full,
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

impl Default for SandboxConfig {
    fn default() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));

        let config_base = exe_dir.map(|d| d.join("config").join("sandbox"));

        Self {
            timeout_secs: env_u64("CREG_SANDBOX_TIMEOUT", 120),
            memory_mb: env_u32("CREG_SANDBOX_MEMORY_MB", 512),
            network_mode: NetworkMode::ManifestOnly,
            nsjail_config_path: env_path("CREG_SANDBOX_NSJAIL_CONFIG")
                .or_else(|| config_base.as_ref().map(|d| d.join("nsjail-seccomp.cfg"))),
            rootfs_base_dir: env_path("CREG_SANDBOX_ROOTFS_DIR")
                .or_else(|| env_path("CREG_SANDBOX_ROOTFS"))
                .or_else(|| config_base.as_ref().map(|d| d.join("rootfs"))),
            tarball_hash: None,
            policy_bundle_id: AnalysisBundleSet::current().policy_bundle_id,
            trigger_spec: TriggerSpecV1::default(),
            bypass_cache: false,
        }
    }
}

/// In-memory cache for sandbox results keyed by manifest/policy/trigger hash.
static RESULT_CACHE: std::sync::LazyLock<std::sync::Mutex<HashMap<String, SandboxResult>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Canonical-keyed store for the most-recent sandbox result per package (Stage 3 diffing).
static CANONICAL_STORE: std::sync::LazyLock<std::sync::Mutex<HashMap<String, SandboxResult>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Runs per `(engine, ecosystem, outcome)`.
type SandboxRunCounts = HashMap<(String, String, String), u64>;

/// P0-06: run counters exposed as `creg_sandbox_runs_total`.
static SANDBOX_RUN_COUNTS: std::sync::LazyLock<std::sync::Mutex<SandboxRunCounts>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn record_sandbox_run(engine: &str, ecosystem: &str, outcome: &str) {
    if let Ok(mut counts) = SANDBOX_RUN_COUNTS.lock() {
        *counts
            .entry((
                engine.to_string(),
                ecosystem.to_string(),
                outcome.to_string(),
            ))
            .or_insert(0) += 1;
    }
}

/// Snapshot of `(engine, ecosystem, outcome, count)` for the metrics endpoint.
pub fn sandbox_run_counts() -> Vec<(String, String, String, u64)> {
    SANDBOX_RUN_COUNTS
        .lock()
        .map(|counts| {
            counts
                .iter()
                .map(|((engine, ecosystem, outcome), count)| {
                    (engine.clone(), ecosystem.clone(), outcome.clone(), *count)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn sandbox_store_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CREG_SANDBOX_STORE_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Ok(data_dir) = std::env::var("CREG_DATA_DIR") {
        if !data_dir.trim().is_empty() {
            return PathBuf::from(data_dir).join("sandbox_history");
        }
    }
    PathBuf::from("data/sandbox_history")
}

fn canonical_to_filename(canonical: &str) -> String {
    let sanitized: String = canonical
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '@' | ' ' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            other => other,
        })
        .collect();
    format!("{}.json", sanitized)
}

/// Persist a sandbox result by package canonical for future Stage 3 differential checks.
pub fn store_result(canonical: &str, result: &SandboxResult) {
    if let Ok(mut store) = CANONICAL_STORE.lock() {
        store.insert(canonical.to_string(), result.clone());
    }

    let dir = sandbox_store_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::debug!("Could not create sandbox store dir {:?}: {}", dir, e);
        return;
    }
    let file_path = dir.join(canonical_to_filename(canonical));
    if let Ok(json) = serde_json::to_string_pretty(result) {
        // P0-04: write a sibling temp file and rename atomically. A crash or
        // cancelled future must never leave a half-written result visible.
        let mut tmp = match tempfile::NamedTempFile::new_in(&dir) {
            Ok(tmp) => tmp,
            Err(e) => {
                tracing::warn!("Failed to create sandbox result temp file: {}", e);
                return;
            }
        };
        if let Err(e) = tmp.write_all(json.as_bytes()).and_then(|()| tmp.flush()) {
            tracing::warn!("Failed to write sandbox result to {:?}: {}", file_path, e);
            return;
        }
        if let Err(e) = tmp.persist(&file_path) {
            tracing::warn!("Failed to persist sandbox result to {:?}: {}", file_path, e);
        } else {
            tracing::debug!("Persisted sandbox result durably for {}", canonical);
        }
    }
}

/// Retrieve a previously stored sandbox result by canonical.
pub fn get_result(canonical: &str) -> Option<SandboxResult> {
    if let Ok(store) = CANONICAL_STORE.lock() {
        if let Some(res) = store.get(canonical) {
            return Some(res.clone());
        }
    }

    let dir = sandbox_store_dir();
    let file_path = dir.join(canonical_to_filename(canonical));
    if file_path.exists() {
        if let Ok(data) = std::fs::read_to_string(&file_path) {
            if let Ok(res) = serde_json::from_str::<SandboxResult>(&data) {
                if let Ok(mut store) = CANONICAL_STORE.lock() {
                    store.insert(canonical.to_string(), res.clone());
                }
                return Some(res);
            }
        }
    }

    None
}

// ── Cache key helper (VNA-17) ───────────────────────────────────────────────

#[derive(serde::Serialize)]
struct CanonicalManifestDigestInput {
    allowed_network_hosts: Vec<String>,
    allowed_fs_writes: Vec<String>,
    spawns_processes: bool,
    allowed_process_spawns: Vec<String>,
}

fn canonical_manifest_sha256(manifest: &PackageManifest) -> String {
    let mut hosts = manifest
        .allowed_network_hosts
        .iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect::<Vec<_>>();
    hosts.sort();
    hosts.dedup();

    let mut writes = manifest
        .allowed_fs_writes
        .iter()
        .map(|w| w.trim().replace('\\', "/"))
        .collect::<Vec<_>>();
    writes.sort();
    writes.dedup();

    let mut spawns = manifest
        .allowed_process_spawns
        .iter()
        .map(|p| p.trim().to_string())
        .collect::<Vec<_>>();
    spawns.sort();
    spawns.dedup();

    let canonical = CanonicalManifestDigestInput {
        allowed_network_hosts: hosts,
        allowed_fs_writes: writes,
        spawns_processes: manifest.spawns_processes,
        allowed_process_spawns: spawns,
    };
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    hex::encode(Sha256::digest(&encoded))
}

/// Deterministic sandbox result cache key (`VNA-17`).
///
/// Binds:
///   `tarball_sha256 || ecosystem || canonical_manifest_sha256 || policy_bundle_id || trigger_spec_sha256 || timeout || memory || network_mode`
/// so modifying any declared manifest permission, policy bundle, or trigger spec
/// invalidates stale cached verdicts.
#[allow(clippy::too_many_arguments)]
pub fn compute_sandbox_cache_key(
    tarball_bytes: &[u8],
    ecosystem: &str,
    manifest: &PackageManifest,
    policy_bundle_id: &str,
    trigger_spec: &TriggerSpecV1,
    timeout_secs: u64,
    memory_mb: u32,
    network_mode: &NetworkMode,
) -> String {
    let tarball_sha256 = hex::encode(Sha256::digest(tarball_bytes));
    let manifest_sha256 = canonical_manifest_sha256(manifest);
    let trigger_sha256 = trigger_spec.canonical_sha256();
    let network_mode_byte: u8 = match network_mode {
        NetworkMode::Isolated => 0,
        NetworkMode::ManifestOnly => 1,
        NetworkMode::Full => 2,
    };

    let mut hasher = Sha256::new();
    hasher.update(b"CREG-SANDBOX-KEY-V2:");
    hasher.update(tarball_sha256.as_bytes());
    hasher.update(b":");
    hasher.update(ecosystem.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b":");
    hasher.update(manifest_sha256.as_bytes());
    hasher.update(b":");
    hasher.update(policy_bundle_id.as_bytes());
    hasher.update(b":");
    hasher.update(trigger_sha256.as_bytes());
    hasher.update(timeout_secs.to_le_bytes());
    hasher.update(memory_mb.to_le_bytes());
    hasher.update([network_mode_byte]);
    hex::encode(hasher.finalize())
}

async fn resolve_manifest_domains(hosts: &[String]) -> HashSet<String> {
    // Pure deterministic literal-IP parsing (zero live DNS queries on consensus path; VNA-20).
    let mut resolved = HashSet::new();
    for host in hosts {
        let normalized = host.trim().trim_end_matches('.');
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            resolved.insert(ip.to_string());
        }
    }
    resolved
}

fn result_from_graph(
    graph: KernelBehaviorGraphV1,
    exit_code: i32,
    wall_time_ms: u64,
    extra_findings: Vec<Finding>,
) -> SandboxResult {
    let engine_used = graph.tier.as_engine_name().to_string();
    let mut findings = graph.into_findings();
    findings.extend(extra_findings);
    let observed_network_hosts = graph
        .network_events
        .iter()
        .map(|ev| ev.sni.as_deref().unwrap_or(&ev.destination).to_string())
        .collect::<Vec<_>>();
    let observed_fs_writes = graph
        .files_written
        .iter()
        .chain(graph.overlay_added.iter())
        .chain(graph.overlay_modified.iter())
        .cloned()
        .collect::<Vec<_>>();
    let observed_process_spawns = graph
        .processes
        .iter()
        .map(|p| p.executable.clone())
        .collect::<Vec<_>>();
    let observations_count =
        observed_network_hosts.len() + observed_fs_writes.len() + observed_process_spawns.len();
    let findings_count = findings.len();

    SandboxResult {
        findings,
        observed_network_hosts,
        observed_fs_writes,
        observed_process_spawns,
        kernel_graph: Some(graph),
        metrics: SandboxMetrics {
            engine_used,
            wall_time_ms,
            exit_code,
            observations_count,
            findings_count,
        },
    }
}

// ── Main Entry Point ────────────────────────────────────────────────────────

pub async fn run(
    pkg_id: &common::PackageId,
    tarball_bytes: &[u8],
    manifest: &PackageManifest,
) -> Result<SandboxResult> {
    run_with_trigger(pkg_id, tarball_bytes, manifest, &TriggerSpecV1::default()).await
}

pub async fn run_with_trigger(
    pkg_id: &common::PackageId,
    tarball_bytes: &[u8],
    manifest: &PackageManifest,
    trigger_spec: &TriggerSpecV1,
) -> Result<SandboxResult> {
    trigger_spec.validate()?;

    let config = SandboxConfig {
        trigger_spec: trigger_spec.clone(),
        ..SandboxConfig::default()
    };
    run_with_config(pkg_id, tarball_bytes, manifest, config).await
}

/// Run Stage 2 with an explicit configuration.
///
/// `SandboxConfig::bypass_cache` is intended for corpus/benchmark runs that
/// must observe every execution instead of replaying an in-process cached
/// result; production callers keep the default (`false`).
pub async fn run_with_config(
    pkg_id: &common::PackageId,
    tarball_bytes: &[u8],
    manifest: &PackageManifest,
    config: SandboxConfig,
) -> Result<SandboxResult> {
    let ecosystem = pkg_id.ecosystem.clone();
    let result = run_with_config_inner(pkg_id, tarball_bytes, manifest, config).await;
    match &result {
        Ok(sandbox) => {
            let outcome = if sandbox.findings.iter().any(|finding| {
                matches!(
                    finding.severity,
                    FindingSeverity::Critical | FindingSeverity::High
                )
            }) {
                "finding"
            } else {
                "clean"
            };
            record_sandbox_run(&sandbox.metrics.engine_used, &ecosystem, outcome);
        }
        Err(_) => record_sandbox_run("error", &ecosystem, "error"),
    }
    result
}

async fn run_with_config_inner(
    pkg_id: &common::PackageId,
    tarball_bytes: &[u8],
    manifest: &PackageManifest,
    mut config: SandboxConfig,
) -> Result<SandboxResult> {
    config.trigger_spec.validate()?;
    let start_time = Instant::now();

    let cache_key = compute_sandbox_cache_key(
        tarball_bytes,
        &pkg_id.ecosystem,
        manifest,
        &config.policy_bundle_id,
        &config.trigger_spec,
        config.timeout_secs,
        config.memory_mb,
        &config.network_mode,
    );
    config.tarball_hash = Some(cache_key.clone());

    if !config.bypass_cache {
        if let Ok(cache) = RESULT_CACHE.lock() {
            if let Some(cached) = cache.get(&cache_key) {
                tracing::info!("Sandbox result cache HIT for {}", pkg_id);
                return Ok(cached.clone());
            }
        }
    }

    let tmp_dir = std::env::temp_dir().join(format!("creg-sandbox-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)?;
    let tarball_path = tmp_dir.join("package.tar.gz");
    std::fs::write(&tarball_path, tarball_bytes)?;

    let resolved_ips = resolve_manifest_domains(&manifest.allowed_network_hosts).await;

    // ── Tier 1: Firecracker microVM + jailer + in-guest eBPF CO-RE ───────────
    if firecracker_requested() && detect_firecracker_ready().await {
        tracing::info!(
            "Tier 1 Firecracker requested — launching microVM sandbox for {}",
            pkg_id
        );
        let outcome = run_firecracker_sandbox(
            pkg_id,
            &tarball_path,
            manifest,
            &resolved_ips,
            &config.trigger_spec,
            config.timeout_secs,
        )
        .await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let outcome = outcome?;
        let result = result_from_graph(
            outcome.graph,
            outcome.exit_code,
            outcome.wall_time_ms,
            Vec::new(),
        );
        if !config.bypass_cache {
            cache_result(&cache_key, &result);
        }
        return Ok(result);
    }

    // ── Tier 2: Hardened nsjail + digest-pinned Alpine rootfs + seccomp ─────
    if command_ready("nsjail", &["--help"]).await {
        tracing::info!(
            "Tier 2 nsjail detected — launching hardened namespace sandbox for {}",
            pkg_id
        );
        let outcome = run_nsjail_sandbox_strict(
            &tarball_path,
            pkg_id,
            config.nsjail_config_path.as_deref(),
            config.rootfs_base_dir.as_deref(),
            config.memory_mb,
            config.timeout_secs,
            manifest,
            &resolved_ips,
            &config.trigger_spec,
        )
        .await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let outcome = outcome?;
        let result = result_from_graph(
            outcome.graph,
            outcome.exit_code,
            outcome.wall_time_ms,
            outcome.extra_findings,
        );
        if !config.bypass_cache {
            cache_result(&cache_key, &result);
        }
        return Ok(result);
    }

    // ── Tier 3: Standalone WASM/WASI only (`VNA-16`) ────────────────────────
    // Strictly gated to genuine standalone WASM packages so npm/pypi/cargo
    // tarballs cannot smuggle a dummy `.wasm` file to bypass fail-closed abstention.
    if crate::wasm_sandbox::is_standalone_wasm_package(pkg_id, tarball_bytes) {
        tracing::info!("Tier 3 standalone WASM package detected for {}", pkg_id);
        let wasm_res =
            crate::wasm_sandbox::run_in_wasm(pkg_id, &tarball_path, &config, manifest).await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let wasm_result = wasm_res?;
        let observations_count = wasm_result.observed_network_hosts.len()
            + wasm_result.observed_fs_writes.len()
            + wasm_result.observed_process_spawns.len();
        let result = SandboxResult {
            metrics: SandboxMetrics {
                engine_used: "wasm".into(),
                wall_time_ms: start_time.elapsed().as_millis() as u64,
                exit_code: wasm_result.metrics.exit_code,
                observations_count,
                findings_count: wasm_result.findings.len(),
            },
            ..wasm_result
        };
        if !config.bypass_cache {
            cache_result(&cache_key, &result);
        }
        return Ok(result);
    }

    // ── Dev bypass (local testnet/dev only) ─────────────────────────────────
    if dev_sandbox_bypass_active() {
        tracing::warn!(
            "CREG_DEV_SANDBOX=true — behavioural analysis is SKIPPED for {}. \
             Local testnet/dev only; NEVER enabled on public/production validators.",
            pkg_id
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Ok(SandboxResult {
            findings: vec![Finding {
                id: "SB012".into(),
                title: "Dev sandbox bypass active".into(),
                severity: FindingSeverity::High,
                description: "CREG_DEV_SANDBOX=true: Behavioural analysis was skipped. Operator opted in to an unsafe local-development bypass.".into(),
                file: "sandbox-engine".into(),
                line: None,
            }],
            observed_network_hosts: vec![],
            observed_fs_writes: vec![],
            observed_process_spawns: vec![],
            kernel_graph: None,
            metrics: SandboxMetrics {
                engine_used: "dev-bypass".into(),
                wall_time_ms: start_time.elapsed().as_millis() as u64,
                exit_code: 0,
                observations_count: 0,
                findings_count: 1,
            },
        });
    }

    // ── Fail Closed ─────────────────────────────────────────────────────────
    let _ = std::fs::remove_dir_all(&tmp_dir);
    tracing::error!(
        "No isolated kernel sandbox engine (Firecracker or hardened nsjail) is available for {}, \
         and package is not standalone WASM. Refusing to vote without behavioural isolation.",
        pkg_id
    );
    anyhow::bail!(
        "no isolated sandbox engine available for {} and CREG_DEV_SANDBOX bypass is not allowed; \
         refusing to vote without behavioural analysis",
        pkg_id
    )
}

fn sandbox_cache_max() -> usize {
    std::env::var("CREG_SANDBOX_CACHE_SIZE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
}

fn cache_result(key: &str, result: &SandboxResult) {
    if let Ok(mut cache) = RESULT_CACHE.lock() {
        let max = sandbox_cache_max();
        if cache.len() >= max {
            cache.clear();
            tracing::debug!("Sandbox RESULT_CACHE cleared at {} entries cap", max);
        }
        cache.insert(key.to_string(), result.clone());
    }
}

/// Multi-phase sandbox execution hook using distinct `TriggerSpecV1` profiles.
#[allow(dead_code)]
pub async fn run_multiphase(
    pkg_id: &common::PackageId,
    tarball_bytes: &[u8],
    manifest: &PackageManifest,
) -> Result<SandboxResult> {
    let phase1_manifest = PackageManifest {
        allowed_network_hosts: manifest.allowed_network_hosts.clone(),
        allowed_fs_writes: manifest.allowed_fs_writes.clone(),
        spawns_processes: manifest.spawns_processes,
        allowed_process_spawns: manifest.allowed_process_spawns.clone(),
        description: manifest.description.clone(),
    };

    let phase1 = run_with_trigger(
        pkg_id,
        tarball_bytes,
        &phase1_manifest,
        &TriggerSpecV1 {
            env_overrides: [("CREG_PHASE".into(), "install".into())].into(),
            ..TriggerSpecV1::default()
        },
    )
    .await?;
    if phase1
        .findings
        .iter()
        .any(|f| matches!(f.severity, FindingSeverity::Critical))
    {
        return Ok(phase1);
    }

    let phase2_manifest = PackageManifest {
        allowed_network_hosts: vec![],
        ..phase1_manifest
    };
    let phase2 = run_with_trigger(
        pkg_id,
        tarball_bytes,
        &phase2_manifest,
        &TriggerSpecV1 {
            clock_offset_secs: 86_400,
            env_overrides: [("CREG_PHASE".into(), "postinstall".into())].into(),
            ..TriggerSpecV1::default()
        },
    )
    .await?;

    let mut combined = phase1;
    combined.findings.extend(phase2.findings);
    for host in phase2.observed_network_hosts {
        if !combined.observed_network_hosts.contains(&host) {
            combined.observed_network_hosts.push(host);
        }
    }
    for path in phase2.observed_fs_writes {
        if !combined.observed_fs_writes.contains(&path) {
            combined.observed_fs_writes.push(path);
        }
    }
    for spawn in phase2.observed_process_spawns {
        if !combined.observed_process_spawns.contains(&spawn) {
            combined.observed_process_spawns.push(spawn);
        }
    }

    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dev_sandbox_bypass_requires_testnet_and_blocks_public() {
        assert!(dev_sandbox_bypass_allowed(true, true, false, false));
        assert!(!dev_sandbox_bypass_allowed(true, false, false, false));
        assert!(!dev_sandbox_bypass_allowed(true, true, true, false));
        assert!(!dev_sandbox_bypass_allowed(true, true, false, true));
        assert!(!dev_sandbox_bypass_allowed(false, true, false, false));
    }

    #[tokio::test]
    async fn test_resolve_manifest_domains() {
        let hosts = vec![
            "127.0.0.1".to_string(),
            "8.8.8.8.".to_string(),
            " ::1 ".to_string(),
        ];
        let resolved = resolve_manifest_domains(&hosts).await;
        assert!(resolved.contains("127.0.0.1"));
        assert!(resolved.contains("8.8.8.8"));
        assert!(resolved.contains("::1"));

        let local_hosts = vec!["localhost".to_string(), "registry.example.com".to_string()];
        let resolved_local = resolve_manifest_domains(&local_hosts).await;
        assert!(resolved_local.is_empty());
    }

    #[test]
    fn test_durable_sandbox_store_and_retrieve() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let prev_dir = std::env::var("CREG_SANDBOX_STORE_DIR").ok();
        std::env::set_var("CREG_SANDBOX_STORE_DIR", temp_dir.path().to_str().unwrap());

        let canonical = "npm:test-pkg@1.2.3";
        let mock_result = SandboxResult {
            findings: vec![],
            observed_network_hosts: vec!["registry.npmjs.org".into()],
            observed_fs_writes: vec!["/tmp/test.txt".into()],
            observed_process_spawns: vec!["node".into()],
            kernel_graph: None,
            metrics: SandboxMetrics {
                engine_used: "wasm".into(),
                wall_time_ms: 42,
                exit_code: 0,
                observations_count: 3,
                findings_count: 0,
            },
        };

        store_result(canonical, &mock_result);

        let loaded = get_result(canonical).expect("should retrieve stored result");
        assert_eq!(loaded.observed_network_hosts, vec!["registry.npmjs.org"]);
        assert_eq!(loaded.observed_fs_writes, vec!["/tmp/test.txt"]);
        assert_eq!(loaded.metrics.engine_used, "wasm");

        if let Ok(mut store) = CANONICAL_STORE.lock() {
            store.clear();
        }

        let disk_loaded =
            get_result(canonical).expect("should retrieve from disk after memory clear");
        assert_eq!(disk_loaded.observed_process_spawns, vec!["node"]);

        restore_env("CREG_SANDBOX_STORE_DIR", prev_dir);
    }

    #[test]
    fn test_cache_key_sensitive_to_manifest_policy_and_trigger() {
        let tarball = b"deterministic-tarball-bytes";
        let trigger = TriggerSpecV1::default();
        let base_manifest = PackageManifest::default();

        let base_key = compute_sandbox_cache_key(
            tarball,
            "npm",
            &base_manifest,
            "policy-v1",
            &trigger,
            120,
            512,
            &NetworkMode::ManifestOnly,
        );

        let mut net_manifest = base_manifest.clone();
        net_manifest
            .allowed_network_hosts
            .push("api.example.com".into());
        assert_ne!(
            base_key,
            compute_sandbox_cache_key(
                tarball,
                "npm",
                &net_manifest,
                "policy-v1",
                &trigger,
                120,
                512,
                &NetworkMode::ManifestOnly,
            )
        );

        let mut proc_manifest = base_manifest.clone();
        proc_manifest.spawns_processes = true;
        assert_ne!(
            base_key,
            compute_sandbox_cache_key(
                tarball,
                "npm",
                &proc_manifest,
                "policy-v1",
                &trigger,
                120,
                512,
                &NetworkMode::ManifestOnly,
            )
        );

        assert_ne!(
            base_key,
            compute_sandbox_cache_key(
                tarball,
                "npm",
                &base_manifest,
                "policy-v2",
                &trigger,
                120,
                512,
                &NetworkMode::ManifestOnly,
            )
        );

        let mut alt_trigger = trigger.clone();
        alt_trigger.clock_offset_secs = 86_400;
        assert_ne!(
            base_key,
            compute_sandbox_cache_key(
                tarball,
                "npm",
                &base_manifest,
                "policy-v1",
                &alt_trigger,
                120,
                512,
                &NetworkMode::ManifestOnly,
            )
        );
    }

    fn restore_env(name: &str, previous: Option<String>) {
        match previous {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        }
    }

    #[test]
    fn seccomp_policy_is_versioned_and_filters_arguments() {
        let policy = include_str!("../../../config/sandbox/nsjail-seccomp.cfg");
        assert!(policy.contains("CREG-SECCOMP-POLICY-V3"));
        assert!(policy.contains("DEFAULT KILL"));
        for needle in [
            "clone(clone_flags)",
            "socket(domain)",
            "socketpair(domain)",
            "ioctl(fd, request)",
            "prctl(option)",
            "SYSCALL[435]",
        ] {
            assert!(policy.contains(needle), "missing policy guard: {needle}");
        }
        assert!(!policy.contains("ALLOW { clone,"));
        assert!(!policy.contains("ALLOW { ioctl }"));
    }

    #[test]
    fn seccomp_policy_sha256_reads_the_policy_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("policy.cfg");
        std::fs::write(&path, b"policy\n").expect("write policy");
        let digest = seccomp_policy_sha256(Some(&path));
        assert_eq!(digest.len(), 64);
        assert_eq!(
            digest,
            "c82fc52c78bf8154d4dd7d8766c422ab151052d72098d72ded237aafcd78e4e0"
        );
        assert_eq!(seccomp_policy_sha256(None), "unavailable");
    }
}
