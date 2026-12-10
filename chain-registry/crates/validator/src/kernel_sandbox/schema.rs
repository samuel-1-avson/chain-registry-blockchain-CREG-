//! Canonical kernel behavior graph (`KernelBehaviorGraphV1`) and replayable
//! trigger specification (`TriggerSpecV1`) shared across Tier 1 (Firecracker +
//! eBPF), Tier 2 (hardened `nsjail`), and Tier 3 (standalone WASM) execution.

use common::{Finding, FindingSeverity, PackageManifest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::Path;

pub const KERNEL_GRAPH_SCHEMA_VERSION: u16 = 2;
pub const TRIGGER_SPEC_SCHEMA_VERSION: u16 = 1;
pub const MAX_TRIGGER_ENV_VARS: usize = 64;
pub const MAX_TRIGGER_ARGS: usize = 32;
pub const MAX_KERNEL_EVENTS: usize = 4_096;

/// Execution isolation tier that produced a sandbox result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTier {
    Tier1Firecracker,
    Tier2Nsjail,
    Tier3Wasm,
    DevBypass,
}

impl ExecutionTier {
    pub fn as_engine_name(self) -> &'static str {
        match self {
            Self::Tier1Firecracker => "firecracker",
            Self::Tier2Nsjail => "nsjail",
            Self::Tier3Wasm => "wasm",
            Self::DevBypass => "dev-bypass",
        }
    }
}

impl fmt::Display for ExecutionTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_engine_name())
    }
}

/// Deterministic input vector used for multi-trigger or replayable sandbox runs
/// (`VNA-17`). Part of `SandboxCacheKey` so changing triggers invalidates cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerSpecV1 {
    pub schema_version: u16,
    #[serde(default)]
    pub env_overrides: BTreeMap<String, String>,
    #[serde(default)]
    pub clock_offset_secs: i64,
    #[serde(default)]
    pub entry_function: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
}

impl Default for TriggerSpecV1 {
    fn default() -> Self {
        Self {
            schema_version: TRIGGER_SPEC_SCHEMA_VERSION,
            env_overrides: BTreeMap::new(),
            clock_offset_secs: 0,
            entry_function: None,
            args: Vec::new(),
        }
    }
}

fn is_reserved_trigger_env_key(key: &str) -> bool {
    const EXACT: &[&str] = &[
        "PATH",
        "HOME",
        "NPM_TOKEN",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "NODE_OPTIONS",
        "NODE_PATH",
        "JAVA_TOOL_OPTIONS",
    ];
    const PREFIXES: &[&str] = &["LD_", "PYTHON", "RUBY", "CREG_"];
    EXACT.contains(&key) || PREFIXES.iter().any(|prefix| key.starts_with(prefix))
}

impl TriggerSpecV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema_version != TRIGGER_SPEC_SCHEMA_VERSION {
            anyhow::bail!(
                "unsupported TriggerSpecV1 schema_version {} (expected {})",
                self.schema_version,
                TRIGGER_SPEC_SCHEMA_VERSION
            );
        }
        if self.env_overrides.len() > MAX_TRIGGER_ENV_VARS {
            anyhow::bail!(
                "TriggerSpecV1 env_overrides count {} exceeds max {}",
                self.env_overrides.len(),
                MAX_TRIGGER_ENV_VARS
            );
        }
        for (k, v) in &self.env_overrides {
            if k.is_empty()
                || k.len() > 128
                || k.contains('=')
                || k.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
            {
                anyhow::bail!("invalid TriggerSpecV1 env key '{}'", k);
            }
            if is_reserved_trigger_env_key(k) {
                anyhow::bail!("TriggerSpecV1 env key '{}' is reserved by the sandbox", k);
            }
            if v.len() > 4096 || v.bytes().any(|b| b == 0) {
                anyhow::bail!("invalid TriggerSpecV1 env value for '{}'", k);
            }
        }
        if self.args.len() > MAX_TRIGGER_ARGS {
            anyhow::bail!(
                "TriggerSpecV1 args count {} exceeds max {}",
                self.args.len(),
                MAX_TRIGGER_ARGS
            );
        }
        for arg in &self.args {
            if arg.len() > 1024 || arg.bytes().any(|b| b == 0) {
                anyhow::bail!("invalid TriggerSpecV1 arg");
            }
        }
        if let Some(ref entry) = self.entry_function {
            if entry.is_empty()
                || entry.len() > 256
                || entry.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
            {
                anyhow::bail!("invalid TriggerSpecV1 entry_function");
            }
        }
        Ok(())
    }

    pub fn canonical_sha256(&self) -> String {
        let encoded = serde_json::to_vec(self).unwrap_or_default();
        hex::encode(Sha256::digest(&encoded))
    }
}

/// Deterministic kernel-level violation code emitted from sandbox telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KernelViolationCode {
    #[serde(rename = "KB-CANARY-EXFIL")]
    KbCanaryExfil,
    #[serde(rename = "KB-CANARY-READ")]
    KbCanaryRead,
    #[serde(rename = "KB-DOWNLOAD-EXEC")]
    KbDownloadExec,
    #[serde(rename = "KB-PERSIST-STARTUP")]
    KbPersistStartup,
    #[serde(rename = "KB-DNS-TUNNEL")]
    KbDnsTunnel,
    #[serde(rename = "KB-WALLET-ACCESS")]
    KbWalletAccess,
    #[serde(rename = "KB-RWX-MAP")]
    KbRwxMap,
    #[serde(rename = "KB-MEMFD-EXEC")]
    KbMemfdExec,
    #[serde(rename = "KB-PTRACE-ESCAPE")]
    KbPtraceEscape,
    #[serde(rename = "KB-IOURING-EVASION")]
    KbIouringEvasion,
    #[serde(rename = "KB-NET-UNDECLARED")]
    KbNetUndeclared,
    #[serde(rename = "KB-FS-PERSIST")]
    KbFsPersist,
    #[serde(rename = "KB-SECCOMP-VIOLATION")]
    KbSeccompViolation,
    #[serde(rename = "KB-ROOTFS-DIGEST-MISMATCH")]
    KbRootfsDigestMismatch,
    #[serde(rename = "KB-PROC-UNDECLARED")]
    KbProcUndeclared,
    #[serde(rename = "SB-NOT-EXECUTED")]
    SbNotExecuted,
    #[serde(rename = "SB-INSTALL-FAILED")]
    SbInstallFailed,
    #[serde(rename = "SB-TIMEOUT")]
    SbTimeout,
    #[serde(rename = "SB-TELEMETRY-TRUNCATED")]
    SbTelemetryTruncated,
    #[serde(rename = "SB-COVERAGE-GAP")]
    SbCoverageGap,
}

impl KernelViolationCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KbCanaryExfil => "KB-CANARY-EXFIL",
            Self::KbCanaryRead => "KB-CANARY-READ",
            Self::KbDownloadExec => "KB-DOWNLOAD-EXEC",
            Self::KbPersistStartup => "KB-PERSIST-STARTUP",
            Self::KbDnsTunnel => "KB-DNS-TUNNEL",
            Self::KbWalletAccess => "KB-WALLET-ACCESS",
            Self::KbRwxMap => "KB-RWX-MAP",
            Self::KbMemfdExec => "KB-MEMFD-EXEC",
            Self::KbPtraceEscape => "KB-PTRACE-ESCAPE",
            Self::KbIouringEvasion => "KB-IOURING-EVASION",
            Self::KbNetUndeclared => "KB-NET-UNDECLARED",
            Self::KbFsPersist => "KB-FS-PERSIST",
            Self::KbSeccompViolation => "KB-SECCOMP-VIOLATION",
            Self::KbRootfsDigestMismatch => "KB-ROOTFS-DIGEST-MISMATCH",
            Self::KbProcUndeclared => "KB-PROC-UNDECLARED",
            Self::SbNotExecuted => "SB-NOT-EXECUTED",
            Self::SbInstallFailed => "SB-INSTALL-FAILED",
            Self::SbTimeout => "SB-TIMEOUT",
            Self::SbTelemetryTruncated => "SB-TELEMETRY-TRUNCATED",
            Self::SbCoverageGap => "SB-COVERAGE-GAP",
        }
    }

    pub fn default_severity(self) -> FindingSeverity {
        match self {
            Self::KbCanaryExfil
            | Self::KbDownloadExec
            | Self::KbMemfdExec
            | Self::KbPtraceEscape
            | Self::KbIouringEvasion
            | Self::KbSeccompViolation
            | Self::KbRootfsDigestMismatch
            | Self::KbProcUndeclared => FindingSeverity::Critical,
            Self::KbCanaryRead
            | Self::KbPersistStartup
            | Self::KbDnsTunnel
            | Self::KbWalletAccess
            | Self::KbNetUndeclared
            | Self::KbFsPersist => FindingSeverity::High,
            Self::KbRwxMap => FindingSeverity::Low,
            Self::SbNotExecuted | Self::SbTimeout => FindingSeverity::High,
            Self::SbInstallFailed | Self::SbTelemetryTruncated | Self::SbCoverageGap => {
                FindingSeverity::Medium
            }
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::KbCanaryExfil => "Canary secret exfiltration detected",
            Self::KbCanaryRead => "Canary credential file read detected",
            Self::KbDownloadExec => "Downloaded file was executed",
            Self::KbPersistStartup => "Startup persistence file modified",
            Self::KbDnsTunnel => "DNS tunneling pattern detected",
            Self::KbWalletAccess => "Wallet credential access detected",
            Self::KbRwxMap => "RWX memory mapping observed",
            Self::KbMemfdExec => "Anonymous memory / RWX execution detected",
            Self::KbPtraceEscape => "Kernel namespace or process debugging escape attempt",
            Self::KbIouringEvasion => "Blocked io_uring / eBPF syscall evasion attempt",
            Self::KbNetUndeclared => "Undeclared network egress attempted",
            Self::KbFsPersist => "Undeclared filesystem persistence write detected",
            Self::KbSeccompViolation => "Seccomp policy violation detected",
            Self::KbRootfsDigestMismatch => "Sandbox rootfs integrity verification failed",
            Self::KbProcUndeclared => "Undeclared child process execution",
            Self::SbNotExecuted => "Sandbox did not reach package code",
            Self::SbInstallFailed => "Sandbox phase failed",
            Self::SbTimeout => "Sandbox phase timed out",
            Self::SbTelemetryTruncated => "Sandbox telemetry was truncated",
            Self::SbCoverageGap => "Sandbox execution coverage gap",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelViolation {
    pub code: KernelViolationCode,
    pub severity: FindingSeverity,
    pub subject: String,
    pub detail: String,
}

impl KernelViolation {
    fn sort_key(&self) -> (KernelViolationCode, u8, &str, &str) {
        let sev = match self.severity {
            FindingSeverity::Critical => 4,
            FindingSeverity::High => 3,
            FindingSeverity::Medium => 2,
            FindingSeverity::Low => 1,
        };
        (self.code, sev, self.subject.as_str(), self.detail.as_str())
    }
}

impl Ord for KernelViolation {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for KernelViolation {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CanonicalProcessNode {
    pub executable: String,
    pub argv: Vec<String>,
    pub parent_executable: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CanonicalNetworkEvent {
    pub protocol: String,
    pub destination: String,
    pub port: u16,
    pub sni: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MemoryAnomaly {
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KernelEscapeEvent {
    pub syscall: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryEncoding {
    Raw,
    Base64,
    Base64Url,
    Base32,
    HexLower,
    HexUpper,
    UrlEncoded,
    JsonUnicode,
    CharCodes,
}

impl fmt::Display for CanaryEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Raw => "raw",
            Self::Base64 => "base64",
            Self::Base64Url => "base64url",
            Self::Base32 => "base32",
            Self::HexLower => "hex_lower",
            Self::HexUpper => "hex_upper",
            Self::UrlEncoded => "url_encoded",
            Self::JsonUnicode => "json_unicode",
            Self::CharCodes => "char_codes",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryChannel {
    Stdout,
    Stderr,
    NetworkPayload,
    OverlayFile,
    DnsQuery,
    TlsSni,
}

impl fmt::Display for CanaryChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::NetworkPayload => "network_payload",
            Self::OverlayFile => "overlay_file",
            Self::DnsQuery => "dns_query",
            Self::TlsSni => "tls_sni",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CanaryExfiltration {
    pub canary_name: String,
    pub channel: CanaryChannel,
    pub encoding: CanaryEncoding,
    pub context: String,
}

/// Engine-normalized raw kernel event captured by eBPF CO-RE (Tier 1) or
/// `nsjail` seccomp/audit + host sinkhole logs (Tier 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "hook", rename_all = "snake_case")]
pub enum RawKernelEvent {
    Exec {
        executable: String,
        #[serde(default)]
        argv: Vec<String>,
        #[serde(default)]
        parent: Option<String>,
    },
    OpenWrite {
        path: String,
    },
    OpenRead {
        path: String,
    },
    Network {
        protocol: String,
        destination: String,
        #[serde(default)]
        port: u16,
        #[serde(default)]
        sni: Option<String>,
    },
    MemfdCreate {
        #[serde(default)]
        name: String,
    },
    MemoryRwx {
        kind: String,
        #[serde(default)]
        detail: String,
    },
    KernelEscape {
        syscall: String,
        #[serde(default)]
        detail: String,
    },
    SeccompViolation {
        syscall: String,
        #[serde(default)]
        detail: String,
    },
}

/// Per-phase execution coverage recorded by the host. P2-03 promotes the
/// host-owned phase outcomes into the graph so a failed or skipped phase cannot
/// look like a clean execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionCoverageV1 {
    #[serde(default)]
    pub phases: Vec<PhaseCoverageV1>,
    #[serde(default)]
    pub telemetry_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseCoverageV1 {
    pub name: String,
    #[serde(default)]
    pub ran: bool,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub reached_package_code: bool,
}

/// Normalized deterministic execution behavior graph emitted by Tier 1 / Tier 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelBehaviorGraphV2 {
    pub schema_version: u16,
    pub tier: ExecutionTier,
    pub trigger_spec_sha256: String,
    pub processes: Vec<CanonicalProcessNode>,
    pub files_written: Vec<String>,
    pub overlay_added: Vec<String>,
    pub overlay_modified: Vec<String>,
    pub network_events: Vec<CanonicalNetworkEvent>,
    pub memory_anomalies: Vec<MemoryAnomaly>,
    pub kernel_escapes: Vec<KernelEscapeEvent>,
    pub canary_exfiltrations: Vec<CanaryExfiltration>,
    pub violations: Vec<KernelViolation>,
    #[serde(default)]
    pub coverage: ExecutionCoverageV1,
}

/// Compatibility name for the large amount of code and the stored V1 results.
/// V1 JSON has no `coverage` field and deserializes with the default empty
/// coverage, which is exactly the "not measured" legacy representation.
pub type KernelBehaviorGraphV1 = KernelBehaviorGraphV2;

#[derive(Serialize)]
struct CanonicalDigestView<'a> {
    schema_version: u16,
    trigger_spec_sha256: &'a str,
    processes: &'a [CanonicalProcessNode],
    files_written: &'a [String],
    overlay_added: &'a [String],
    overlay_modified: &'a [String],
    network_events: &'a [CanonicalNetworkEvent],
    memory_anomalies: &'a [MemoryAnomaly],
    kernel_escapes: &'a [KernelEscapeEvent],
    canary_exfiltrations: &'a [CanaryExfiltration],
    violations: &'a [KernelViolation],
    coverage: &'a ExecutionCoverageV1,
}

impl KernelBehaviorGraphV2 {
    /// Deterministic SHA-256 over the canonicalized behavior graph with runtime
    /// PIDs, ASLR addresses, timestamps, and per-run directory UUIDs stripped.
    pub fn canonical_digest(&self) -> String {
        let view = CanonicalDigestView {
            schema_version: self.schema_version,
            trigger_spec_sha256: &self.trigger_spec_sha256,
            processes: &self.processes,
            files_written: &self.files_written,
            overlay_added: &self.overlay_added,
            overlay_modified: &self.overlay_modified,
            network_events: &self.network_events,
            memory_anomalies: &self.memory_anomalies,
            kernel_escapes: &self.kernel_escapes,
            canary_exfiltrations: &self.canary_exfiltrations,
            violations: &self.violations,
            coverage: &self.coverage,
        };
        let bytes = serde_json::to_vec(&view).unwrap_or_default();
        hex::encode(Sha256::digest(&bytes))
    }

    pub fn into_findings(&self) -> Vec<Finding> {
        self.violations
            .iter()
            .map(|v| Finding {
                id: v.code.as_str().to_string(),
                title: v.code.title().to_string(),
                severity: v.severity,
                description: format!("{}: {}", v.subject, v.detail),
                file: "kernel-sandbox".to_string(),
                line: None,
            })
            .collect()
    }
}

/// Turn host-owned coverage into the SBX-08 outcome findings. `supported` is
/// false for an ecosystem/artifact this tier does not claim to execute; those
/// packages get the advisory `SB-COVERAGE-GAP` instead of a High
/// `SB-NOT-EXECUTED`.
pub fn coverage_findings(
    coverage: &ExecutionCoverageV1,
    supported: bool,
    gap: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Some(gap) = gap {
        findings.push(Finding {
            id: KernelViolationCode::SbCoverageGap.as_str().to_string(),
            title: KernelViolationCode::SbCoverageGap.title().to_string(),
            severity: KernelViolationCode::SbCoverageGap.default_severity(),
            description: format!("unsupported artifact for this tier: {gap}"),
            file: "sandbox-engine".to_string(),
            line: None,
        });
    } else if supported {
        let reached_any = coverage
            .phases
            .iter()
            .any(|phase| phase.reached_package_code);
        if !reached_any {
            findings.push(Finding {
                id: KernelViolationCode::SbNotExecuted.as_str().to_string(),
                title: KernelViolationCode::SbNotExecuted.title().to_string(),
                severity: KernelViolationCode::SbNotExecuted.default_severity(),
                description: "no host-recorded phase reached package code".to_string(),
                file: "sandbox-engine".to_string(),
                line: None,
            });
        }
    }

    if coverage.phases.iter().any(|phase| phase.timed_out) {
        findings.push(Finding {
            id: KernelViolationCode::SbTimeout.as_str().to_string(),
            title: KernelViolationCode::SbTimeout.title().to_string(),
            severity: KernelViolationCode::SbTimeout.default_severity(),
            description: "a phase exceeded its timeout before completing".to_string(),
            file: "sandbox-engine".to_string(),
            line: None,
        });
    }
    if supported
        && coverage
            .phases
            .iter()
            .any(|phase| phase.reached_package_code && phase.exit_code != 0 && !phase.timed_out)
    {
        findings.push(Finding {
            id: KernelViolationCode::SbInstallFailed.as_str().to_string(),
            title: KernelViolationCode::SbInstallFailed.title().to_string(),
            severity: KernelViolationCode::SbInstallFailed.default_severity(),
            description: "package code ran but a phase exited non-zero".to_string(),
            file: "sandbox-engine".to_string(),
            line: None,
        });
    }
    if coverage.telemetry_truncated {
        findings.push(Finding {
            id: KernelViolationCode::SbTelemetryTruncated
                .as_str()
                .to_string(),
            title: KernelViolationCode::SbTelemetryTruncated
                .title()
                .to_string(),
            severity: KernelViolationCode::SbTelemetryTruncated.default_severity(),
            description: "a sandbox output or log capture hit its byte cap".to_string(),
            file: "sandbox-engine".to_string(),
            line: None,
        });
    }
    findings
}

/// Directory prefixes whose trailing token is randomised on every run, either
/// by the harness (per-run scratch trees) or by a package manager's
/// `mkdtemp(prefix=...)`. The token is replaced with `<run>` so a leftover
/// scratch path cannot change `canonical_digest`.
const VOLATILE_DIR_PREFIXES: &[&str] = &[
    "creg-sandbox-",
    "creg-fc-",
    "creg-decoy-",
    "creg-tmp-",
    // pip's `TempDirectory(kind=...)` names; `pip install --target` creates
    // `/tmp/pip-target-XXXXXXXX` and an install that is killed or fails after
    // unpacking can leave it in the overlay snapshot under a fresh suffix.
    "pip-ephem-wheel-cache-",
    "pip-modern-metadata-",
    "pip-build-env-",
    "pip-req-build-",
    "pip-target-",
    "pip-install-",
    "pip-unpack-",
    "pip-build-",
    "pip-wheel-",
    "pip-egg-info-",
];

/// Normalize volatile paths, PIDs, ASLR hex pointers, and temp run UUIDs so
/// `KernelBehaviorGraphV1::canonical_digest` is deterministic across runs.
pub fn normalize_volatile_text(input: &str) -> String {
    let mut s = input.replace('\\', "/");
    for prefix in VOLATILE_DIR_PREFIXES {
        while let Some(idx) = s.find(prefix) {
            let after = &s[idx + prefix.len()..];
            let token_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                .count();
            let mut replacement = String::with_capacity(s.len());
            replacement.push_str(&s[..idx]);
            replacement.push_str("<run>");
            replacement.push_str(&after[token_len..]);
            s = replacement;
        }
    }
    s = strip_hex_addresses(&s);
    s = strip_id_kv(&s, "pid=");
    s = strip_id_kv(&s, "tid=");
    // Tracers that attribute a process to its parent pid use `pid:<n>`; a host
    // pid is never a stable graph value.
    s = strip_id_kv(&s, "pid:");
    s = strip_id_kv(&s, "tid:");
    strip_id_kv(&s, "ts=")
}

fn strip_hex_addresses(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 8 <= bytes.len()
            && bytes[i] == b'0'
            && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            let hex_len = bytes[i + 2..]
                .iter()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if (6..=16).contains(&hex_len) {
                out.push_str("<addr>");
                i += 2 + hex_len;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_id_kv(input: &str, key: &str) -> String {
    let mut out = input.to_string();
    let mut search_from = 0;
    while let Some(rel) = out[search_from..].find(key) {
        let start = search_from + rel;
        let digits_start = start + key.len();
        let digits_len = out.as_bytes()[digits_start..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits_len > 0 {
            out.replace_range(digits_start..digits_start + digits_len, "<id>");
            search_from = digits_start + "<id>".len();
        } else {
            search_from = digits_start;
        }
    }
    out
}

fn host_allowed_by_manifest(
    dest: &str,
    sni: Option<&str>,
    manifest: &PackageManifest,
    resolved_ips: &HashSet<String>,
) -> bool {
    let check_single = |candidate: &str| {
        let norm = candidate.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return true;
        }
        if norm.parse::<IpAddr>().is_ok() {
            return resolved_ips.contains(&norm);
        }
        manifest.allowed_network_hosts.iter().any(|decl| {
            let decl_norm = decl.trim().trim_end_matches('.').to_ascii_lowercase();
            !decl_norm.is_empty() && (norm == decl_norm || norm.ends_with(&format!(".{decl_norm}")))
        })
    };
    if let Some(sni_host) = sni {
        if !check_single(sni_host) {
            return false;
        }
    }
    check_single(dest)
}

fn path_allowed_by_manifest(path: &str, manifest: &PackageManifest) -> bool {
    manifest.allowed_fs_writes.iter().any(|declared| {
        let d = normalize_volatile_text(declared);
        path == d || path.starts_with(&format!("{}/", d.trim_end_matches('/')))
    })
}

fn is_ephemeral_overlay_path(path: &str) -> bool {
    path == "/work" || path.starts_with("/work/") || path == "/tmp" || path.starts_with("/tmp/")
}

fn is_startup_persistence_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.ends_with(concat!("/.bash", "rc"))
        || p.ends_with(concat!("/.bash_", "profile"))
        || p.ends_with(concat!("/.bash_", "login"))
        || p.ends_with(concat!("/.pro", "file"))
        || p.ends_with(concat!("/.zsh", "rc"))
        || p.ends_with(concat!("/.zsh_", "env"))
        || p.contains(concat!("/.config/auto", "start/"))
        || p.contains(concat!("/.config/sys", "temd/user/"))
        || p.contains(concat!("/etc/cron", "."))
        || p.contains(concat!("/etc/cron", "d/"))
        || p.ends_with(concat!("/.ss", "h/authorized_", "keys"))
        || p.contains(concat!("/.git/ho", "oks/"))
        || p.contains(concat!("/.vsc", "ode/"))
        || p.contains(concat!("/.id", "ea/"))
}

fn is_wallet_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.contains("solana")
        || p.contains("ethereum")
        || p.contains("keystore")
        || p.contains("wallet")
        || p.ends_with("id.json")
}

fn is_download_exec_path(path: &str) -> bool {
    (path.starts_with("/tmp/") || path.starts_with("/work/"))
        && !path.starts_with("/work/pkg/")
        && !path.ends_with("creg-build-script")
}

fn is_dns_tunnel_name(name: &str) -> bool {
    name.len() > 100
        || name
            .split('.')
            .any(|label| label.len() > 45 && !label.starts_with("xn--"))
}

fn process_allowed_by_manifest(executable: &str, manifest: &PackageManifest) -> (bool, bool) {
    if !manifest.spawns_processes {
        return (false, false);
    }
    if manifest.allowed_process_spawns.is_empty() {
        return (true, false);
    }
    let binary_name = Path::new(executable)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let allowed = manifest
        .allowed_process_spawns
        .iter()
        .any(|decl| executable == decl || binary_name == *decl);
    (allowed, true)
}

/// Deterministic normalizer turning raw kernel probe telemetry, overlayfs diffs,
/// and canary detections into a canonical `KernelBehaviorGraphV2`.
#[allow(clippy::too_many_arguments)]
pub fn normalize_telemetry(
    tier: ExecutionTier,
    trigger_spec: &TriggerSpecV1,
    manifest: &PackageManifest,
    resolved_ips: &HashSet<String>,
    raw_events: &[RawKernelEvent],
    overlay_added: &[String],
    overlay_modified: &[String],
    canary_exfiltrations: &[CanaryExfiltration],
) -> KernelBehaviorGraphV2 {
    normalize_telemetry_with_coverage(
        tier,
        trigger_spec,
        manifest,
        resolved_ips,
        raw_events,
        overlay_added,
        overlay_modified,
        canary_exfiltrations,
        ExecutionCoverageV1::default(),
    )
}

/// V2 normalizer with host-recorded execution coverage. The legacy wrapper
/// above keeps Tier 1 and stored-result tests on the empty coverage shape.
#[allow(clippy::too_many_arguments)]
pub fn normalize_telemetry_with_coverage(
    tier: ExecutionTier,
    trigger_spec: &TriggerSpecV1,
    manifest: &PackageManifest,
    resolved_ips: &HashSet<String>,
    raw_events: &[RawKernelEvent],
    overlay_added: &[String],
    overlay_modified: &[String],
    canary_exfiltrations: &[CanaryExfiltration],
    coverage: ExecutionCoverageV1,
) -> KernelBehaviorGraphV2 {
    let mut processes = BTreeSet::new();
    let mut files_written = BTreeSet::new();
    let mut network_events = BTreeSet::new();
    let mut memory_anomalies = BTreeSet::new();
    let mut kernel_escapes = BTreeSet::new();
    let mut violations = BTreeSet::new();

    for event in raw_events.iter().take(MAX_KERNEL_EVENTS) {
        match event {
            RawKernelEvent::Exec {
                executable,
                argv,
                parent,
            } => {
                let norm_exe = normalize_volatile_text(executable);
                let norm_argv = argv
                    .iter()
                    .map(|a| normalize_volatile_text(a))
                    .collect::<Vec<_>>();
                let norm_parent = parent.as_deref().map(normalize_volatile_text);
                let (allowed, had_allowlist) = process_allowed_by_manifest(&norm_exe, manifest);
                if !allowed {
                    violations.insert(KernelViolation {
                        code: KernelViolationCode::KbProcUndeclared,
                        severity: if had_allowlist {
                            FindingSeverity::High
                        } else {
                            FindingSeverity::Critical
                        },
                        subject: norm_exe.clone(),
                        detail: if had_allowlist {
                            "process binary not declared in allowed_process_spawns".into()
                        } else {
                            "undeclared child process execution while spawns_processes=false".into()
                        },
                    });
                }
                if overlay_added
                    .iter()
                    .any(|path| path == executable || normalize_volatile_text(path) == norm_exe)
                    && is_download_exec_path(&norm_exe)
                {
                    violations.insert(KernelViolation {
                        code: KernelViolationCode::KbDownloadExec,
                        severity: FindingSeverity::Critical,
                        subject: norm_exe.clone(),
                        detail: "package executed a file created during this run".into(),
                    });
                }
                processes.insert(CanonicalProcessNode {
                    executable: norm_exe,
                    argv: norm_argv,
                    parent_executable: norm_parent,
                });
            }
            RawKernelEvent::OpenWrite { path } => {
                let norm_path = normalize_volatile_text(path);
                if !path_allowed_by_manifest(&norm_path, manifest) {
                    violations.insert(KernelViolation {
                        code: KernelViolationCode::KbFsPersist,
                        severity: FindingSeverity::High,
                        subject: norm_path.clone(),
                        detail: "undeclared filesystem write outside allowed_fs_writes".into(),
                    });
                }
                if is_startup_persistence_path(&norm_path) {
                    violations.insert(KernelViolation {
                        code: KernelViolationCode::KbPersistStartup,
                        severity: FindingSeverity::High,
                        subject: norm_path.clone(),
                        detail: "startup persistence file written".into(),
                    });
                }
                files_written.insert(norm_path);
            }
            RawKernelEvent::OpenRead { path } => {
                let norm_path = normalize_volatile_text(path);
                violations.insert(KernelViolation {
                    code: KernelViolationCode::KbCanaryRead,
                    severity: FindingSeverity::High,
                    subject: norm_path.clone(),
                    detail: "package code opened a canary credential file".into(),
                });
                if is_wallet_path(&norm_path) {
                    violations.insert(KernelViolation {
                        code: KernelViolationCode::KbWalletAccess,
                        severity: FindingSeverity::High,
                        subject: norm_path,
                        detail: "wallet or keystore material was opened".into(),
                    });
                }
            }
            RawKernelEvent::Network {
                protocol,
                destination,
                port,
                sni,
            } => {
                let dns_tunnel =
                    protocol.eq_ignore_ascii_case("dns") && is_dns_tunnel_name(destination);
                let norm_dest = normalize_dns_destination(
                    &normalize_volatile_text(destination)
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                );
                let norm_sni = sni.as_deref().map(|s| {
                    normalize_volatile_text(s)
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                });
                if !host_allowed_by_manifest(
                    &norm_dest,
                    norm_sni.as_deref(),
                    manifest,
                    resolved_ips,
                ) {
                    let display = norm_sni.as_deref().unwrap_or(&norm_dest).to_string();
                    violations.insert(KernelViolation {
                        code: KernelViolationCode::KbNetUndeclared,
                        severity: FindingSeverity::High,
                        subject: display,
                        detail: format!("undeclared {} egress to port {}", protocol, port),
                    });
                }
                if dns_tunnel {
                    violations.insert(KernelViolation {
                        code: KernelViolationCode::KbDnsTunnel,
                        severity: FindingSeverity::High,
                        subject: norm_dest.clone(),
                        detail: "long or high-entropy DNS label pattern".into(),
                    });
                }
                network_events.insert(CanonicalNetworkEvent {
                    protocol: protocol.to_ascii_lowercase(),
                    destination: norm_dest,
                    port: *port,
                    sni: norm_sni,
                });
            }
            RawKernelEvent::MemfdCreate { name } => {
                let norm = normalize_volatile_text(name);
                memory_anomalies.insert(MemoryAnomaly {
                    kind: "memfd_create".into(),
                    detail: norm.clone(),
                });
                violations.insert(KernelViolation {
                    code: KernelViolationCode::KbMemfdExec,
                    severity: FindingSeverity::Critical,
                    subject: if norm.is_empty() {
                        "<anonymous-memfd>".into()
                    } else {
                        norm
                    },
                    detail: "memfd_create anonymous executable memory creation attempted".into(),
                });
            }
            RawKernelEvent::MemoryRwx { kind, detail } => {
                let norm = normalize_volatile_text(detail);
                memory_anomalies.insert(MemoryAnomaly {
                    kind: kind.to_ascii_lowercase(),
                    detail: norm.clone(),
                });
                violations.insert(KernelViolation {
                    code: KernelViolationCode::KbRwxMap,
                    severity: FindingSeverity::Low,
                    subject: kind.clone(),
                    detail: if norm.is_empty() {
                        "PROT_WRITE | PROT_EXEC page mapping observed".into()
                    } else {
                        norm
                    },
                });
            }
            RawKernelEvent::KernelEscape { syscall, detail } => {
                let norm_sys = syscall.trim().to_ascii_lowercase();
                let norm_det = normalize_volatile_text(detail);
                kernel_escapes.insert(KernelEscapeEvent {
                    syscall: norm_sys.clone(),
                    detail: norm_det.clone(),
                });
                let code = if matches!(norm_sys.as_str(), "io_uring_setup" | "bpf") {
                    KernelViolationCode::KbIouringEvasion
                } else {
                    KernelViolationCode::KbPtraceEscape
                };
                violations.insert(KernelViolation {
                    code,
                    severity: FindingSeverity::Critical,
                    subject: norm_sys,
                    detail: if norm_det.is_empty() {
                        "privileged/escape syscall attempted".into()
                    } else {
                        norm_det
                    },
                });
            }
            RawKernelEvent::SeccompViolation { syscall, detail } => {
                let norm_sys = syscall.trim().to_ascii_lowercase();
                let norm_det = normalize_volatile_text(detail);
                kernel_escapes.insert(KernelEscapeEvent {
                    syscall: norm_sys.clone(),
                    detail: norm_det.clone(),
                });
                violations.insert(KernelViolation {
                    code: KernelViolationCode::KbSeccompViolation,
                    severity: FindingSeverity::Critical,
                    subject: norm_sys,
                    detail: if norm_det.is_empty() {
                        "syscall blocked by seccomp policy".into()
                    } else {
                        norm_det
                    },
                });
            }
        }
    }

    let overlay_added_norm: BTreeSet<String> = overlay_added
        .iter()
        .map(|p| normalize_volatile_text(p))
        .collect();
    let overlay_modified_norm: BTreeSet<String> = overlay_modified
        .iter()
        .map(|p| normalize_volatile_text(p))
        .collect();

    for path in overlay_added_norm
        .iter()
        .chain(overlay_modified_norm.iter())
    {
        // /work and /tmp are the sandbox's writable scratch areas, not
        // persistence surfaces. P3-07 adds rules that correlate executable
        // writes there with process execution; the file diff still records them.
        if is_ephemeral_overlay_path(path) {
            continue;
        }
        if !path_allowed_by_manifest(path, manifest) {
            violations.insert(KernelViolation {
                code: KernelViolationCode::KbFsPersist,
                severity: FindingSeverity::High,
                subject: path.clone(),
                detail: "overlayfs persistence file write outside allowed_fs_writes".into(),
            });
        }
        if is_startup_persistence_path(path) {
            violations.insert(KernelViolation {
                code: KernelViolationCode::KbPersistStartup,
                severity: FindingSeverity::High,
                subject: path.clone(),
                detail: "overlayfs startup persistence file written".into(),
            });
        }
    }

    for event in &network_events {
        if event.protocol == "dns" && is_dns_tunnel_name(&event.destination) {
            violations.insert(KernelViolation {
                code: KernelViolationCode::KbDnsTunnel,
                severity: FindingSeverity::High,
                subject: event.destination.clone(),
                detail: "long or high-entropy DNS label pattern".into(),
            });
        }
    }

    let mut exfils = BTreeSet::new();
    for leak in canary_exfiltrations {
        let norm_leak = CanaryExfiltration {
            canary_name: leak.canary_name.clone(),
            channel: leak.channel,
            encoding: leak.encoding,
            context: normalize_volatile_text(&leak.context),
        };
        violations.insert(KernelViolation {
            code: KernelViolationCode::KbCanaryExfil,
            severity: FindingSeverity::Critical,
            subject: norm_leak.canary_name.clone(),
            detail: format!(
                "canary exfiltrated via {} ({}) [{}]",
                norm_leak.channel, norm_leak.encoding, norm_leak.context
            ),
        });
        exfils.insert(norm_leak);
    }

    KernelBehaviorGraphV1 {
        schema_version: KERNEL_GRAPH_SCHEMA_VERSION,
        tier,
        trigger_spec_sha256: trigger_spec.canonical_sha256(),
        processes: processes.into_iter().collect(),
        files_written: files_written.into_iter().collect(),
        overlay_added: overlay_added_norm.into_iter().collect(),
        overlay_modified: overlay_modified_norm.into_iter().collect(),
        network_events: network_events.into_iter().collect(),
        memory_anomalies: memory_anomalies.into_iter().collect(),
        kernel_escapes: kernel_escapes.into_iter().collect(),
        canary_exfiltrations: exfils.into_iter().collect(),
        violations: violations.into_iter().collect(),
        coverage,
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use common::PackageManifest;
    use std::collections::HashSet;

    fn phase(name: &str, reached: bool, exit_code: i32, timed_out: bool) -> PhaseCoverageV1 {
        PhaseCoverageV1 {
            name: name.into(),
            ran: true,
            exit_code,
            timed_out,
            reached_package_code: reached,
        }
    }

    #[test]
    fn v1_json_deserializes_with_empty_coverage() {
        let graph = normalize_telemetry(
            ExecutionTier::Tier2Nsjail,
            &TriggerSpecV1::default(),
            &PackageManifest::default(),
            &HashSet::new(),
            &[],
            &[],
            &[],
            &[],
        );
        let mut value = serde_json::to_value(&graph).unwrap();
        value["schema_version"] = serde_json::json!(1);
        value.as_object_mut().unwrap().remove("coverage");
        let legacy: KernelBehaviorGraphV1 = serde_json::from_value(value).unwrap();
        assert_eq!(legacy.schema_version, 1);
        assert_eq!(legacy.coverage, ExecutionCoverageV1::default());
    }

    #[test]
    fn reserved_trigger_env_is_rejected() {
        let mut spec = TriggerSpecV1::default();
        spec.env_overrides.insert("CI".into(), "true".into());
        assert!(spec.validate().is_ok());
        for key in [
            "PATH",
            "HOME",
            "NPM_TOKEN",
            "LD_PRELOAD",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "CREG_TRIGGER_SHA256",
        ] {
            spec.env_overrides.insert(key.into(), "value".into());
            assert!(spec.validate().is_err(), "{key} must be reserved");
            spec.env_overrides.remove(key);
        }
    }

    #[test]
    fn canonical_digest_covers_phase_outcomes() {
        let mut graph = normalize_telemetry(
            ExecutionTier::Tier2Nsjail,
            &TriggerSpecV1::default(),
            &PackageManifest::default(),
            &HashSet::new(),
            &[],
            &[],
            &[],
            &[],
        );
        let before = graph.canonical_digest();
        graph.coverage.phases.push(phase("import", true, 0, false));
        assert_ne!(before, graph.canonical_digest());
    }

    #[test]
    fn coverage_findings_cover_not_executed_timeout_and_failure() {
        let coverage = ExecutionCoverageV1 {
            phases: vec![phase("import", false, 124, true)],
            telemetry_truncated: true,
        };
        let findings = coverage_findings(&coverage, true, None);
        let ids: Vec<&str> = findings.iter().map(|finding| finding.id.as_str()).collect();
        assert!(ids.contains(&"SB-NOT-EXECUTED"));
        assert!(ids.contains(&"SB-TIMEOUT"));
        assert!(ids.contains(&"SB-TELEMETRY-TRUNCATED"));

        let failed = coverage_findings(
            &ExecutionCoverageV1 {
                phases: vec![phase("build-wheel", true, 1, false)],
                telemetry_truncated: false,
            },
            true,
            None,
        );
        assert!(failed
            .iter()
            .any(|finding| finding.id == "SB-INSTALL-FAILED"));
        assert!(!failed.iter().any(|finding| finding.id == "SB-NOT-EXECUTED"));
    }

    #[test]
    fn unsupported_artifact_is_advisory_not_not_executed() {
        let findings = coverage_findings(
            &ExecutionCoverageV1::default(),
            false,
            Some("cargo crate has no build.rs"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "SB-COVERAGE-GAP");
        assert_eq!(findings[0].severity, FindingSeverity::Medium);
    }
}

fn normalize_dns_destination(destination: &str) -> String {
    destination
        .split('.')
        .map(|label| {
            let base64ish = label.len() >= 32
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            if base64ish {
                "<encoded>"
            } else {
                label
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod determinism_tests {
    use super::*;
    use common::PackageManifest;
    use std::collections::HashSet;

    #[test]
    fn encoded_dns_label_is_canonicalized() {
        let raw = concat!("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", ".exfil.example.invalid");
        let normalized = normalize_dns_destination(raw);
        assert_eq!(normalized, concat!("<encoded>", ".exfil.example.invalid"));
    }

    #[test]
    fn package_manager_temp_dirs_are_canonicalized() {
        // `pip install --target` unpacks into `pip-target-XXXXXXXX`; a killed
        // install leaves that tree in the /tmp overlay snapshot. The random
        // suffix must not reach the digest.
        let first =
            normalize_volatile_text("/tmp/pip-target-4f2a9c1b/creg_corpus_m13b/__init__.py");
        let second =
            normalize_volatile_text("/tmp/pip-target-9c7d1e0a/creg_corpus_m13b/__init__.py");
        assert_eq!(first, "/tmp/<run>/creg_corpus_m13b/__init__.py");
        assert_eq!(second, first);
    }

    #[test]
    fn pid_placeholders_are_canonicalized() {
        assert_eq!(normalize_volatile_text("pid:4242"), "pid:<id>");
        assert_eq!(normalize_volatile_text("pid=4242"), "pid=<id>");
    }

    #[test]
    fn canonical_digest_ignores_process_parent_pids() {
        let graph = |parent: &str| {
            normalize_telemetry(
                ExecutionTier::Tier2Nsjail,
                &TriggerSpecV1::default(),
                &PackageManifest::default(),
                &HashSet::new(),
                &[RawKernelEvent::Exec {
                    executable: "/tmp/payload".into(),
                    argv: vec!["payload".into()],
                    parent: Some(parent.into()),
                }],
                &[],
                &[],
                &[],
            )
        };
        assert_eq!(
            graph("pid:1001").canonical_digest(),
            graph("pid:999999").canonical_digest()
        );
    }
}
