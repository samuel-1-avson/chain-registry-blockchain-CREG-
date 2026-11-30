//! Target-bound lifecycle for the advanced four-zone runtime (audit findings
//! 3, 4, 11, 13 and 16).
//!
//! A runtime is resolved once into a [`RuntimeTarget`] with an immutable ID.
//! Compose targets pin the Docker context, project name and expected service
//! set; native targets pin a canonical `creg-node-supervisor` binary and the
//! operator key bundle it writes. Every later status, log and lifecycle call
//! names only the target ID, so a changed path in the UI can never redirect an
//! operation, and every response carries the ID it describes.
//!
//! Lifecycle ownership stays with long-lived owners: the Docker daemon owns a
//! Compose project, and `creg-node-supervisor` owns its zone children and
//! publishes a versioned status file (`zone_ipc::supervisor_control`). The
//! console reconciles from those owners on every query, so it reattaches after
//! a restart instead of relying on in-memory process handles.

use crate::command::{
    docker_available, run_bounded, BoundedOutput, DEFAULT_OUTPUT_CAP, START_DEADLINE,
    STATUS_DEADLINE, STOP_DEADLINE,
};
use crate::http::now_unix_ms;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use zone_ipc::supervisor_control::{self, SupervisorPhaseV1, SupervisorStatusV1};

pub const MAX_LOG_LINES: usize = 1_000;
const MAX_LOG_LINE_CHARS: usize = 2_000;
const NATIVE_STARTUP_GRACE_MS: i64 = 120_000;
const GRACEFUL_STOP: Duration = Duration::from_secs(15);
const FORCED_STOP: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
    DockerCompose,
    LocalSupervisor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetSpec {
    ComposeProject {
        compose_file: String,
        project: String,
        docker_context: String,
        services: Vec<String>,
    },
    NativeSupervisor {
        binary: String,
        working_dir: Option<String>,
        operator_key_file: String,
        status_file: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeTarget {
    pub id: String,
    pub mode: RuntimeMode,
    pub label: String,
    pub spec: TargetSpec,
    /// Reasons this console will not start the target on this host.
    pub start_blockers: Vec<String>,
    pub resolved_at_unix_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimePhase {
    Stopped,
    Starting,
    Partial,
    Running,
    Stopping,
    Exited,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ownership {
    /// The Docker daemon owns the Compose project.
    Docker,
    /// This console process started the supervisor.
    Console,
    /// A supervisor this console did not start, found through its status file.
    Supervisor,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceStatus {
    pub name: String,
    pub state: String,
    pub health: Option<String>,
    pub detail: String,
    pub ready: bool,
    pub expected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperationInfo {
    pub id: u64,
    pub kind: String,
    pub started_at_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeStatus {
    pub target_id: String,
    pub mode: RuntimeMode,
    pub phase: RuntimePhase,
    pub ownership: Ownership,
    pub expected_services: usize,
    pub ready_services: usize,
    pub services: Vec<ServiceStatus>,
    pub pid: Option<u32>,
    pub started_at_unix_ms: Option<i64>,
    pub observed_at_unix_ms: i64,
    pub operation: Option<OperationInfo>,
    pub last_error: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogSnapshot {
    pub target_id: String,
    pub source: String,
    pub lines: Vec<String>,
    pub truncated: bool,
    pub observed_at_unix_ms: i64,
    /// Start time of the runtime instance these lines belong to, when known.
    pub instance_started_at_unix_ms: Option<i64>,
}

// ─── Log buffer ──────────────────────────────────────────────────────────────

#[derive(Debug)]
pub struct LogBuffer {
    cap: usize,
    lines: VecDeque<String>,
    dropped: u64,
}

impl LogBuffer {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            lines: VecDeque::with_capacity(cap.min(256)),
            dropped: 0,
        }
    }

    pub fn push_line(&mut self, line: impl Into<String>) {
        if self.lines.len() >= self.cap {
            self.lines.pop_front();
            self.dropped += 1;
        }
        self.lines.push_back(line.into());
    }

    pub fn tail(&self, limit: usize) -> Vec<String> {
        let take = limit.min(self.lines.len());
        let skip = self.lines.len().saturating_sub(take);
        self.lines.iter().skip(skip).cloned().collect()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// Strip control characters, bound the length and redact obvious secrets.
pub fn sanitize_log_line(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .filter(|ch| *ch == '\t' || !ch.is_control())
        .filter(|ch| !matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(MAX_LOG_LINE_CHARS)
        .collect();
    const SECRET_WORDS: [&str; 6] = [
        "token", "secret", "password", "passwd", "private", "api_key",
    ];
    let mut redacted = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(pos) = rest.find(['=', ':']) {
        let (head, tail) = rest.split_at(pos);
        let key_src = head.trim_end_matches(['"', '\'']);
        let key_start = key_src
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.'))
            .map_or(0, |(i, c)| i + c.len_utf8());
        let key = key_src[key_start..].to_ascii_lowercase();
        redacted.push_str(head);
        let sep = &tail[..1];
        let after = &tail[1..];
        let value_offset = after.len() - after.trim_start_matches([' ', '"', '\'']).len();
        let value_len = after[value_offset..]
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',' || c == '}')
            .unwrap_or(after.len() - value_offset);
        redacted.push_str(sep);
        if !key.is_empty() && SECRET_WORDS.iter().any(|w| key.contains(w)) && value_len > 0 {
            redacted.push_str(&after[..value_offset]);
            redacted.push_str("[REDACTED]");
            rest = &after[value_offset + value_len..];
        } else {
            rest = after;
        }
    }
    redacted.push_str(rest);
    std::mem::swap(&mut out, &mut redacted);
    out
}

// ─── Compose parsing (pure) ─────────────────────────────────────────────────

/// Project name, expected services and whether `/dev/kvm` is mapped, from
/// `docker compose config --no-interpolate --format json`.
pub fn parse_compose_config(json: &str) -> Result<(String, Vec<String>, bool)> {
    let value: serde_json::Value =
        serde_json::from_str(json).context("docker compose config returned invalid JSON")?;
    let project = value
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|name| !name.is_empty())
        .context("docker compose config did not report a project name")?
        .to_string();
    let services_obj = value
        .get("services")
        .and_then(|v| v.as_object())
        .context("docker compose config lists no services")?;
    let mut services: Vec<String> = services_obj.keys().cloned().collect();
    services.sort();
    let needs_kvm = services_obj.values().any(|service| {
        service
            .get("devices")
            .and_then(|d| d.as_array())
            .is_some_and(|devices| devices.iter().any(|d| d.to_string().contains("/dev/kvm")))
    });
    Ok((project, services, needs_kvm))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsEntry {
    pub service: String,
    pub state: String,
    pub health: String,
    pub status: String,
}

/// Parse `docker compose ps --format json`, which is a JSON array in some
/// Compose versions and one object per line in others. Malformed records are
/// reported, never silently skipped.
pub fn parse_compose_ps(stdout: &str) -> (Vec<PsEntry>, Vec<String>) {
    let mut values = Vec::new();
    let mut errors = Vec::new();
    let trimmed = stdout.trim();
    if trimmed.starts_with('[') {
        match serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
            Ok(list) => values = list,
            Err(err) => errors.push(format!("unparseable ps output: {err}")),
        }
    } else {
        for (index, line) in trimmed.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match serde_json::from_str::<serde_json::Value>(line) {
                Ok(value) => values.push(value),
                Err(err) => errors.push(format!("ps line {} is not JSON: {err}", index + 1)),
            }
        }
    }
    let field = |v: &serde_json::Value, key: &str| {
        v.get(key)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let mut entries = Vec::new();
    for value in values {
        let service = field(&value, "Service");
        if service.is_empty() {
            errors.push("ps record without a Service field".to_string());
            continue;
        }
        entries.push(PsEntry {
            service,
            state: field(&value, "State").to_ascii_lowercase(),
            health: field(&value, "Health").to_ascii_lowercase(),
            status: field(&value, "Status"),
        });
    }
    (entries, errors)
}

/// Readiness from the expected service set: every expected service must be
/// running, and healthy when it defines a health check.
pub fn compose_readiness(
    expected: &[String],
    observed: &[PsEntry],
) -> (RuntimePhase, Vec<ServiceStatus>, usize) {
    let mut services = Vec::new();
    let mut ready = 0;
    let mut any_active = false;
    let mut any_transitional = false;
    for name in expected {
        match observed.iter().find(|entry| &entry.service == name) {
            Some(entry) => {
                let is_ready = entry.state == "running"
                    && (entry.health.is_empty() || entry.health == "healthy");
                ready += usize::from(is_ready);
                any_active |= matches!(entry.state.as_str(), "running" | "restarting" | "paused");
                any_transitional |= matches!(entry.state.as_str(), "created" | "restarting")
                    || entry.health == "starting";
                services.push(ServiceStatus {
                    name: name.clone(),
                    state: entry.state.clone(),
                    health: (!entry.health.is_empty()).then(|| entry.health.clone()),
                    detail: entry.status.clone(),
                    ready: is_ready,
                    expected: true,
                });
            }
            None => services.push(ServiceStatus {
                name: name.clone(),
                state: "missing".to_string(),
                health: None,
                detail: "no container for this service".to_string(),
                ready: false,
                expected: true,
            }),
        }
    }
    for entry in observed {
        if !expected.contains(&entry.service) {
            services.push(ServiceStatus {
                name: entry.service.clone(),
                state: entry.state.clone(),
                health: (!entry.health.is_empty()).then(|| entry.health.clone()),
                detail: entry.status.clone(),
                ready: false,
                expected: false,
            });
        }
    }
    let phase = if !expected.is_empty() && ready == expected.len() {
        RuntimePhase::Running
    } else if any_transitional && ready == 0 {
        RuntimePhase::Starting
    } else if any_active {
        RuntimePhase::Partial
    } else {
        RuntimePhase::Stopped
    };
    (phase, services, ready)
}

fn compose_args(spec: &TargetSpec, sub: &[&str]) -> Vec<String> {
    let TargetSpec::ComposeProject {
        compose_file,
        project,
        docker_context,
        ..
    } = spec
    else {
        return Vec::new();
    };
    let mut args = vec![
        "--context".to_string(),
        docker_context.clone(),
        "compose".to_string(),
        "-p".to_string(),
        project.clone(),
        "-f".to_string(),
        compose_file.clone(),
    ];
    args.extend(sub.iter().map(|s| s.to_string()));
    args
}

fn short_hash(value: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(value.as_bytes())[..6])
}

// ─── State and operation coordination ───────────────────────────────────────

struct NativeInstance {
    target_id: String,
    pid: Option<u32>,
    started_at_unix_ms: i64,
    logs: Arc<Mutex<LogBuffer>>,
    exit: Arc<Mutex<Option<String>>>,
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
    stopping: bool,
}

#[derive(Default)]
pub struct LifecycleState {
    targets: Mutex<HashMap<String, RuntimeTarget>>,
    ops: Mutex<HashMap<String, OperationInfo>>,
    last_errors: Mutex<HashMap<String, String>>,
    next_op: AtomicU64,
    native: Mutex<Option<NativeInstance>>,
}

pub type SharedLifecycle = Arc<LifecycleState>;

struct OpGuard<'a> {
    state: &'a LifecycleState,
    target_id: String,
}

impl Drop for OpGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut ops) = self.state.ops.lock() {
            ops.remove(&self.target_id);
        }
    }
}

impl LifecycleState {
    fn target(&self, target_id: &str) -> Result<RuntimeTarget> {
        self.targets
            .lock()
            .map_err(|_| anyhow::anyhow!("target registry lock poisoned"))?
            .get(target_id)
            .cloned()
            .with_context(|| format!("unknown runtime target '{target_id}'; select it again"))
    }

    fn register(&self, target: RuntimeTarget) {
        if let Ok(mut targets) = self.targets.lock() {
            targets.insert(target.id.clone(), target);
        }
    }

    /// Serialize mutations per target: a second start/stop is refused while one runs.
    fn begin(&self, target_id: &str, kind: &str) -> Result<OpGuard<'_>> {
        let mut ops = self
            .ops
            .lock()
            .map_err(|_| anyhow::anyhow!("operation lock poisoned"))?;
        if let Some(existing) = ops.get(target_id) {
            bail!(
                "a '{}' operation is already running for this target",
                existing.kind
            );
        }
        ops.insert(
            target_id.to_string(),
            OperationInfo {
                id: self.next_op.fetch_add(1, Ordering::Relaxed) + 1,
                kind: kind.to_string(),
                started_at_unix_ms: now_unix_ms(),
            },
        );
        Ok(OpGuard {
            state: self,
            target_id: target_id.to_string(),
        })
    }

    fn operation(&self, target_id: &str) -> Option<OperationInfo> {
        self.ops.lock().ok()?.get(target_id).cloned()
    }

    fn set_error(&self, target_id: &str, error: Option<String>) {
        if let Ok(mut errors) = self.last_errors.lock() {
            match error {
                Some(e) => errors.insert(target_id.to_string(), e),
                None => errors.remove(target_id),
            };
        }
    }

    fn last_error(&self, target_id: &str) -> Option<String> {
        self.last_errors.lock().ok()?.get(target_id).cloned()
    }
}

// ─── Target resolution ──────────────────────────────────────────────────────

pub async fn resolve_target(
    state: &LifecycleState,
    mode: RuntimeMode,
    compose_file: Option<&str>,
    supervisor_binary: Option<&str>,
    operator_key_file: Option<&str>,
    repo_root: Option<&Path>,
) -> Result<RuntimeTarget> {
    let target = match mode {
        RuntimeMode::DockerCompose => resolve_compose(compose_file).await?,
        RuntimeMode::LocalSupervisor => {
            resolve_native(supervisor_binary, operator_key_file, repo_root)?
        }
    };
    state.register(target.clone());
    Ok(target)
}

async fn resolve_compose(compose_file: Option<&str>) -> Result<RuntimeTarget> {
    let raw = compose_file
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("choose a Docker Compose file")?;
    let path = std::fs::canonicalize(raw)
        .with_context(|| format!("Compose file '{raw}' does not exist"))?;
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"));
    if !path.is_file() || !ext_ok {
        bail!("'{}' is not a .yml/.yaml Compose file", path.display());
    }
    if !docker_available().await {
        bail!("Docker CLI is not available on PATH");
    }
    let context = run_bounded("docker", ["context", "show"], STATUS_DEADLINE, 4096).await?;
    if !context.success {
        bail!("docker context show failed: {}", context.stderr_summary());
    }
    let docker_context = context.stdout.trim().to_string();
    if docker_context.is_empty() {
        bail!("Docker reported no current context");
    }
    let file = path.display().to_string();
    // `--no-interpolate` keeps `${VAR}` placeholders, so secrets from the
    // environment never enter this process's memory or error text.
    let config = run_bounded(
        "docker",
        [
            "--context",
            &docker_context,
            "compose",
            "-f",
            &file,
            "config",
            "--no-interpolate",
            "--format",
            "json",
        ],
        Duration::from_secs(20),
        4 * 1024 * 1024,
    )
    .await?;
    if !config.success {
        bail!("docker compose config failed: {}", config.stderr_summary());
    }
    let (project, services, needs_kvm) = parse_compose_config(&config.stdout)?;
    let mut start_blockers = Vec::new();
    if cfg!(windows) && needs_kvm {
        start_blockers.push(
            "This stack maps /dev/kvm, which the Windows Docker engine does not provide. Run it on a KVM-capable Linux host; manage R7 nodes in Local R7 validators."
                .to_string(),
        );
    }
    Ok(RuntimeTarget {
        id: format!("compose:{docker_context}/{project}@{}", short_hash(&file)),
        mode: RuntimeMode::DockerCompose,
        label: format!("Compose project '{project}' on Docker context '{docker_context}'"),
        spec: TargetSpec::ComposeProject {
            compose_file: file,
            project,
            docker_context,
            services,
        },
        start_blockers,
        resolved_at_unix_ms: now_unix_ms(),
    })
}

fn resolve_native(
    supervisor_binary: Option<&str>,
    operator_key_file: Option<&str>,
    repo_root: Option<&Path>,
) -> Result<RuntimeTarget> {
    let raw = supervisor_binary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("choose a creg-node-supervisor binary")?;
    let path = std::fs::canonicalize(raw)
        .with_context(|| format!("supervisor binary '{raw}' does not exist"))?;
    if !path.is_file() {
        bail!("'{}' is not a file", path.display());
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem != "creg-node-supervisor" {
        bail!(
            "the native runtime must be creg-node-supervisor, which owns and contains all four zones; '{stem}' is not supported"
        );
    }
    let key_file = operator_key_file
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(crate::zones::default_operator_key_file);
    let status_file = supervisor_control::status_path(&key_file)
        .display()
        .to_string();
    let binary = path.display().to_string();
    let mut start_blockers = Vec::new();
    if key_file.parent().is_none_or(|p| p.as_os_str().is_empty()) {
        start_blockers.push("the operator key bundle path needs a parent directory".to_string());
    }
    Ok(RuntimeTarget {
        id: format!(
            "native:{}",
            short_hash(&format!("{binary}|{}", key_file.display()))
        ),
        mode: RuntimeMode::LocalSupervisor,
        label: format!("creg-node-supervisor at {binary}"),
        spec: TargetSpec::NativeSupervisor {
            binary,
            working_dir: repo_root.map(|r| r.join("chain-registry").display().to_string()),
            operator_key_file: key_file.display().to_string(),
            status_file,
        },
        start_blockers,
        resolved_at_unix_ms: now_unix_ms(),
    })
}

// ─── Status ─────────────────────────────────────────────────────────────────

pub async fn status(state: &LifecycleState, target_id: &str) -> Result<RuntimeStatus> {
    let target = state.target(target_id)?;
    let mut status = match &target.spec {
        TargetSpec::ComposeProject { services, .. } => compose_status(&target, services).await,
        TargetSpec::NativeSupervisor { .. } => native_status(state, &target).await,
    };
    status.operation = state.operation(target_id);
    if status.last_error.is_none() {
        status.last_error = state.last_error(target_id);
    }
    if let Some(op) = &status.operation {
        if op.kind == "stop" || op.kind == "teardown" {
            status.phase = RuntimePhase::Stopping;
        } else if op.kind == "start" && status.phase != RuntimePhase::Running {
            status.phase = RuntimePhase::Starting;
        }
    }
    Ok(status)
}

fn base_status(target: &RuntimeTarget, ownership: Ownership) -> RuntimeStatus {
    RuntimeStatus {
        target_id: target.id.clone(),
        mode: target.mode,
        phase: RuntimePhase::Unknown,
        ownership,
        expected_services: 0,
        ready_services: 0,
        services: Vec::new(),
        pid: None,
        started_at_unix_ms: None,
        observed_at_unix_ms: now_unix_ms(),
        operation: None,
        last_error: None,
        notes: Vec::new(),
    }
}

async fn compose_status(target: &RuntimeTarget, expected: &[String]) -> RuntimeStatus {
    let mut status = base_status(target, Ownership::Docker);
    status.expected_services = expected.len();
    let result = run_bounded(
        "docker",
        compose_args(&target.spec, &["ps", "-a", "--format", "json"]),
        STATUS_DEADLINE,
        DEFAULT_OUTPUT_CAP,
    )
    .await;
    match result {
        Ok(out) if out.success => {
            let (entries, errors) = parse_compose_ps(&out.stdout);
            let (phase, services, ready) = compose_readiness(expected, &entries);
            status.phase = phase;
            status.services = services;
            status.ready_services = ready;
            if out.truncated {
                status
                    .notes
                    .push("ps output exceeded the size limit".to_string());
            }
            if !errors.is_empty() {
                status.phase = RuntimePhase::Unknown;
                status.last_error = Some(format!(
                    "could not parse service status: {}",
                    errors.join("; ")
                ));
            }
        }
        Ok(out) => {
            status.last_error = Some(format!(
                "docker compose ps failed: {}",
                out.stderr_summary()
            ))
        }
        Err(err) => status.last_error = Some(format!("{err:#}")),
    }
    status
}

async fn native_status(state: &LifecycleState, target: &RuntimeTarget) -> RuntimeStatus {
    let TargetSpec::NativeSupervisor {
        operator_key_file,
        status_file,
        ..
    } = &target.spec
    else {
        return base_status(target, Ownership::None);
    };
    let mut status = base_status(target, Ownership::None);
    status.expected_services = crate::zones::VALIDATOR_ZONES_ORDER.len();

    // In-memory instance started by this console (if any).
    let instance = state.native.lock().ok().and_then(|guard| {
        guard
            .as_ref()
            .filter(|i| i.target_id == target.id)
            .map(|i| {
                (
                    i.pid,
                    i.started_at_unix_ms,
                    i.exit.lock().ok().and_then(|e| e.clone()),
                    i.stopping,
                )
            })
    });
    // Durable status published by the supervisor itself.
    let published = supervisor_control::read_status(Path::new(status_file)).ok();

    let alive = match &instance {
        Some((pid, started, exit, stopping)) => {
            status.ownership = Ownership::Console;
            status.pid = *pid;
            status.started_at_unix_ms = Some(*started);
            if let Some(exit) = exit {
                status.phase = RuntimePhase::Exited;
                status.last_error = Some(format!("supervisor exited: {exit}"));
                false
            } else {
                if *stopping {
                    status.phase = RuntimePhase::Stopping;
                }
                true
            }
        }
        None => match &published {
            Some(s) if supervisor_control::is_live(s, now_unix_ms()) => {
                status.ownership = Ownership::Supervisor;
                status.pid = Some(s.pid);
                status.started_at_unix_ms = Some(s.started_at_unix_ms);
                status.notes.push(
                    "Supervisor was not started by this console window; found through its status file".to_string(),
                );
                true
            }
            Some(s) => {
                status.notes.push(format!(
                    "Last supervisor status ({:?}) is no longer current",
                    s.phase
                ));
                false
            }
            None => false,
        },
    };

    if !alive {
        if status.phase == RuntimePhase::Unknown {
            status.phase = RuntimePhase::Stopped;
        }
        return status;
    }
    if let Some(s) = published.as_ref().filter(|s| Some(s.pid) == status.pid) {
        if s.phase == SupervisorPhaseV1::Stopping {
            status.phase = RuntimePhase::Stopping;
        }
    }

    // Readiness: the zones must answer authenticated Health requests.
    let health = crate::zones::quick_zone_health(Path::new(operator_key_file)).await;
    status.ready_services = health.iter().filter(|z| z.ready).count();
    status.services = health
        .into_iter()
        .map(|z| ServiceStatus {
            name: z.zone,
            state: if z.ready {
                "running".into()
            } else {
                "unreachable".into()
            },
            health: None,
            detail: z.detail,
            ready: z.ready,
            expected: true,
        })
        .collect();
    if status.phase == RuntimePhase::Unknown {
        let age = now_unix_ms() - status.started_at_unix_ms.unwrap_or(0);
        status.phase = if status.ready_services == status.expected_services {
            RuntimePhase::Running
        } else if status.ready_services == 0 && age < NATIVE_STARTUP_GRACE_MS {
            RuntimePhase::Starting
        } else {
            RuntimePhase::Partial
        };
    }
    status
}

// ─── Lifecycle actions ──────────────────────────────────────────────────────

fn compose_failure(action: &str, out: &BoundedOutput) -> anyhow::Error {
    anyhow::anyhow!("docker compose {action} failed: {}", out.stderr_summary())
}

pub async fn start(state: &LifecycleState, target_id: &str) -> Result<RuntimeStatus> {
    let target = state.target(target_id)?;
    if let Some(blocker) = target.start_blockers.first() {
        bail!("{blocker}");
    }
    let guard = state.begin(target_id, "start")?;
    let result = match &target.spec {
        TargetSpec::ComposeProject { .. } => {
            match run_bounded(
                "docker",
                compose_args(&target.spec, &["up", "-d"]),
                START_DEADLINE,
                DEFAULT_OUTPUT_CAP,
            )
            .await
            {
                Ok(out) if out.success => Ok(()),
                Ok(out) => Err(compose_failure("up", &out)),
                Err(err) => Err(err),
            }
        }
        TargetSpec::NativeSupervisor { .. } => start_native(state, &target).await,
    };
    drop(guard);
    finish(state, target_id, result).await
}

pub async fn stop(state: &LifecycleState, target_id: &str) -> Result<RuntimeStatus> {
    let target = state.target(target_id)?;
    let guard = state.begin(target_id, "stop")?;
    let result = match &target.spec {
        // `stop` keeps containers, networks and volumes; teardown is separate.
        TargetSpec::ComposeProject { .. } => {
            match run_bounded(
                "docker",
                compose_args(&target.spec, &["stop"]),
                STOP_DEADLINE,
                DEFAULT_OUTPUT_CAP,
            )
            .await
            {
                Ok(out) if out.success => Ok(()),
                Ok(out) => Err(compose_failure("stop", &out)),
                Err(err) => Err(err),
            }
        }
        TargetSpec::NativeSupervisor { .. } => stop_native(state, &target).await,
    };
    drop(guard);
    finish(state, target_id, result).await
}

/// `docker compose down`: removes the project's containers and networks.
/// The caller must echo the project name it was shown.
pub async fn teardown(
    state: &LifecycleState,
    target_id: &str,
    confirm_project: &str,
) -> Result<RuntimeStatus> {
    let target = state.target(target_id)?;
    let TargetSpec::ComposeProject { project, .. } = &target.spec else {
        bail!("teardown applies only to Docker Compose targets");
    };
    if confirm_project != project {
        bail!("teardown confirmation does not match project '{project}'");
    }
    let guard = state.begin(target_id, "teardown")?;
    let result = match run_bounded(
        "docker",
        compose_args(&target.spec, &["down"]),
        STOP_DEADLINE,
        DEFAULT_OUTPUT_CAP,
    )
    .await
    {
        Ok(out) if out.success => Ok(()),
        Ok(out) => Err(compose_failure("down", &out)),
        Err(err) => Err(err),
    };
    drop(guard);
    finish(state, target_id, result).await
}

async fn finish(
    state: &LifecycleState,
    target_id: &str,
    result: Result<()>,
) -> Result<RuntimeStatus> {
    match result {
        Ok(()) => {
            state.set_error(target_id, None);
            status(state, target_id).await
        }
        Err(err) => {
            let message = format!("{err:#}");
            state.set_error(target_id, Some(message.clone()));
            Err(anyhow::anyhow!(message))
        }
    }
}

async fn start_native(state: &LifecycleState, target: &RuntimeTarget) -> Result<()> {
    let TargetSpec::NativeSupervisor {
        binary,
        working_dir,
        operator_key_file,
        status_file,
    } = &target.spec
    else {
        bail!("not a native target");
    };
    {
        let mut guard = state
            .native
            .lock()
            .map_err(|_| anyhow::anyhow!("native runtime lock poisoned"))?;
        if let Some(existing) = guard.as_ref() {
            let exited = existing.exit.lock().ok().is_some_and(|e| e.is_some());
            if !exited {
                if existing.target_id == target.id {
                    return Ok(());
                }
                bail!("another native supervisor started by this console is still running; stop it first");
            }
            // The previous child has exited: clear it and start a new instance.
            *guard = None;
        }
    }
    if let Ok(published) = supervisor_control::read_status(Path::new(status_file)) {
        if supervisor_control::is_live(&published, now_unix_ms()) {
            bail!(
                "a supervisor (PID {}) is already running for this key bundle; stop it before starting another",
                published.pid
            );
        }
    }

    let mut cmd = crate::command::background_command(binary);
    cmd.env(zone_ipc::OPERATOR_KEY_FILE_ENV, operator_key_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = working_dir.as_deref().filter(|d| Path::new(d).is_dir()) {
        cmd.current_dir(dir);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to start '{binary}'"))?;
    let pid = child.id();
    let logs = Arc::new(Mutex::new(LogBuffer::new(MAX_LOG_LINES)));
    for (stream, label) in [
        (
            child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
            "stdout",
        ),
        (
            child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
            "stderr",
        ),
    ] {
        if let Some(stream) = stream {
            let logs = Arc::clone(&logs);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let stamped = format!(
                        "{} [{label}] {}",
                        chrono::Utc::now().format("%H:%M:%S%.3f"),
                        sanitize_log_line(&line)
                    );
                    if let Ok(mut guard) = logs.lock() {
                        guard.push_line(stamped);
                    }
                }
            });
        }
    }
    let exit = Arc::new(Mutex::new(None));
    let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
    {
        let exit = Arc::clone(&exit);
        tokio::spawn(async move {
            let status = tokio::select! {
                status = child.wait() => status,
                _ = kill_rx => {
                    let _ = child.start_kill();
                    child.wait().await
                }
            };
            if let Ok(mut guard) = exit.lock() {
                *guard = Some(match status {
                    Ok(s) => s.to_string(),
                    Err(e) => format!("wait failed: {e}"),
                });
            }
        });
    }
    let mut guard = state
        .native
        .lock()
        .map_err(|_| anyhow::anyhow!("native runtime lock poisoned"))?;
    *guard = Some(NativeInstance {
        target_id: target.id.clone(),
        pid,
        started_at_unix_ms: now_unix_ms(),
        logs,
        exit,
        kill_tx: Some(kill_tx),
        stopping: false,
    });
    Ok(())
}

async fn wait_for_exit(exit: &Arc<Mutex<Option<String>>>, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        if exit.lock().ok().is_some_and(|e| e.is_some()) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_unpublished(status_file: &Path, pid: u32, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let live = supervisor_control::read_status(status_file)
            .ok()
            .is_some_and(|s| s.pid == pid && supervisor_control::is_live(&s, now_unix_ms()));
        if !live {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Graceful drain through the supervisor's stop request, then bounded escalation.
async fn stop_native(state: &LifecycleState, target: &RuntimeTarget) -> Result<()> {
    let TargetSpec::NativeSupervisor { status_file, .. } = &target.spec else {
        bail!("not a native target");
    };
    let status_path = Path::new(status_file);
    let published: Option<SupervisorStatusV1> = supervisor_control::read_status(status_path)
        .ok()
        .filter(|s| supervisor_control::is_live(s, now_unix_ms()));

    let owned = {
        let mut guard = state
            .native
            .lock()
            .map_err(|_| anyhow::anyhow!("native runtime lock poisoned"))?;
        match guard.as_mut().filter(|i| i.target_id == target.id) {
            Some(instance) => {
                instance.stopping = true;
                Some((
                    instance.pid,
                    Arc::clone(&instance.exit),
                    instance.kill_tx.take(),
                ))
            }
            None => None,
        }
    };

    if owned.is_none() && published.is_none() {
        return Ok(()); // Nothing is running for this target.
    }

    // 1. Ask the supervisor to drain its zones and exit.
    let mut graceful = false;
    if let Some(s) = &published {
        supervisor_control::request_stop(status_path, &s.instance_id)
            .context("could not write the supervisor stop request")?;
        graceful = match &owned {
            Some((_, exit, _)) => wait_for_exit(exit, GRACEFUL_STOP).await,
            None => wait_for_unpublished(status_path, s.pid, GRACEFUL_STOP).await,
        };
    }

    // 2. Escalate for a child this console owns.
    if !graceful {
        match owned {
            Some((_, exit, kill_tx)) => {
                if let Some(tx) = kill_tx {
                    let _ = tx.send(());
                }
                if !wait_for_exit(&exit, FORCED_STOP).await {
                    if let Ok(mut guard) = state.native.lock() {
                        if let Some(i) = guard.as_mut() {
                            i.stopping = false;
                        }
                    }
                    bail!("the supervisor did not exit after termination was requested");
                }
            }
            None => bail!(
                "the supervisor did not stop within {}s; it was not started by this console, so it was not force-terminated",
                GRACEFUL_STOP.as_secs()
            ),
        }
    }
    if let Ok(mut guard) = state.native.lock() {
        if guard.as_ref().is_some_and(|i| i.target_id == target.id) {
            *guard = None;
        }
    }
    Ok(())
}

// ─── Logs ───────────────────────────────────────────────────────────────────

fn docker_log_lines(out: &BoundedOutput, tail: usize) -> Vec<String> {
    let mut lines: Vec<String> = out
        .stdout
        .lines()
        .chain(out.stderr.lines())
        .map(sanitize_log_line)
        .collect();
    if lines.len() > tail {
        lines.drain(..lines.len() - tail);
    }
    lines
}

pub async fn logs(state: &LifecycleState, target_id: &str, tail: usize) -> Result<LogSnapshot> {
    let tail = tail.clamp(1, MAX_LOG_LINES);
    let target = state.target(target_id)?;
    match &target.spec {
        TargetSpec::ComposeProject { project, .. } => {
            let tail_arg = tail.to_string();
            let out = run_bounded(
                "docker",
                compose_args(
                    &target.spec,
                    &["logs", "--tail", &tail_arg, "--no-color", "--timestamps"],
                ),
                STATUS_DEADLINE,
                DEFAULT_OUTPUT_CAP,
            )
            .await?;
            if !out.success {
                return Err(compose_failure("logs", &out));
            }
            Ok(LogSnapshot {
                target_id: target.id.clone(),
                source: format!("docker compose logs (project {project})"),
                lines: docker_log_lines(&out, tail),
                truncated: out.truncated,
                observed_at_unix_ms: now_unix_ms(),
                instance_started_at_unix_ms: None,
            })
        }
        TargetSpec::NativeSupervisor { .. } => {
            let guard = state
                .native
                .lock()
                .map_err(|_| anyhow::anyhow!("native runtime lock poisoned"))?;
            match guard.as_ref().filter(|i| i.target_id == target.id) {
                Some(instance) => {
                    let logs = instance
                        .logs
                        .lock()
                        .map_err(|_| anyhow::anyhow!("log buffer lock poisoned"))?;
                    Ok(LogSnapshot {
                        target_id: target.id.clone(),
                        source: format!(
                            "supervisor stdout/stderr (PID {})",
                            instance.pid.map_or("?".into(), |p| p.to_string())
                        ),
                        lines: logs.tail(tail),
                        truncated: logs.dropped() > 0,
                        observed_at_unix_ms: now_unix_ms(),
                        instance_started_at_unix_ms: Some(instance.started_at_unix_ms),
                    })
                }
                None => Ok(LogSnapshot {
                    target_id: target.id.clone(),
                    source: "no supervisor output captured by this console".to_string(),
                    lines: Vec::new(),
                    truncated: false,
                    observed_at_unix_ms: now_unix_ms(),
                    instance_started_at_unix_ms: None,
                }),
            }
        }
    }
}

/// `docker logs` for one discovered R7 validator container.
pub async fn r7_logs(container_name: &str, tail: usize) -> Result<LogSnapshot> {
    let tail = tail.clamp(1, MAX_LOG_LINES);
    let known = crate::runtime::r7_container_names().await?;
    if !known.iter().any(|name| name == container_name) {
        bail!("'{container_name}' is not a discovered R7 validator container");
    }
    let tail_arg = tail.to_string();
    let out = run_bounded(
        "docker",
        ["logs", "--tail", &tail_arg, "--timestamps", container_name],
        STATUS_DEADLINE,
        DEFAULT_OUTPUT_CAP,
    )
    .await?;
    if !out.success {
        bail!("docker logs failed: {}", out.stderr_summary());
    }
    Ok(LogSnapshot {
        target_id: format!("r7:{container_name}"),
        source: format!("docker logs {container_name}"),
        lines: docker_log_lines(&out, tail),
        truncated: out.truncated,
        observed_at_unix_ms: now_unix_ms(),
        instance_started_at_unix_ms: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected() -> Vec<String> {
        [
            "creg-agent-runner",
            "creg-consensusd",
            "creg-gateway",
            "creg-sandboxd",
        ]
        .map(String::from)
        .to_vec()
    }

    #[test]
    fn compose_config_yields_project_services_and_kvm_need() {
        let json = r#"{"name":"chain-registry","services":{
            "creg-sandboxd":{"devices":[{"source":"/dev/kvm","target":"/dev/kvm","permissions":"rwm"}]},
            "creg-gateway":{},"creg-consensusd":{},"creg-agent-runner":{}}}"#;
        let (project, services, kvm) = parse_compose_config(json).unwrap();
        assert_eq!(project, "chain-registry");
        assert_eq!(services, expected());
        assert!(kvm);
        assert!(parse_compose_config(r#"{"services":{}}"#).is_err());
    }

    #[test]
    fn ps_parser_accepts_arrays_and_lines_and_reports_bad_records() {
        let lines = "{\"Service\":\"creg-gateway\",\"State\":\"running\",\"Health\":\"\",\"Status\":\"Up 1 minute\"}\nnot json\n{\"Name\":\"orphan\"}";
        let (entries, errors) = parse_compose_ps(lines);
        assert_eq!(entries.len(), 1);
        assert_eq!(errors.len(), 2, "{errors:?}");
        let array =
            r#"[{"Service":"creg-gateway","State":"Running","Health":"healthy","Status":"Up"}]"#;
        let (entries, errors) = parse_compose_ps(array);
        assert!(errors.is_empty());
        assert_eq!(entries[0].state, "running");
        assert_eq!(entries[0].health, "healthy");
    }

    fn ps(service: &str, state: &str, health: &str) -> PsEntry {
        PsEntry {
            service: service.into(),
            state: state.into(),
            health: health.into(),
            status: String::new(),
        }
    }

    #[test]
    fn one_running_service_is_partial_not_running() {
        let (phase, services, ready) =
            compose_readiness(&expected(), &[ps("creg-gateway", "running", "")]);
        assert_eq!(phase, RuntimePhase::Partial);
        assert_eq!(ready, 1);
        assert_eq!(services.iter().filter(|s| s.state == "missing").count(), 3);
    }

    #[test]
    fn readiness_requires_every_expected_service_healthy() {
        let all: Vec<PsEntry> = expected()
            .iter()
            .map(|s| ps(s, "running", "healthy"))
            .collect();
        assert_eq!(
            compose_readiness(&expected(), &all).0,
            RuntimePhase::Running
        );

        let mut unhealthy = all.clone();
        unhealthy[1].health = "unhealthy".into();
        assert_eq!(
            compose_readiness(&expected(), &unhealthy).0,
            RuntimePhase::Partial
        );

        let starting: Vec<PsEntry> = expected()
            .iter()
            .map(|s| ps(s, "running", "starting"))
            .collect();
        assert_eq!(
            compose_readiness(&expected(), &starting).0,
            RuntimePhase::Starting
        );

        let stopped: Vec<PsEntry> = expected().iter().map(|s| ps(s, "exited", "")).collect();
        assert_eq!(
            compose_readiness(&expected(), &stopped).0,
            RuntimePhase::Stopped
        );
        assert_eq!(compose_readiness(&expected(), &[]).0, RuntimePhase::Stopped);

        let mut extra = all.clone();
        extra.push(ps("debug-shell", "running", ""));
        let (phase, services, _) = compose_readiness(&expected(), &extra);
        assert_eq!(phase, RuntimePhase::Running);
        assert!(services
            .iter()
            .any(|s| s.name == "debug-shell" && !s.expected));
    }

    #[test]
    fn compose_args_pin_context_project_and_file() {
        let spec = TargetSpec::ComposeProject {
            compose_file: "C:\\repo\\chain-registry\\docker-compose.validator-v2.yml".into(),
            project: "chain-registry".into(),
            docker_context: "desktop-linux".into(),
            services: expected(),
        };
        assert_eq!(
            compose_args(&spec, &["stop"]),
            vec![
                "--context",
                "desktop-linux",
                "compose",
                "-p",
                "chain-registry",
                "-f",
                "C:\\repo\\chain-registry\\docker-compose.validator-v2.yml",
                "stop"
            ]
        );
    }

    fn registered(state: &LifecycleState, id: &str) {
        state.register(RuntimeTarget {
            id: id.into(),
            mode: RuntimeMode::DockerCompose,
            label: id.into(),
            spec: TargetSpec::ComposeProject {
                compose_file: "x.yml".into(),
                project: "p".into(),
                docker_context: "c".into(),
                services: expected(),
            },
            start_blockers: Vec::new(),
            resolved_at_unix_ms: 0,
        });
    }

    #[test]
    fn mutations_are_serialized_per_target() {
        let state = LifecycleState::default();
        registered(&state, "compose:a");
        registered(&state, "compose:b");
        let first = state.begin("compose:a", "start").expect("first op");
        assert!(
            state.begin("compose:a", "stop").is_err(),
            "second op on same target"
        );
        let other = state
            .begin("compose:b", "stop")
            .expect("other target is independent");
        assert_eq!(state.operation("compose:a").unwrap().kind, "start");
        drop(first);
        assert!(state.operation("compose:a").is_none());
        assert!(state.begin("compose:a", "stop").is_ok());
        drop(other);
    }

    #[tokio::test]
    async fn unknown_or_changed_targets_are_refused() {
        let state = LifecycleState::default();
        assert!(status(&state, "compose:never-resolved").await.is_err());
        registered(&state, "compose:a");
        let err = teardown(&state, "compose:a", "other-project")
            .await
            .expect_err("confirmation must match");
        assert!(err.to_string().contains("does not match"));
        assert!(state.operation("compose:a").is_none());
    }

    #[test]
    fn native_target_requires_the_supervisor_binary() {
        let dir = tempfile::tempdir().unwrap();
        let exe = if cfg!(windows) { ".exe" } else { "" };
        let consensusd = dir.path().join(format!("creg-consensusd{exe}"));
        std::fs::write(&consensusd, b"").unwrap();
        let key = dir.path().join("operator-ipc-keys.json");
        let err = resolve_native(
            Some(consensusd.to_str().unwrap()),
            Some(key.to_str().unwrap()),
            None,
        )
        .expect_err("consensusd is not a supervisor");
        assert!(err.to_string().contains("creg-node-supervisor"));

        let supervisor = dir.path().join(format!("creg-node-supervisor{exe}"));
        std::fs::write(&supervisor, b"").unwrap();
        let a = resolve_native(
            Some(supervisor.to_str().unwrap()),
            Some(key.to_str().unwrap()),
            None,
        )
        .unwrap();
        let b = resolve_native(
            Some(supervisor.to_str().unwrap()),
            Some(key.to_str().unwrap()),
            None,
        )
        .unwrap();
        assert_eq!(a.id, b.id, "resolution is deterministic");
        let other_key = dir.path().join("other").join("operator-ipc-keys.json");
        let c = resolve_native(
            Some(supervisor.to_str().unwrap()),
            Some(other_key.to_str().unwrap()),
            None,
        )
        .unwrap();
        assert_ne!(a.id, c.id, "a different key bundle is a different target");
    }

    #[test]
    fn log_lines_are_sanitized_and_redacted() {
        assert_eq!(
            sanitize_log_line("ok \u{1b}[31mred\u{1b}[0m \u{202e}evil"),
            "ok [31mred[0m evil"
        );
        assert_eq!(
            sanitize_log_line("CREG_GATEWAY_ADMIN_TOKEN=abc123 next=1"),
            "CREG_GATEWAY_ADMIN_TOKEN=[REDACTED] next=1"
        );
        assert_eq!(
            sanitize_log_line(r#"{"api_key": "sk-live-1", "model":"x"}"#),
            r#"{"api_key": "[REDACTED]", "model":"x"}"#
        );
        assert_eq!(sanitize_log_line("height: 23 tip=24"), "height: 23 tip=24");
    }

    #[test]
    fn log_buffer_evicts_oldest_beyond_capacity() {
        let mut buf = LogBuffer::new(3);
        for line in ["a", "b", "c", "d"] {
            buf.push_line(line);
        }
        assert_eq!(buf.tail(10), vec!["b", "c", "d"]);
        assert_eq!(buf.tail(2), vec!["c", "d"]);
        assert_eq!(buf.dropped(), 1);
    }
}
