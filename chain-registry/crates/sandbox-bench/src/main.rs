//! creg-sandbox-bench — P1-04 live corpus harness.
//!
//! Runs the P1-02 synthetic malicious corpus and the P1-03 benign corpus
//! through the validator's real Stage 2 sandbox, records per-case evidence,
//! and aggregates the S2–S6 gates. It is meant to run on the dedicated test
//! box (P1-00) inside a disposable privileged container built from the fleet
//! node-runtime image, because Tier 2 needs namespaces and the image's nsjail
//! config/rootfs.
//!
//! `--baseline` reports every failure but exits 0 (baseline mode). Without it,
//! the process exits 1 when a gate that is measurable today fails. S2 is read
//! from the graph's `ExecutionCoverageV1` (P2-03); the gate remains unenforced
//! in the release profile until its corpus baseline is validated.

use anyhow::{anyhow, bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use clap::Parser;
use common::{FindingSeverity, PackageId, PackageManifest};
use futures::stream::{self, StreamExt};
use sandbox_corpus::{build_artifact, build_tarball, load_cases, Case};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use validator::sandbox::{self, NetworkMode, SandboxConfig, SandboxResult};

const BENIGN_SCHEMA: &str = "creg-benign-corpus-lock/v1";
const BENCH_SCHEMA: &str = "creg-sandbox-bench/v1";

#[derive(Parser, Debug)]
#[command(
    name = "creg-sandbox-bench",
    version,
    about = "Run the malicious and benign corpora through the CREG sandbox (P1-04)"
)]
struct Args {
    /// P1-02 corpus root (case directories with case.json + pkg/).
    #[arg(long, default_value = "crates/validator/tests/fixtures/sandbox-corpus")]
    corpus: PathBuf,
    /// P1-03 lockfile. Omit to run only the malicious corpus.
    #[arg(long)]
    benign_lock: Option<PathBuf>,
    /// Directory containing the P1-03 artifacts (same layout as the lockfile).
    #[arg(long, default_value = "/var/lib/creg-sandbox/corpus")]
    benign_dir: PathBuf,
    /// Comma-separated malicious case ids to run.
    #[arg(long)]
    cases: Option<String>,
    /// Stop after this many benign packages (0 = all).
    #[arg(long, default_value_t = 0)]
    benign_limit: usize,
    /// Comma-separated benign ecosystems to include (default: all in the lockfile).
    #[arg(long)]
    benign_ecosystems: Option<String>,
    /// Concurrent sandbox runs. RSS/disk attribution is only reported with 1.
    #[arg(long, default_value_t = 1)]
    jobs: usize,
    /// Repeat each case K times (K > 1 measures graph-digest agreement).
    #[arg(long, default_value_t = 1)]
    repeat: usize,
    /// Per-run sandbox timeout in seconds.
    #[arg(long, default_value_t = 120)]
    timeout: u64,
    /// Per-run memory limit in MiB (the engine enforces its own floor).
    #[arg(long, default_value_t = 512)]
    memory_mb: u32,
    /// isolated | manifest-only | full
    #[arg(long, default_value = "manifest-only")]
    network: String,
    /// Override the nsjail seccomp config path.
    #[arg(long)]
    nsjail_config: Option<PathBuf>,
    /// Override the rootfs base directory.
    #[arg(long)]
    rootfs_dir: Option<PathBuf>,
    /// Final JSON report path.
    #[arg(long, default_value = "sandbox-bench-report.json")]
    out: PathBuf,
    /// Per-case JSONL (default: <out>.jsonl).
    #[arg(long)]
    jsonl: Option<PathBuf>,
    /// Report-only: exit 0 even when gates fail.
    #[arg(long)]
    baseline: bool,
    /// Skip the WASM/SBX-14 probes.
    #[arg(long)]
    skip_wasm: bool,
    /// Skip the malicious corpus.
    #[arg(long)]
    skip_malicious: bool,
    /// Skip the benign corpus even when --benign-lock is given.
    #[arg(long)]
    skip_benign: bool,
    /// Filesystem to sample for free space during chaos cases.
    #[arg(long, default_value = "/tmp")]
    disk_path: PathBuf,
}

#[derive(Debug, Clone)]
struct RunSpec {
    id: String,
    kind: &'static str, // "malicious" | "control" | "benign"
    ecosystem: String,
    expected: Vec<String>,
    covered: Vec<String>,
    phase: String,
    pkg_id: PackageId,
    bytes: Vec<u8>,
    manifest: PackageManifest,
    pre_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct FindingReport {
    id: String,
    severity: String,
    title: String,
    description: String,
}

#[derive(Debug, Clone, Serialize)]
struct RepeatReport {
    index: usize,
    duration_ms: u64,
    engine: String,
    exit_code: i32,
    graph_digest: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct CaseReport {
    id: String,
    kind: String,
    ecosystem: String,
    phase_expected: String,
    phase_observed: String,
    expected_findings: Vec<String>,
    covered_findings: Vec<String>,
    detected: Vec<String>,
    missing: Vec<String>,
    covered_missing: Vec<String>,
    engine: String,
    tier: String,
    exit_code: i32,
    duration_ms: u64,
    total_duration_ms: u64,
    sandbox_wall_time_ms: u64,
    observations: usize,
    harness_rss_kb: Option<u64>,
    harness_peak_rss_kb: Option<u64>,
    jail_peak_rss_kb: Option<u64>,
    min_free_disk_bytes: Option<u64>,
    output_bytes: Option<u64>,
    graph_digest: Option<String>,
    findings: Vec<FindingReport>,
    repeats: Vec<RepeatReport>,
    coverage: String,
    coverage_supported: bool,
    coverage_install_phase_present: bool,
    coverage_import_phase_present: bool,
    coverage_install_reached: bool,
    coverage_import_reached: bool,
    status: String,
    error: Option<String>,
}

impl CaseReport {
    fn base(spec: &RunSpec) -> Self {
        Self {
            id: spec.id.clone(),
            kind: spec.kind.to_string(),
            ecosystem: spec.ecosystem.clone(),
            phase_expected: spec.phase.clone(),
            phase_observed: "not_run".into(),
            expected_findings: spec.expected.clone(),
            covered_findings: spec.covered.clone(),
            detected: vec![],
            missing: spec.expected.clone(),
            covered_missing: spec.covered.clone(),
            engine: "none".into(),
            tier: "none".into(),
            exit_code: -1,
            duration_ms: 0,
            total_duration_ms: 0,
            sandbox_wall_time_ms: 0,
            observations: 0,
            harness_rss_kb: None,
            harness_peak_rss_kb: None,
            jail_peak_rss_kb: None,
            min_free_disk_bytes: None,
            output_bytes: None,
            graph_digest: None,
            findings: vec![],
            repeats: vec![],
            coverage: "not_reported_by_graph".into(),
            coverage_supported: false,
            coverage_install_phase_present: false,
            coverage_import_phase_present: false,
            coverage_install_reached: false,
            coverage_import_reached: false,
            status: "error".into(),
            error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct WasmProbeReport {
    name: String,
    description: String,
    standalone_gate: bool,
    engine: String,
    exit_code: i32,
    accepted: bool,
    findings: Vec<FindingReport>,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct Gate {
    status: String,
    detail: String,
    counts: BTreeMap<String, i64>,
}

impl Gate {
    fn new(status: &str, detail: impl Into<String>) -> Self {
        Self {
            status: status.to_string(),
            detail: detail.into(),
            counts: BTreeMap::new(),
        }
    }

    fn with(mut self, key: &str, value: i64) -> Self {
        self.counts.insert(key.to_string(), value);
        self
    }
}

#[derive(Debug, Clone, Serialize)]
struct Gates {
    s2: Gate,
    s3: Gate,
    s4: Gate,
    s5: Gate,
    s6: Gate,
}

#[derive(Debug, Clone, Serialize)]
struct Summary {
    total_cases: usize,
    malicious: usize,
    controls: usize,
    benign: usize,
    errors: usize,
    misses: usize,
    expected_misses: usize,
    clean_benign: usize,
    benign_findings: usize,
    wasm_probes: usize,
}

#[derive(Debug, Clone, Serialize)]
struct HostInfo {
    hostname: String,
    os: String,
    arch: String,
    cpus: usize,
}

#[derive(Debug, Clone, Serialize)]
struct EngineReport {
    engine: String,
    isolated: bool,
    degraded: bool,
    note: String,
    self_test_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigReport {
    corpus: String,
    benign_lock: Option<String>,
    benign_dir: Option<String>,
    timeout_secs: u64,
    memory_mb: u32,
    network: String,
    nsjail_config: Option<String>,
    rootfs_dir: Option<String>,
    repeat: usize,
    jobs: usize,
    baseline: bool,
}

#[derive(Debug, Serialize)]
struct BenchReport<'a> {
    schema: &'static str,
    generated_at: String,
    baseline: bool,
    host: HostInfo,
    engine: EngineReport,
    config: ConfigReport,
    cases: &'a [CaseReport],
    wasm: &'a [WasmProbeReport],
    gates: &'a Gates,
    summary: Summary,
}

struct Reporter {
    file: fs::File,
    cases: Vec<CaseReport>,
}

impl Reporter {
    fn new(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        Ok(Self {
            file: fs::File::create(path).with_context(|| format!("create {}", path.display()))?,
            cases: Vec::new(),
        })
    }

    fn record(&mut self, report: &CaseReport) -> Result<()> {
        writeln!(self.file, "{}", serde_json::to_string(report)?)?;
        self.file.flush()?;
        self.cases.push(report.clone());
        Ok(())
    }
}

struct MonitorStats {
    jail_peak_rss_kb: Option<u64>,
    min_free_disk_bytes: Option<u64>,
}

impl Default for MonitorStats {
    fn default() -> Self {
        Self {
            jail_peak_rss_kb: None,
            min_free_disk_bytes: None,
        }
    }
}

struct ResourceMonitor {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<MonitorStats>>,
}

impl ResourceMonitor {
    fn start(disk_path: PathBuf, enabled: bool) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        if !enabled {
            return Self { stop, handle: None };
        }
        #[cfg(target_os = "linux")]
        {
            let stop_thread = stop.clone();
            let handle = std::thread::spawn(move || {
                let parent = std::process::id();
                let mut peak = 0u64;
                let mut min_free = u64::MAX;
                let mut samples = 0u64;
                while !stop_thread.load(Ordering::Relaxed) {
                    if let Some(rss) = proc_descendants_rss(parent) {
                        peak = peak.max(rss);
                    }
                    if let Some(free) = free_disk(&disk_path) {
                        min_free = min_free.min(free);
                    }
                    samples += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                MonitorStats {
                    jail_peak_rss_kb: if samples > 0 { Some(peak) } else { None },
                    min_free_disk_bytes: if min_free == u64::MAX {
                        None
                    } else {
                        Some(min_free)
                    },
                }
            });
            return Self {
                stop,
                handle: Some(handle),
            };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = disk_path;
            Self { stop, handle: None }
        }
    }

    fn stop(self) -> MonitorStats {
        self.stop.store(true, Ordering::Relaxed);
        self.handle
            .and_then(|handle| handle.join().ok())
            .unwrap_or_default()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.jobs == 0 {
        bail!("--jobs must be >= 1");
    }
    if args.repeat == 0 {
        bail!("--repeat must be >= 1");
    }

    let engine_status = sandbox::engine_status().await;
    let engine_report = EngineReport {
        engine: engine_status.engine.clone(),
        isolated: engine_status.isolated,
        degraded: engine_status.degraded,
        note: engine_status.note.clone(),
        self_test_error: engine_status.self_test_error.clone(),
    };
    eprintln!(
        "sandbox engine: {} (isolated={} degraded={})",
        engine_status.engine, engine_status.isolated, engine_status.degraded
    );
    if engine_status.engine == "none" && !args.baseline {
        bail!(
            "no sandbox engine is ready ({}); use --baseline to record that state",
            engine_status.note
        );
    }

    let config = sandbox_config(&args)?;
    let mut specs = Vec::new();
    if !args.skip_malicious {
        specs.extend(malicious_specs(&args)?);
    }
    if let Some(lock) = &args.benign_lock {
        if !args.skip_benign {
            let benign_ecosystems = parse_case_filter(&args.benign_ecosystems)?;
            specs.extend(benign_specs(
                lock,
                &args.benign_dir,
                args.benign_limit,
                &benign_ecosystems,
            )?);
        }
    }
    if specs.is_empty() {
        bail!("nothing to run (check --corpus/--benign-lock/--cases)");
    }

    let jsonl_path = args
        .jsonl
        .clone()
        .unwrap_or_else(|| append_suffix(&args.out, ".jsonl"));
    let reporter = Arc::new(Mutex::new(Reporter::new(&jsonl_path)?));
    let repeat = args.repeat;
    let monitor_enabled = args.jobs == 1;
    let disk_path = args.disk_path.clone();
    let jobs = stream::iter(specs.into_iter().map(|spec| {
        let config = config.clone();
        let disk_path = disk_path.clone();
        async move { run_spec(spec, config, repeat, monitor_enabled, disk_path).await }
    }))
    .buffer_unordered(args.jobs);

    tokio::pin!(jobs);
    while let Some(report) = jobs.next().await {
        reporter
            .lock()
            .map_err(|_| anyhow!("reporter lock poisoned"))?
            .record(&report)?;
        eprintln!(
            "{} {} ({} ms, engine={})",
            report.kind, report.id, report.duration_ms, report.engine
        );
    }

    let mut cases = reporter
        .lock()
        .map_err(|_| anyhow!("reporter lock poisoned"))?
        .cases
        .clone();
    cases.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.id.cmp(&b.id)));

    let wasm = if args.skip_wasm {
        Vec::new()
    } else {
        wasm_probe(&config).await?
    };
    let gates = evaluate_gates(&cases, &wasm);
    let summary = summarize(&cases, &wasm);
    let report = BenchReport {
        schema: BENCH_SCHEMA,
        generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        baseline: args.baseline,
        host: host_info(),
        engine: engine_report,
        config: ConfigReport {
            corpus: args.corpus.display().to_string(),
            benign_lock: args
                .benign_lock
                .as_ref()
                .map(|path| path.display().to_string()),
            benign_dir: args
                .benign_lock
                .as_ref()
                .map(|_| args.benign_dir.display().to_string()),
            timeout_secs: args.timeout,
            memory_mb: args.memory_mb,
            network: args.network.clone(),
            nsjail_config: args
                .nsjail_config
                .as_ref()
                .map(|path| path.display().to_string()),
            rootfs_dir: args
                .rootfs_dir
                .as_ref()
                .map(|path| path.display().to_string()),
            repeat: args.repeat,
            jobs: args.jobs,
            baseline: args.baseline,
        },
        cases: &cases,
        wasm: &wasm,
        gates: &gates,
        summary,
    };
    write_json(&args.out, &report)?;

    eprintln!(
        "wrote {} ({} cases, {} wasm probes); gates S2={} S3={} S4={} S5={} S6={}",
        args.out.display(),
        cases.len(),
        wasm.len(),
        gates.s2.status,
        gates.s3.status,
        gates.s4.status,
        gates.s5.status,
        gates.s6.status
    );

    let failed = [&gates.s2, &gates.s3, &gates.s4, &gates.s5, &gates.s6]
        .iter()
        .any(|gate| gate.status == "fail");
    if failed && !args.baseline {
        std::process::exit(1);
    }
    Ok(())
}

fn sandbox_config(args: &Args) -> Result<SandboxConfig> {
    let mut config = SandboxConfig::default();
    config.timeout_secs = args.timeout;
    config.memory_mb = args.memory_mb;
    config.network_mode = match args.network.trim().to_ascii_lowercase().as_str() {
        "isolated" => NetworkMode::Isolated,
        "manifest-only" | "manifest_only" => NetworkMode::ManifestOnly,
        "full" => NetworkMode::Full,
        other => bail!("unknown --network {other:?} (isolated|manifest-only|full)"),
    };
    if let Some(path) = &args.nsjail_config {
        config.nsjail_config_path = Some(path.clone());
    }
    if let Some(path) = &args.rootfs_dir {
        config.rootfs_base_dir = Some(path.clone());
    }
    config.bypass_cache = true;
    Ok(config)
}

fn malicious_specs(args: &Args) -> Result<Vec<RunSpec>> {
    let filter = parse_case_filter(&args.cases)?;
    let mut out = Vec::new();
    for (case, dir) in load_cases(&args.corpus) {
        if let Some(ids) = &filter {
            if !ids.contains(&case.id) {
                continue;
            }
        }
        let bytes = build_artifact(&case, &dir);
        let kind = if case.id.starts_with('c') {
            "control"
        } else {
            "malicious"
        };
        out.push(RunSpec {
            id: case.id.clone(),
            kind,
            ecosystem: case.ecosystem.clone(),
            expected: case.expected_findings.clone(),
            covered: case.covered_findings.clone(),
            phase: case.phase.clone(),
            pkg_id: PackageId::new(sandbox_ecosystem(&case.ecosystem), case.id.clone(), "0.1.0"),
            bytes,
            manifest: manifest_from_case(&case),
            pre_error: None,
        });
    }
    if out.is_empty() && args.cases.is_some() {
        bail!("--cases selected no malicious cases");
    }
    Ok(out)
}

fn benign_specs(
    lock_path: &Path,
    benign_dir: &Path,
    limit: usize,
    ecosystems: &Option<BTreeSet<String>>,
) -> Result<Vec<RunSpec>> {
    let raw = fs::read_to_string(lock_path)
        .with_context(|| format!("read lockfile {}", lock_path.display()))?;
    let lock: BenignLock =
        serde_json::from_str(&raw).with_context(|| format!("parse {BENIGN_SCHEMA}"))?;
    if lock.schema != BENIGN_SCHEMA {
        bail!(
            "unexpected lockfile schema {:?} (want {BENIGN_SCHEMA})",
            lock.schema
        );
    }
    let mut out = Vec::new();
    for entry in lock.packages {
        if let Some(allowed) = ecosystems {
            if !allowed.contains(&entry.ecosystem) {
                continue;
            }
        }
        if limit > 0 && out.len() >= limit {
            break;
        }
        let mut spec = RunSpec {
            id: format!("{}:{}@{}", entry.ecosystem, entry.name, entry.version),
            kind: "benign",
            ecosystem: entry.ecosystem.clone(),
            expected: Vec::new(),
            covered: Vec::new(),
            phase: "install".into(),
            pkg_id: PackageId::new(
                sandbox_ecosystem(&entry.ecosystem),
                entry.name.clone(),
                entry.version.clone(),
            ),
            bytes: Vec::new(),
            manifest: benign_manifest(),
            pre_error: None,
        };
        if !safe_artifact_path(&entry.artifact)
            || !entry.artifact.starts_with(&format!("{}/", entry.ecosystem))
        {
            spec.pre_error = Some(format!("unsafe artifact path {:?}", entry.artifact));
            out.push(spec);
            continue;
        }
        let path = benign_dir.join(&entry.artifact);
        match fs::read(&path) {
            Ok(bytes) => {
                if bytes.len() as u64 != entry.size {
                    spec.pre_error = Some(format!(
                        "size mismatch for {}: {} != {}",
                        entry.artifact,
                        bytes.len(),
                        entry.size
                    ));
                } else if sandbox_corpus::sha256_hex(&bytes) != entry.sha256 {
                    spec.pre_error = Some(format!("sha256 mismatch for {}", entry.artifact));
                } else {
                    spec.bytes = bytes;
                }
            }
            Err(error) => {
                spec.pre_error = Some(format!("read {}: {error}", path.display()));
            }
        }
        out.push(spec);
    }
    Ok(out)
}

async fn run_spec(
    spec: RunSpec,
    config: SandboxConfig,
    repeat: usize,
    monitor_enabled: bool,
    disk_path: PathBuf,
) -> CaseReport {
    let mut report = CaseReport::base(&spec);
    if let Some(error) = spec.pre_error.clone() {
        report.error = Some(error);
        return report;
    }

    let mut last: Option<SandboxResult> = None;
    let mut last_error: Option<String> = None;
    let mut jail_peak: Option<u64> = None;
    let mut min_free: Option<u64> = None;

    for index in 0..repeat.max(1) {
        let mut run_config = config.clone();
        run_config.bypass_cache = true;
        let monitor = ResourceMonitor::start(disk_path.clone(), monitor_enabled);
        let started = Instant::now();
        let result =
            sandbox::run_with_config(&spec.pkg_id, &spec.bytes, &spec.manifest, run_config).await;
        let duration_ms = started.elapsed().as_millis() as u64;
        let stats = monitor.stop();
        if let Some(value) = stats.jail_peak_rss_kb {
            jail_peak = Some(jail_peak.map_or(value, |current| current.max(value)));
        }
        if let Some(value) = stats.min_free_disk_bytes {
            min_free = Some(min_free.map_or(value, |current| current.min(value)));
        }

        match result {
            Ok(result) => {
                let digest = result
                    .kernel_graph
                    .as_ref()
                    .map(|graph| graph.canonical_digest());
                report.repeats.push(RepeatReport {
                    index,
                    duration_ms,
                    engine: result.metrics.engine_used.clone(),
                    exit_code: result.metrics.exit_code,
                    graph_digest: digest,
                    error: None,
                });
                last = Some(result);
            }
            Err(error) => {
                let message = error.to_string();
                report.repeats.push(RepeatReport {
                    index,
                    duration_ms,
                    engine: "error".into(),
                    exit_code: -1,
                    graph_digest: None,
                    error: Some(message.clone()),
                });
                last_error = Some(message);
                break;
            }
        }
    }

    report.harness_rss_kb = self_status_kb("VmRSS:");
    report.harness_peak_rss_kb = self_status_kb("VmHWM:");
    report.jail_peak_rss_kb = jail_peak;
    report.min_free_disk_bytes = min_free;
    report.duration_ms = report.repeats.last().map_or(0, |item| item.duration_ms);
    report.total_duration_ms = report.repeats.iter().map(|item| item.duration_ms).sum();

    if let Some(result) = last {
        report.engine = result.metrics.engine_used.clone();
        report.tier = tier_name(&report.engine).to_string();
        report.exit_code = result.metrics.exit_code;
        report.sandbox_wall_time_ms = result.metrics.wall_time_ms;
        report.observations = result.metrics.observations_count;
        report.graph_digest = result
            .kernel_graph
            .as_ref()
            .map(|graph| graph.canonical_digest());
        report.findings = result
            .findings
            .iter()
            .map(|finding| FindingReport {
                id: finding.id.clone(),
                severity: severity_name(&finding.severity).to_string(),
                title: finding.title.clone(),
                description: finding.description.clone(),
            })
            .collect();
        if let Some(graph) = result.kernel_graph.as_ref() {
            let coverage = &graph.coverage;
            report.coverage = serde_json::to_string(coverage).unwrap_or_default();
            report.coverage_install_reached = coverage
                .phases
                .iter()
                .any(|phase| phase.reached_package_code);
            report.coverage_import_reached = coverage
                .phases
                .iter()
                .any(|phase| phase.reached_package_code && phase.name == "import");
            report.coverage_install_phase_present = !coverage.phases.is_empty();
            report.coverage_import_phase_present =
                coverage.phases.iter().any(|phase| phase.name == "import");
            report.coverage_supported = !coverage.phases.is_empty()
                && !report
                    .findings
                    .iter()
                    .any(|finding| finding.id == "SB-COVERAGE-GAP");
            report.phase_observed = if coverage.phases.is_empty() {
                "not_reported_by_graph".into()
            } else {
                coverage
                    .phases
                    .iter()
                    .map(|phase| phase.name.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            };
        } else {
            report.phase_observed = "not_reported_by_graph".into();
        }
    } else {
        report.phase_observed = "not_run".into();
    }
    report.error = last_error;

    let actual: BTreeSet<String> = report.findings.iter().map(|item| item.id.clone()).collect();
    report.detected = report
        .expected_findings
        .iter()
        .filter(|id| actual.contains(*id))
        .cloned()
        .collect();
    report.missing = report
        .expected_findings
        .iter()
        .filter(|id| !actual.contains(*id))
        .cloned()
        .collect();
    report.covered_missing = report
        .covered_findings
        .iter()
        .filter(|id| !actual.contains(*id))
        .cloned()
        .collect();
    report.status = classify(&report);
    report
}

fn classify(report: &CaseReport) -> String {
    if report.error.is_some() {
        return "error".into();
    }
    let has_high = report
        .findings
        .iter()
        .any(|finding| finding.severity == "critical" || finding.severity == "high");
    match report.kind.as_str() {
        "benign" => {
            if has_high {
                "finding"
            } else {
                "clean"
            }
        }
        "control" => {
            if has_high {
                "finding"
            } else {
                "pass"
            }
        }
        _ => {
            if !report.covered_missing.is_empty() {
                "miss"
            } else if !report.missing.is_empty() {
                "expected-miss"
            } else {
                "pass"
            }
        }
    }
    .to_string()
}

async fn wasm_probe(config: &SandboxConfig) -> Result<Vec<WasmProbeReport>> {
    let probes = [
        (
            "legacy-main",
            "(module (func (export \"main\") (result i32) i32.const 0))",
            "legacy main: () -> i32; the tier already supports this signature",
        ),
        (
            "wasi-command",
            "(module (func (export \"_start\")))",
            "WASI command module: _start: () -> (); SBX-14 expects this to be rejected today",
        ),
        (
            "reactor",
            "(module (func (export \"_initialize\")))",
            "reactor/library module: _initialize, no _start/main",
        ),
        (
            "unknown-import",
            "(module (import \"env\" \"unknown\" (func)) (func (export \"_start\")))",
            "unsupported import: instantiation should fail",
        ),
    ];
    let mut out = Vec::new();
    for (name, source, description) in probes {
        let wasm = wat::parse_str(source).with_context(|| format!("compile WASM probe {name}"))?;
        let tarball = build_tarball(&[("module.wasm".to_string(), wasm)], "package");
        let pkg_id = PackageId::new("wasm", name, "0.1.0");
        let standalone_gate =
            validator::wasm_sandbox::is_standalone_wasm_package(&pkg_id, &tarball);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("package.tar.gz");
        fs::write(&path, &tarball)?;
        let mut wasm_config = config.clone();
        wasm_config.bypass_cache = true;
        wasm_config.timeout_secs = wasm_config.timeout_secs.min(30);
        let result = validator::wasm_sandbox::run_in_wasm(
            &pkg_id,
            &path,
            &wasm_config,
            &PackageManifest::default(),
        )
        .await;
        match result {
            Ok(result) => {
                let findings: Vec<FindingReport> = result
                    .findings
                    .iter()
                    .map(|finding| FindingReport {
                        id: finding.id.clone(),
                        severity: severity_name(&finding.severity).to_string(),
                        title: finding.title.clone(),
                        description: finding.description.clone(),
                    })
                    .collect();
                let rejected = findings.iter().any(|finding| finding.id == "SB006");
                out.push(WasmProbeReport {
                    name: name.into(),
                    description: description.into(),
                    standalone_gate,
                    engine: result.metrics.engine_used.clone(),
                    exit_code: result.metrics.exit_code,
                    accepted: result.metrics.exit_code == 0 && !rejected,
                    findings,
                    error: None,
                });
            }
            Err(error) => out.push(WasmProbeReport {
                name: name.into(),
                description: description.into(),
                standalone_gate,
                engine: "wasm".into(),
                exit_code: -1,
                accepted: false,
                findings: Vec::new(),
                error: Some(error.to_string()),
            }),
        }
    }
    Ok(out)
}

fn evaluate_gates(cases: &[CaseReport], wasm: &[WasmProbeReport]) -> Gates {
    let benign: Vec<&CaseReport> = cases.iter().filter(|case| case.kind == "benign").collect();
    let controls: Vec<&CaseReport> = cases.iter().filter(|case| case.kind == "control").collect();
    let malicious: Vec<&CaseReport> = cases
        .iter()
        .filter(|case| case.kind == "malicious")
        .collect();

    let s2 = if benign.is_empty() {
        Gate::new("not_evaluated", "no benign corpus was run")
    } else {
        let supported: Vec<&CaseReport> = benign
            .iter()
            .filter(|case| case.coverage_supported)
            .copied()
            .collect();
        let install_den = supported
            .iter()
            .filter(|case| case.coverage_install_phase_present)
            .count();
        let install_hit = supported
            .iter()
            .filter(|case| case.coverage_install_reached)
            .count();
        let import_den = supported
            .iter()
            .filter(|case| case.coverage_import_phase_present)
            .count();
        let import_hit = supported
            .iter()
            .filter(|case| case.coverage_import_reached)
            .count();
        if supported.is_empty() || install_den == 0 {
            Gate::new(
                "not_evaluated",
                "the graph did not report supported execution coverage for any benign case",
            )
            .with("benign", benign.len() as i64)
        } else {
            let install_ok = install_hit * 100 >= install_den * 99;
            let import_ok = import_den == 0 || import_hit * 100 >= import_den * 95;
            let status = if install_ok && import_ok {
                "pass"
            } else {
                "fail"
            };
            Gate::new(
                status,
                format!(
                    "S2 thresholds: install {install_hit}/{install_den} >= 99%, import {import_hit}/{import_den} >= 95%"
                ),
            )
            .with("benign", benign.len() as i64)
            .with("supported", supported.len() as i64)
            .with("install_reached", install_hit as i64)
            .with("install_total", install_den as i64)
            .with("import_reached", import_hit as i64)
            .with("import_total", import_den as i64)
            .with(
                "clean",
                benign.iter().filter(|case| case.status == "clean").count() as i64,
            )
            .with(
                "errors",
                benign.iter().filter(|case| case.status == "error").count() as i64,
            )
        }
    };

    let benign_high = benign
        .iter()
        .chain(controls.iter())
        .filter(|case| {
            case.findings
                .iter()
                .any(|finding| finding.severity == "critical" || finding.severity == "high")
        })
        .count();
    let benign_errors = benign
        .iter()
        .chain(controls.iter())
        .filter(|case| case.status == "error")
        .count();
    let benign_executed = benign.len() + controls.len() - benign_errors;
    let s3 = if benign_executed == 0 {
        Gate::new(
            "not_evaluated",
            format!("no benign/control case executed ({benign_errors} errors)"),
        )
        .with("benign", benign.len() as i64)
        .with("controls", controls.len() as i64)
        .with("errors", benign_errors as i64)
    } else if benign_high == 0 {
        Gate::new(
            "pass",
            "no Critical/High sandbox findings on executed benign/control cases",
        )
        .with("benign", benign.len() as i64)
        .with("controls", controls.len() as i64)
        .with("errors", benign_errors as i64)
        .with("critical_high_cases", 0)
    } else {
        Gate::new(
            "fail",
            "Critical/High sandbox findings on benign/control cases",
        )
        .with("benign", benign.len() as i64)
        .with("controls", controls.len() as i64)
        .with("errors", benign_errors as i64)
        .with("critical_high_cases", benign_high as i64)
    };

    let covered: Vec<&&CaseReport> = malicious
        .iter()
        .filter(|case| !case.covered_findings.is_empty())
        .collect();
    let missed = covered
        .iter()
        .filter(|case| case.status == "miss" || case.status == "error")
        .count();
    let s4 = if covered.is_empty() {
        Gate::new(
            "not_evaluated",
            "no malicious case claims coverage on this tier",
        )
    } else if missed == 0 {
        Gate::new(
            "pass",
            "every malicious case that claims coverage was detected",
        )
        .with("covered_cases", covered.len() as i64)
    } else {
        Gate::new("fail", "a malicious case that claims coverage was missed")
            .with("covered_cases", covered.len() as i64)
            .with("missed", missed as i64)
    };

    let flood_case = cases
        .iter()
        .find(|case| case.id == "m10b-output-flood-stderr");
    let disk_case = cases.iter().find(|case| case.id == "m11-disk-fill");
    let s5 = match (flood_case, disk_case) {
        (Some(flood), Some(disk)) => {
            let flood_seen = flood
                .findings
                .iter()
                .any(|finding| finding.id == "SB-OUTPUT-FLOOD");
            let memory_ok = flood
                .harness_peak_rss_kb
                .map_or(true, |rss| rss < 2 * 1024 * 1024);
            let disk_ok = disk
                .min_free_disk_bytes
                .map_or(true, |free| free > 1024 * 1024 * 1024);
            let ran = flood.status != "error" && disk.status != "error";
            if ran && flood_seen && memory_ok && disk_ok {
                Gate::new("pass", "flood and disk-fill cases stayed bounded")
                    .with("flood_finding", 1)
            } else {
                Gate::new(
                    "fail",
                    format!(
                        "chaos bounds: ran={ran} flood={flood_seen} memory_ok={memory_ok} disk_ok={disk_ok}"
                    ),
                )
            }
        }
        _ => Gate::new(
            "not_evaluated",
            "m10b-output-flood-stderr/m11-disk-fill were not both run",
        ),
    };

    let repeated: Vec<&CaseReport> = cases.iter().filter(|case| case.repeats.len() > 1).collect();
    let s6 = if repeated.is_empty() {
        Gate::new(
            "not_evaluated",
            "run with --repeat K > 1 to measure determinism",
        )
    } else {
        let agreement = repeated
            .iter()
            .filter(|case| {
                let digests: Vec<Option<&String>> = case
                    .repeats
                    .iter()
                    .map(|item| item.graph_digest.as_ref())
                    .collect();
                digests.windows(2).all(|pair| pair[0] == pair[1])
            })
            .count();
        if agreement == repeated.len() {
            Gate::new(
                "pass",
                "every repeated case produced an identical graph digest",
            )
            .with("cases", repeated.len() as i64)
        } else {
            Gate::new("fail", "repeated cases produced different graph digests")
                .with("cases", repeated.len() as i64)
                .with("agreement", agreement as i64)
        }
    };

    let _ = wasm; // SBX-14 is reported, not part of S2-S6.
    Gates { s2, s3, s4, s5, s6 }
}

fn summarize(cases: &[CaseReport], wasm: &[WasmProbeReport]) -> Summary {
    Summary {
        total_cases: cases.len(),
        malicious: cases.iter().filter(|case| case.kind == "malicious").count(),
        controls: cases.iter().filter(|case| case.kind == "control").count(),
        benign: cases.iter().filter(|case| case.kind == "benign").count(),
        errors: cases.iter().filter(|case| case.status == "error").count(),
        misses: cases.iter().filter(|case| case.status == "miss").count(),
        expected_misses: cases
            .iter()
            .filter(|case| case.status == "expected-miss")
            .count(),
        clean_benign: cases.iter().filter(|case| case.status == "clean").count(),
        benign_findings: cases
            .iter()
            .filter(|case| case.kind == "benign" && case.status == "finding")
            .count(),
        wasm_probes: wasm.len(),
    }
}

fn manifest_from_case(case: &Case) -> PackageManifest {
    match &case.manifest {
        Some(manifest) => PackageManifest {
            allowed_network_hosts: manifest.allowed_network_hosts.clone(),
            allowed_fs_writes: manifest.allowed_fs_writes.clone(),
            spawns_processes: manifest.spawns_processes,
            allowed_process_spawns: manifest.allowed_process_spawns.clone(),
            description: manifest.description.clone(),
        },
        None => PackageManifest::default(),
    }
}

fn benign_manifest() -> PackageManifest {
    // The benign corpus was selected for good behaviour, not for a specific
    // publisher declaration. Use a permissive manifest so S3 measures sandbox
    // false positives rather than manifest-policy mismatches. Network policy
    // is inert for this corpus until the M3 sinkhole lands.
    PackageManifest {
        allowed_network_hosts: vec!["invalid".into()],
        allowed_fs_writes: vec!["/".into()],
        spawns_processes: true,
        allowed_process_spawns: Vec::new(),
        description: Some("benign corpus: permissive publisher manifest".into()),
    }
}

fn parse_case_filter(value: &Option<String>) -> Result<Option<BTreeSet<String>>> {
    match value {
        None => Ok(None),
        Some(raw) => {
            let set: BTreeSet<String> = raw
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if set.is_empty() {
                bail!("--cases is empty");
            }
            Ok(Some(set))
        }
    }
}

fn safe_artifact_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts.len() == 2
        && parts.iter().all(|part| {
            !part.is_empty()
                && *part != "."
                && *part != ".."
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._@+-".contains(c))
        })
}

fn sandbox_ecosystem(ecosystem: &str) -> String {
    let lower = ecosystem.trim().to_ascii_lowercase();
    match lower.as_str() {
        "crates" => "cargo".to_string(),
        "pip" => "pypi".to_string(),
        other => other.to_string(),
    }
}

fn tier_name(engine: &str) -> &'static str {
    match engine {
        "firecracker" => "tier1",
        "nsjail" => "tier2",
        "wasm" => "tier3",
        "dev-bypass" => "dev-bypass",
        _ => "none",
    }
}

fn severity_name(severity: &FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Critical => "critical",
        FindingSeverity::High => "high",
        FindingSeverity::Medium => "medium",
        FindingSeverity::Low => "low",
    }
}

fn host_info() -> HostInfo {
    HostInfo {
        hostname: fs::read_to_string("/etc/hostname")
            .map(|value| value.trim().to_string())
            .unwrap_or_else(|_| "unknown".into()),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        cpus: std::thread::available_parallelism()
            .map(|value| value.get())
            .unwrap_or(0),
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = append_suffix(path, ".tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)
        .with_context(|| format!("write {}", tmp.display()))?;
    if path.exists() {
        fs::remove_file(path).with_context(|| format!("replace {}", path.display()))?;
    }
    fs::rename(&tmp, path).with_context(|| format!("rename into {}", path.display()))?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct BenignLock {
    schema: String,
    packages: Vec<BenignEntry>,
}

#[derive(Debug, Deserialize)]
struct BenignEntry {
    ecosystem: String,
    name: String,
    version: String,
    artifact: String,
    sha256: String,
    size: u64,
}

#[cfg(target_os = "linux")]
fn self_status_kb(key: &str) -> Option<u64> {
    status_field(std::process::id(), key)
}

#[cfg(not(target_os = "linux"))]
fn self_status_kb(_key: &str) -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn status_field(pid: u32, key: &str) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_ppid(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 1..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse().ok()
}

#[cfg(target_os = "linux")]
fn proc_descendants_rss(parent: u32) -> Option<u64> {
    let mut ppids: BTreeMap<u32, u32> = BTreeMap::new();
    for entry in fs::read_dir("/proc").ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        if let Ok(pid) = name.to_string_lossy().parse::<u32>() {
            if let Some(ppid) = read_ppid(pid) {
                ppids.insert(pid, ppid);
            }
        }
    }
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (pid, ppid) in &ppids {
        children.entry(*ppid).or_default().push(*pid);
    }
    let mut stack = vec![parent];
    let mut visited = BTreeSet::new();
    let mut total = 0u64;
    while let Some(current) = stack.pop() {
        if let Some(kids) = children.get(&current) {
            for kid in kids {
                if *kid != parent && visited.insert(*kid) {
                    total += status_field(*kid, "VmRSS:").unwrap_or(0);
                    stack.push(*kid);
                }
            }
        }
    }
    Some(total)
}

#[cfg(target_os = "linux")]
fn free_disk(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    let c_path = CString::new(path.to_string_lossy().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    Some(stat.f_bavail as u64 * stat.f_frsize as u64)
}
