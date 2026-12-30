//! P4-02 sandbox backend abstraction.
//!
//! Public validators must use `Zone3IpcBackend` so package code never executes
//! in the key-holding process. `InProcessBackend` remains for tests and
//! development only; `backend_from_env` refuses it for public validators.
//!
//! With `CREG_SANDBOX_BACKEND=zone3` the sandbox runs in another container, so
//! this module also asks that container for its self-test result. Startup
//! gates, health and metrics must use [`active_engine_status`] or
//! [`probe_engine_status`], not [`sandbox::engine_status`], which only
//! describes the calling process.

use anyhow::{Context, Result};
use async_trait::async_trait;
use common::{PackageId, PackageManifest};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zone_ipc::{
    next_request_id, ServerUidPolicy, ZoneCapabilitiesV1, ZoneCapabilityReportV1, ZoneEndpoint,
    ZoneId, ZoneIpcClient, ZoneIpcToken, ZoneLinkKey, ZoneRequest, ZoneResponse,
};

use crate::kernel_sandbox::SB_ENGINE_FAILED;
use crate::sandbox::{self, SandboxConfig, SandboxResult, SandboxStatus};

/// `creg-sandboxd` stops a run after 180 s. This allows for one earlier run
/// that is still going, for example after a node restart. Beyond that, the
/// daemon has stopped answering.
pub const ZONE3_RUN_TIMEOUT: Duration = Duration::from_secs(420);
/// Limit for one status request. Health, metrics and activation wait for it.
const ZONE3_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
/// How long health and metrics reuse the last status answer.
const ZONE3_STATUS_TTL: Duration = Duration::from_secs(15);
const ZONE3_STATUS_RETRY: Duration = Duration::from_secs(2);

/// The sandbox could not run the package, for a reason that may pass, such as
/// a sandbox container that is restarting. The caller may try again later.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SandboxFault(pub String);

/// Wait for this process's turn to use the sandbox container, which runs one
/// package at a time. Queueing here keeps the wait out of the request's time
/// limit and leaves only one package file in the inbox.
pub async fn zone3_run_turn() -> tokio::sync::MutexGuard<'static, ()> {
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    TURN.lock().await
}

/// One execution backend for Stage 2.
#[async_trait]
pub trait SandboxBackend: Send + Sync {
    async fn run(
        &self,
        pkg_id: &PackageId,
        tarball_bytes: &[u8],
        manifest: &PackageManifest,
    ) -> Result<SandboxResult>;

    fn name(&self) -> &'static str;
}

/// Test/development backend. Refused for public validators once P4-03 wires
/// the deployment gate.
pub struct InProcessBackend;

#[async_trait]
impl SandboxBackend for InProcessBackend {
    async fn run(
        &self,
        pkg_id: &PackageId,
        tarball_bytes: &[u8],
        manifest: &PackageManifest,
    ) -> Result<SandboxResult> {
        sandbox::run(pkg_id, tarball_bytes, manifest).await
    }

    fn name(&self) -> &'static str {
        "in-process"
    }
}

/// Zone 3 backend. The tarball is written by reference into the shared inbox,
/// then sandboxd verifies its hash, runs it, and removes it.
pub struct Zone3IpcBackend {
    client: ZoneIpcClient,
    inbox_dir: PathBuf,
    policy_bundle_id: String,
    phase_plan_id: String,
}

impl Zone3IpcBackend {
    pub fn new(
        client: ZoneIpcClient,
        inbox_dir: impl Into<PathBuf>,
        policy_bundle_id: impl Into<String>,
    ) -> Self {
        Self {
            client,
            inbox_dir: inbox_dir.into(),
            policy_bundle_id: policy_bundle_id.into(),
            phase_plan_id: "creg-baseline-v1".into(),
        }
    }

    pub fn from_env(client: ZoneIpcClient) -> Self {
        let inbox = std::env::var("CREG_SANDBOX_INBOX_DIR")
            .unwrap_or_else(|_| "/var/lib/creg-sandbox/inbox".into());
        let policy = SandboxConfig::default().policy_bundle_id;
        Self::new(client, inbox, policy)
    }

    fn artifact_path(&self, content_hash: &str) -> PathBuf {
        self.inbox_dir.join(content_hash)
    }

    async fn write_artifact(&self, content_hash: &str, bytes: &[u8]) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.inbox_dir)
            .with_context(|| format!("create sandbox inbox {}", self.inbox_dir.display()))?;
        let path = self.artifact_path(content_hash);
        let temporary = self
            .inbox_dir
            .join(format!(".{content_hash}.tmp-{}", std::process::id()));
        std::fs::write(&temporary, bytes)
            .with_context(|| format!("write inbox artifact {}", temporary.display()))?;
        std::fs::rename(&temporary, &path)
            .with_context(|| format!("publish inbox artifact {}", path.display()))?;
        Ok(path)
    }
}

#[async_trait]
impl SandboxBackend for Zone3IpcBackend {
    async fn run(
        &self,
        pkg_id: &PackageId,
        tarball_bytes: &[u8],
        manifest: &PackageManifest,
    ) -> Result<SandboxResult> {
        let content_hash = hex::encode(Sha256::digest(tarball_bytes));
        let manifest_json =
            serde_json::to_string(manifest).context("serialize package manifest")?;
        let _turn = zone3_run_turn().await;
        let path = self.write_artifact(&content_hash, tarball_bytes).await?;
        let request = ZoneRequest::RunSandbox {
            package_canonical: pkg_id.canonical(),
            content_hash: content_hash.clone(),
            artifact_ref: content_hash.clone(),
            manifest_json: manifest_json.clone(),
            policy_bundle_id: self.policy_bundle_id.clone(),
            phase_plan_id: self.phase_plan_id.clone(),
            trigger_spec_json: None,
        };
        let result = tokio::time::timeout(
            ZONE3_RUN_TIMEOUT,
            self.client.call(next_request_id(), &request),
        )
        .await;
        let _ = std::fs::remove_file(&path);
        let response = result
            .context(SandboxFault("Zone 3 sandbox did not answer in time".into()))?
            .context(SandboxFault("Zone 3 sandbox request failed".into()))?;
        match response {
            ZoneResponse::SandboxRunResult {
                result_json,
                content_hash: echoed_content,
                manifest_sha256,
                policy_bundle_id,
                phase_plan_id: _,
            } => {
                if !echoed_content.eq_ignore_ascii_case(&content_hash) {
                    anyhow::bail!("Zone 3 content binding mismatch");
                }
                let expected_manifest = hex::encode(Sha256::digest(manifest_json.as_bytes()));
                if manifest_sha256 != expected_manifest {
                    anyhow::bail!("Zone 3 manifest binding mismatch");
                }
                if !self.policy_bundle_id.is_empty() && policy_bundle_id != self.policy_bundle_id {
                    anyhow::bail!("Zone 3 policy bundle binding mismatch");
                }
                let result: SandboxResult =
                    serde_json::from_str(&result_json).context("parse Zone 3 sandbox result")?;
                // The finding is advisory, so a vote on this result could
                // approve a package that never ran. The sandbox container can
                // break after the startup gate, so check every run.
                if let Some(failed) = result.findings.iter().find(|f| f.id == SB_ENGINE_FAILED) {
                    return Err(SandboxFault(failed.description.clone()).into());
                }
                Ok(result)
            }
            // 504 means the package used up its time, so a retry is no help.
            ZoneResponse::Error { code, message } if code >= 500 && code != 504 => {
                Err(SandboxFault(format!("Zone 3 sandbox error {code}: {message}")).into())
            }
            ZoneResponse::Error { code, message } => {
                anyhow::bail!("Zone 3 sandbox error {code}: {message}")
            }
            other => anyhow::bail!("unexpected Zone 3 sandbox response: {other:?}"),
        }
    }

    fn name(&self) -> &'static str {
        "zone3-ipc"
    }
}

/// Resolve the default inbox path, exposed for deployment checks.
pub fn default_inbox_dir() -> PathBuf {
    PathBuf::from("/var/lib/creg-sandbox/inbox")
}

/// True when `path` is a safe leaf under the inbox.
pub fn is_safe_artifact_ref(path: &str) -> bool {
    !path.is_empty()
        && Path::new(path).file_name().and_then(|v| v.to_str()) == Some(path)
        && !path.contains('/')
        && !path.contains('\\')
        && path != "."
        && path != ".."
}

/// Where Stage 2 runs packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendMode {
    InProcess,
    Zone3,
}

fn backend_mode() -> Result<BackendMode> {
    let mode = std::env::var("CREG_SANDBOX_BACKEND")
        .unwrap_or_else(|_| "in-process".into())
        .trim()
        .to_ascii_lowercase();
    match mode.as_str() {
        "in-process" | "inprocess" | "local" => Ok(BackendMode::InProcess),
        "zone3" | "zone3-ipc" | "ipc" => Ok(BackendMode::Zone3),
        other => anyhow::bail!("unknown CREG_SANDBOX_BACKEND '{}'", other),
    }
}

/// True when packages run in a separate sandbox container, one at a time.
pub fn runs_in_zone3() -> bool {
    matches!(backend_mode(), Ok(BackendMode::Zone3))
}

fn zone3_client_from_env() -> Result<ZoneIpcClient> {
    let addr = std::env::var("CREG_SANDBOX_IPC_ADDR").unwrap_or_else(|_| "127.0.0.1:19003".into());
    let endpoint = ZoneEndpoint::parse(&addr)?;
    let link_key = match std::env::var("CREG_SANDBOX_LINK_KEY") {
        Ok(raw) if !raw.trim().is_empty() => {
            ZoneLinkKey::from_hex(&raw).context("parse CREG_SANDBOX_LINK_KEY")?
        }
        _ => {
            let master = ZoneIpcToken::from_env("CREG_ZONE_IPC_TOKEN")
                .context("Zone 3 backend requires CREG_SANDBOX_LINK_KEY or CREG_ZONE_IPC_TOKEN")?;
            master.derive_link_key(ZoneId::Consensus, ZoneId::Sandbox)
        }
    };
    Ok(
        ZoneIpcClient::with_link_key(ZoneId::Consensus, ZoneId::Sandbox, endpoint, link_key)
            .with_server_uid_policy(ServerUidPolicy::from_env(ZoneId::Consensus)?.as_ref()),
    )
}

/// Select the Stage 2 backend from the process environment.
///
/// `CREG_SANDBOX_BACKEND=zone3` requires `CREG_SANDBOX_IPC_ADDR` and
/// `CREG_SANDBOX_LINK_KEY` (a 32-byte hex link key for Consensus -> Sandbox).
/// Public validators cannot select the in-process backend at runtime.
pub fn backend_from_env() -> Result<Arc<dyn SandboxBackend>> {
    let public = std::env::var("CREG_PUBLIC_VALIDATOR")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    match backend_mode()? {
        BackendMode::InProcess => {
            if public {
                anyhow::bail!("MAL-001: public validator refuses the in-process sandbox backend");
            }
            Ok(Arc::new(InProcessBackend))
        }
        BackendMode::Zone3 => Ok(Arc::new(
            Zone3IpcBackend::from_env(zone3_client_from_env()?),
        )),
    }
}

/// Ask the sandbox container which engine it runs and whether that engine
/// passed its self-test.
async fn query_zone3_status(client: &ZoneIpcClient, limit: Duration) -> Result<SandboxStatus> {
    let request = ZoneRequest::Capabilities {};
    let response = tokio::time::timeout(limit, client.call(next_request_id(), &request))
        .await
        .with_context(|| format!("no answer within {}s", limit.as_secs()))??;
    let report_json = match response {
        ZoneResponse::Capabilities { report_json } => report_json,
        ZoneResponse::Error { code, message } => anyhow::bail!("error {code}: {message}"),
        other => anyhow::bail!("unexpected response: {other:?}"),
    };
    let report: ZoneCapabilityReportV1 =
        serde_json::from_str(&report_json).context("parse sandbox capability report")?;
    let ZoneCapabilitiesV1::Sandbox {
        selected_engine,
        available_engines,
        fallback_active,
        self_test_error,
        ..
    } = report.capabilities
    else {
        anyhow::bail!("the '{}' zone answered instead of the sandbox", report.zone);
    };
    let dev_bypass = available_engines
        .iter()
        .chain(std::iter::once(&selected_engine))
        .any(|engine| engine == "dev-bypass");
    // Only an engine known to isolate counts, whatever the daemon claims.
    let isolated = !fallback_active
        && !dev_bypass
        && self_test_error.is_none()
        && matches!(selected_engine.as_str(), "firecracker" | "nsjail");
    let note = match &self_test_error {
        None if isolated => format!(
            "packages run in the separate sandbox container; its {selected_engine} self-test passed"
        ),
        None => "the separate sandbox container has no isolated engine".into(),
        Some(reason) => format!(
            "the separate sandbox container failed its self-test, so packages are not executed: {reason}"
        ),
    };
    Ok(SandboxStatus {
        engine: selected_engine,
        dev_bypass,
        isolated,
        degraded: !isolated,
        note,
        cgroup_v2: Default::default(),
        self_test_error,
    })
}

/// Fail-closed status for a sandbox container that gave no usable answer. The
/// cause goes to the log because health is public.
fn zone3_unavailable(error: &anyhow::Error) -> SandboxStatus {
    tracing::error!("sandbox container status is unavailable: {error:#}");
    let reason = "the separate sandbox container gave no usable status; see the node log";
    SandboxStatus {
        // Not "none": an observer replaces that with a peer's sandbox status.
        engine: "unavailable".into(),
        dev_bypass: false,
        isolated: false,
        degraded: true,
        note: reason.into(),
        cgroup_v2: Default::default(),
        self_test_error: Some(reason.into()),
    }
}

async fn wait_for_zone3_status(client: &ZoneIpcClient, wait: Duration) -> SandboxStatus {
    let deadline = Instant::now() + wait;
    loop {
        match query_zone3_status(client, ZONE3_STATUS_TIMEOUT).await {
            Ok(status) => return status,
            Err(error) if Instant::now() >= deadline => return zone3_unavailable(&error),
            Err(error) => {
                tracing::warn!("waiting for the sandbox container: {error:#}");
                tokio::time::sleep(ZONE3_STATUS_RETRY).await;
            }
        }
    }
}

/// Fresh status of the sandbox that will run packages. A sandbox container
/// that does not answer is retried until `wait` has passed.
pub async fn probe_engine_status(wait: Duration) -> SandboxStatus {
    match backend_mode() {
        Ok(BackendMode::InProcess) => sandbox::engine_status().await,
        Ok(BackendMode::Zone3) => match zone3_client_from_env() {
            Ok(client) => wait_for_zone3_status(&client, wait).await,
            Err(error) => zone3_unavailable(&error),
        },
        Err(error) => zone3_unavailable(&error),
    }
}

/// Status of the sandbox that will run packages, for health and metrics. The
/// sandbox container is asked at most once per [`ZONE3_STATUS_TTL`], so public
/// requests cannot flood it.
pub async fn active_engine_status() -> SandboxStatus {
    static LAST: tokio::sync::Mutex<Option<(Instant, SandboxStatus)>> =
        tokio::sync::Mutex::const_new(None);
    if matches!(backend_mode(), Ok(BackendMode::InProcess)) {
        return sandbox::engine_status().await;
    }
    let mut last = LAST.lock().await;
    if let Some((asked_at, status)) = last.as_ref() {
        if asked_at.elapsed() < ZONE3_STATUS_TTL {
            return status.clone();
        }
    }
    let status = probe_engine_status(Duration::ZERO).await;
    *last = Some((Instant::now(), status.clone()));
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zone_ipc::ZoneIpcServer;

    const TOKEN: &str = "11";

    fn client(endpoint: &ZoneEndpoint) -> ZoneIpcClient {
        ZoneIpcClient::new(
            ZoneId::Consensus,
            ZoneId::Sandbox,
            endpoint.clone(),
            ZoneIpcToken::from_hex(&TOKEN.repeat(32)).unwrap(),
        )
    }

    /// Start an in-process stand-in for `creg-sandboxd`.
    async fn serve<F>(answer: F) -> ZoneEndpoint
    where
        F: Fn(ZoneRequest) -> ZoneResponse + Send + Sync + 'static,
    {
        let server = ZoneIpcServer::bind(
            ZoneId::Sandbox,
            ZoneEndpoint::parse("127.0.0.1:0").unwrap(),
            ZoneIpcToken::from_hex(&TOKEN.repeat(32)).unwrap(),
        )
        .await
        .unwrap();
        let endpoint = server.local_endpoint().unwrap();
        tokio::spawn(server.serve(move |_, request| {
            let response = answer(request);
            Box::pin(async move { response })
        }));
        endpoint
    }

    async fn status_for(capabilities: ZoneCapabilitiesV1) -> Result<SandboxStatus> {
        let endpoint = serve(move |_| ZoneResponse::Capabilities {
            report_json: serde_json::to_string(&ZoneCapabilityReportV1 {
                schema_version: 1,
                zone: ZoneId::Sandbox,
                status: "ok".into(),
                capabilities: capabilities.clone(),
            })
            .unwrap(),
        })
        .await;
        query_zone3_status(&client(&endpoint), ZONE3_STATUS_TIMEOUT).await
    }

    fn sandbox_report(
        engine: &str,
        available: &[&str],
        fallback_active: bool,
        self_test_error: Option<&str>,
    ) -> ZoneCapabilitiesV1 {
        ZoneCapabilitiesV1::Sandbox {
            selected_engine: engine.into(),
            available_engines: available.iter().map(|name| name.to_string()).collect(),
            fallback_active,
            rootfs_configured: true,
            max_timeout_secs: 10,
            self_test_error: self_test_error.map(Into::into),
        }
    }

    /// The answer `creg-sandboxd` gives for a clean package.
    fn clean_run(request: ZoneRequest) -> ZoneResponse {
        run_with_findings(request, serde_json::json!([]))
    }

    fn run_with_findings(request: ZoneRequest, findings: serde_json::Value) -> ZoneResponse {
        let ZoneRequest::RunSandbox {
            content_hash,
            manifest_json,
            policy_bundle_id,
            phase_plan_id,
            ..
        } = request
        else {
            panic!("unexpected request");
        };
        ZoneResponse::SandboxRunResult {
            result_json: serde_json::json!({
                "findings": findings,
                "observed_network_hosts": [],
                "observed_fs_writes": [],
                "observed_process_spawns": [],
                "metrics": sandbox::SandboxMetrics::default(),
            })
            .to_string(),
            content_hash,
            manifest_sha256: hex::encode(Sha256::digest(manifest_json.as_bytes())),
            policy_bundle_id,
            phase_plan_id,
        }
    }

    #[tokio::test]
    async fn a_new_backend_per_package_is_not_rejected_as_a_replay() {
        let runs = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&runs);
        let endpoint = serve(move |request| {
            seen.fetch_add(1, Ordering::SeqCst);
            clean_run(request)
        })
        .await;
        let inbox = tempfile::tempdir().unwrap();
        // The node builds a backend for every package it validates.
        for package in 0..3u8 {
            Zone3IpcBackend::new(client(&endpoint), inbox.path(), "policy")
                .run(
                    &PackageId::new("npm", "demo", format!("1.0.{package}")),
                    &[package],
                    &PackageManifest::default(),
                )
                .await
                .unwrap_or_else(|error| panic!("package {package}: {error:#}"));
        }
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        assert_eq!(std::fs::read_dir(inbox.path()).unwrap().count(), 0);
    }

    async fn run_against<F>(answer: F) -> Result<SandboxResult>
    where
        F: Fn(ZoneRequest) -> ZoneResponse + Send + Sync + 'static,
    {
        let endpoint = serve(answer).await;
        let inbox = tempfile::tempdir().unwrap();
        Zone3IpcBackend::new(client(&endpoint), inbox.path(), "policy")
            .run(
                &PackageId::new("npm", "demo", "1.0.0"),
                b"tarball",
                &PackageManifest::default(),
            )
            .await
    }

    #[tokio::test]
    async fn a_run_whose_engine_failed_is_an_error_not_a_result() {
        let error = run_against(|request| {
            run_with_findings(
                request,
                serde_json::json!([{
                    "id": SB_ENGINE_FAILED,
                    "title": "Sandbox engine failed before running the package",
                    "severity": "High",
                    "description": "nsjail could not start the jail: Couldn't mount '/proc'",
                    "file": "sandbox-engine",
                    "line": null,
                }]),
            )
        })
        .await
        .unwrap_err();
        assert!(error.downcast_ref::<SandboxFault>().is_some());
        assert!(error.to_string().contains("/proc"), "{error:#}");
    }

    #[tokio::test]
    async fn only_faults_of_the_sandbox_are_worth_a_retry() {
        for (code, retry) in [(400, false), (500, true), (504, false)] {
            let error = run_against(move |_| ZoneResponse::Error {
                code,
                message: "refused".into(),
            })
            .await
            .unwrap_err();
            assert_eq!(
                error.downcast_ref::<SandboxFault>().is_some(),
                retry,
                "{code}"
            );
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = ZoneEndpoint::Tcp(listener.local_addr().unwrap());
        drop(listener);
        let inbox = tempfile::tempdir().unwrap();
        let error = Zone3IpcBackend::new(client(&endpoint), inbox.path(), "policy")
            .run(
                &PackageId::new("npm", "demo", "1.0.0"),
                b"tarball",
                &PackageManifest::default(),
            )
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<SandboxFault>().is_some());
    }

    #[tokio::test]
    async fn packages_sent_together_are_queued_before_the_request() {
        let inbox = tempfile::tempdir().unwrap();
        let waiting = Arc::new(AtomicUsize::new(0));
        let most = Arc::clone(&waiting);
        let watched = inbox.path().to_path_buf();
        let endpoint = serve(move |request| {
            let files = std::fs::read_dir(&watched).unwrap().count();
            most.fetch_max(files, Ordering::SeqCst);
            clean_run(request)
        })
        .await;
        let run = |package: u8| {
            let backend = Zone3IpcBackend::new(client(&endpoint), inbox.path(), "policy");
            async move {
                let id = PackageId::new("npm", "demo", format!("1.0.{package}"));
                backend
                    .run(&id, &[package], &PackageManifest::default())
                    .await
            }
        };
        let (a, b, c) = tokio::join!(run(0), run(1), run(2));
        for result in [a, b, c] {
            result.unwrap();
        }
        assert_eq!(waiting.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_passing_sandbox_container_is_isolated() {
        let status = status_for(sandbox_report("nsjail", &["nsjail"], false, None))
            .await
            .unwrap();
        assert_eq!(status.engine, "nsjail");
        assert!(status.isolated && !status.degraded && !status.dev_bypass);
        assert_eq!(status.self_test_error, None);
    }

    #[tokio::test]
    async fn a_failed_self_test_keeps_its_reason() {
        let reason = "initCloneNs():411 Couldn't mount '/proc'";
        let status = status_for(sandbox_report("nsjail", &["nsjail"], true, Some(reason)))
            .await
            .unwrap();
        assert!(!status.isolated && status.degraded);
        assert_eq!(status.self_test_error.as_deref(), Some(reason));
        assert!(status.note.contains(reason));
    }

    #[tokio::test]
    async fn unproven_isolation_is_never_reported_as_isolated() {
        for report in [
            // A daemon that predates `self_test_error`.
            sandbox_report("nsjail", &["nsjail"], true, None),
            // A contradictory report.
            sandbox_report("nsjail", &["nsjail"], false, Some("failed")),
            sandbox_report("none", &[], false, None),
            sandbox_report("wasm", &["wasm"], false, None),
        ] {
            let status = status_for(report.clone()).await.unwrap();
            assert!(!status.isolated, "{report:?}");
        }
        let bypass = status_for(sandbox_report(
            "nsjail",
            &["nsjail", "dev-bypass"],
            false,
            None,
        ))
        .await
        .unwrap();
        assert!(bypass.dev_bypass && !bypass.isolated);
    }

    #[tokio::test]
    async fn a_report_from_another_zone_is_refused() {
        let error = status_for(ZoneCapabilitiesV1::Consensus {
            node_id: "n".into(),
            chain_id: "c".into(),
            tip_height: 1,
            hybrid_active: false,
            signing_backend: "env".into(),
            active_validators: 1,
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("instead of the sandbox"));
    }

    #[tokio::test]
    async fn a_silent_or_missing_sandbox_container_fails_closed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = ZoneEndpoint::Tcp(listener.local_addr().unwrap());
        let error = query_zone3_status(&client(&endpoint), Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("no answer"), "{error:#}");

        drop(listener);
        let status = wait_for_zone3_status(&client(&endpoint), Duration::ZERO).await;
        assert!(!status.isolated && status.self_test_error.is_some());
        assert_eq!(status.engine, "unavailable");
    }
}
