//! P4-02 sandbox backend abstraction.
//!
//! Public validators must use `Zone3IpcBackend` so package code never executes
//! in the key-holding process. `InProcessBackend` remains for tests and
//! development only; the node-side gate that refuses it for public validators
//! arrives with P4-03.

use anyhow::{Context, Result};
use async_trait::async_trait;
use common::{PackageId, PackageManifest};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use zone_ipc::{
    ServerUidPolicy, ZoneEndpoint, ZoneId, ZoneIpcClient, ZoneIpcToken, ZoneLinkKey, ZoneRequest,
    ZoneResponse,
};

use crate::sandbox::{self, SandboxConfig, SandboxResult};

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
    next_request_id: AtomicU64,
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
            next_request_id: AtomicU64::new(1),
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
        let path = self.write_artifact(&content_hash, tarball_bytes).await?;
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let request = ZoneRequest::RunSandbox {
            package_canonical: pkg_id.canonical(),
            content_hash: content_hash.clone(),
            artifact_ref: content_hash.clone(),
            manifest_json: manifest_json.clone(),
            policy_bundle_id: self.policy_bundle_id.clone(),
            phase_plan_id: self.phase_plan_id.clone(),
            trigger_spec_json: None,
        };
        let result = self.client.call(request_id, &request).await;
        let _ = std::fs::remove_file(&path);
        let response = result.context("Zone 3 sandbox request failed")?;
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
                serde_json::from_str(&result_json).context("parse Zone 3 sandbox result")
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

/// Select the Stage 2 backend from the process environment.
///
/// `CREG_SANDBOX_BACKEND=zone3` requires `CREG_SANDBOX_IPC_ADDR` and
/// `CREG_SANDBOX_LINK_KEY` (a 32-byte hex link key for Consensus -> Sandbox).
/// Public validators cannot select the in-process backend at runtime.
pub fn backend_from_env() -> Result<Arc<dyn SandboxBackend>> {
    let mode = std::env::var("CREG_SANDBOX_BACKEND")
        .unwrap_or_else(|_| "in-process".into())
        .trim()
        .to_ascii_lowercase();
    let public = std::env::var("CREG_PUBLIC_VALIDATOR")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    match mode.as_str() {
        "in-process" | "inprocess" | "local" => {
            if public {
                anyhow::bail!("MAL-001: public validator refuses the in-process sandbox backend");
            }
            Ok(Arc::new(InProcessBackend))
        }
        "zone3" | "zone3-ipc" | "ipc" => {
            let addr =
                std::env::var("CREG_SANDBOX_IPC_ADDR").unwrap_or_else(|_| "127.0.0.1:19003".into());
            let endpoint = ZoneEndpoint::parse(&addr)?;
            let link_key = match std::env::var("CREG_SANDBOX_LINK_KEY") {
                Ok(raw) if !raw.trim().is_empty() => {
                    ZoneLinkKey::from_hex(&raw).context("parse CREG_SANDBOX_LINK_KEY")?
                }
                _ => {
                    let master = ZoneIpcToken::from_env("CREG_ZONE_IPC_TOKEN").context(
                        "Zone 3 backend requires CREG_SANDBOX_LINK_KEY or CREG_ZONE_IPC_TOKEN",
                    )?;
                    master.derive_link_key(ZoneId::Consensus, ZoneId::Sandbox)
                }
            };
            let client = ZoneIpcClient::with_link_key(
                ZoneId::Consensus,
                ZoneId::Sandbox,
                endpoint,
                link_key,
            )
            .with_server_uid_policy(ServerUidPolicy::from_env(ZoneId::Consensus)?.as_ref());
            Ok(Arc::new(Zone3IpcBackend::from_env(client)))
        }
        other => anyhow::bail!("unknown CREG_SANDBOX_BACKEND '{}'", other),
    }
}
