//! P4-05: replay executor that forwards Layer 4 sandbox requests to Zone 3.

use anyhow::{bail, Context, Result};
use common::{PackageId, PackageManifest};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use zone_ipc::{
    encode_b64, ServerUidPolicy, ZoneEndpoint, ZoneId, ZoneIpcClient, ZoneIpcToken, ZoneLinkKey,
    ZoneRequest, ZoneResponse,
};

use super::tools::SandboxReplayExecutor;
use crate::kernel_sandbox::TriggerSpecV1;
use crate::sandbox::{SandboxConfig, SandboxResult};

pub struct ZoneIpcReplayExecutor {
    client: ZoneIpcClient,
    next_request_id: AtomicU64,
}

impl ZoneIpcReplayExecutor {
    pub fn new(client: ZoneIpcClient) -> Self {
        Self {
            client,
            next_request_id: AtomicU64::new(1),
        }
    }
}

impl SandboxReplayExecutor for ZoneIpcReplayExecutor {
    fn replay<'a>(
        &'a self,
        pkg_id: &'a PackageId,
        tarball_bytes: &'a [u8],
        manifest: &'a PackageManifest,
        trigger_spec: &'a TriggerSpecV1,
        timeout_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<SandboxResult>> + Send + 'a>> {
        Box::pin(async move {
            let content_hash = hex::encode(Sha256::digest(tarball_bytes));
            let manifest_json =
                serde_json::to_string(manifest).context("serialize PackageManifest")?;
            let trigger_spec_json =
                serde_json::to_string(trigger_spec).context("serialize TriggerSpecV1")?;
            let expected_content_hash = content_hash.clone();
            let expected_manifest = hex::encode(Sha256::digest(manifest_json.as_bytes()));
            let expected_trigger = hex::encode(Sha256::digest(trigger_spec_json.as_bytes()));
            let expected_policy = SandboxConfig::default().policy_bundle_id;
            let req = ZoneRequest::RunSandboxReplay {
                package_canonical: pkg_id.canonical(),
                content_hash,
                tarball_b64: encode_b64(tarball_bytes),
                manifest_json,
                trigger_spec_json,
                timeout_secs: timeout_secs.clamp(1, 10),
            };
            let req_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
            match self.client.call(req_id, &req).await? {
                ZoneResponse::SandboxReplayResult {
                    sandbox_result_json,
                    content_hash: echoed_content_hash,
                    manifest_sha256,
                    trigger_sha256,
                    policy_bundle_id,
                } => {
                    if !echoed_content_hash.is_empty()
                        && echoed_content_hash != expected_content_hash
                    {
                        bail!(
                            "sandbox replay binding mismatch: content hash {} != {}",
                            echoed_content_hash,
                            expected_content_hash
                        );
                    }
                    if !manifest_sha256.is_empty() && manifest_sha256 != expected_manifest {
                        bail!("sandbox replay binding mismatch: manifest digest");
                    }
                    if !trigger_sha256.is_empty() && trigger_sha256 != expected_trigger {
                        bail!("sandbox replay binding mismatch: trigger digest");
                    }
                    if !policy_bundle_id.is_empty() && policy_bundle_id != expected_policy {
                        bail!("sandbox replay binding mismatch: policy bundle");
                    }
                    serde_json::from_str::<SandboxResult>(&sandbox_result_json)
                        .context("decode SandboxResult from Zone 3")
                }
                ZoneResponse::Error { code, message } => {
                    bail!("Zone 3 sandbox replay returned error {code}: {message}")
                }
                other => bail!("unexpected Zone 3 response: {other:?}"),
            }
        })
    }
}

/// Build the Zone 3 replay executor from the same link-key/token environment
/// used by the sandbox backend.
pub fn from_env() -> Result<ZoneIpcReplayExecutor> {
    let addr = std::env::var("CREG_SANDBOX_IPC_ADDR").unwrap_or_else(|_| "127.0.0.1:19003".into());
    let endpoint = ZoneEndpoint::parse(&addr)?;
    let link_key = match std::env::var("CREG_SANDBOX_LINK_KEY") {
        Ok(raw) if !raw.trim().is_empty() => {
            ZoneLinkKey::from_hex(&raw).context("parse CREG_SANDBOX_LINK_KEY")?
        }
        _ => {
            let master = ZoneIpcToken::from_env("CREG_ZONE_IPC_TOKEN")
                .context("Zone 3 replay requires CREG_SANDBOX_LINK_KEY or CREG_ZONE_IPC_TOKEN")?;
            master.derive_link_key(ZoneId::Consensus, ZoneId::Sandbox)
        }
    };
    Ok(ZoneIpcReplayExecutor::new(
        ZoneIpcClient::with_link_key(ZoneId::Consensus, ZoneId::Sandbox, endpoint, link_key)
            .with_server_uid_policy(ServerUidPolicy::from_env(ZoneId::Consensus)?.as_ref()),
    ))
}
