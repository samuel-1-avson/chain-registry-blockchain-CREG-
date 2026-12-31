//! Zone 3 Isolated Sandbox Execution Daemon (`creg-sandboxd`, `ADR-018` Increment 6).
//!
//! Runs with ZERO consensus keys, ZERO Vault secrets, ZERO LLM API keys (`INV-01`),
//! and NO outbound network access in container deployments (`network_mode: none`).

use anyhow::{bail, Context, Result};
use common::{PackageId, PackageManifest};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;
use validator::kernel_sandbox::TriggerSpecV1;
use validator::sandbox::{run_with_config, SandboxConfig};
use zone_ipc::{
    decode_b64, enforce_zone_forbidden_env, PeerUidPolicy, ZoneCapabilitiesV1,
    ZoneCapabilityReportV1, ZoneEndpoint, ZoneId, ZoneIpcServer, ZoneKeyring, ZoneRequest,
    ZoneResponse, SANDBOX_FORBIDDEN_ENV,
};

pub fn parse_package_canonical(raw: &str) -> Result<PackageId> {
    let trimmed = raw.trim();
    let (ecosystem, rest) = trimmed
        .split_once(':')
        .context("canonical package id missing ecosystem ':'")?;
    let (name, version) = rest
        .rsplit_once('@')
        .context("canonical package id missing '@version'")?;
    if ecosystem.is_empty() || name.is_empty() || version.is_empty() {
        bail!("invalid canonical package id '{}'", raw);
    }
    Ok(PackageId::new(ecosystem, name, version))
}

const DEFAULT_INBOX_DIR: &str = "/var/lib/creg-sandbox/inbox";
const MAX_INBOX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

fn inbox_dir() -> PathBuf {
    PathBuf::from(
        std::env::var("CREG_SANDBOX_INBOX_DIR").unwrap_or_else(|_| DEFAULT_INBOX_DIR.to_string()),
    )
}

/// Read and verify one artifact from the shared inbox. The request can only
/// name a leaf file; traversal and absolute paths are rejected before opening.
fn read_inbox_artifact(artifact_ref: &str, content_hash: &str) -> Result<Vec<u8>> {
    let name = artifact_ref.trim();
    if name.is_empty()
        || Path::new(name).file_name().and_then(|v| v.to_str()) != Some(name)
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
    {
        bail!("invalid inbox artifact_ref '{}'", artifact_ref);
    }
    let path = inbox_dir().join(name);
    let metadata = std::fs::metadata(&path)
        .with_context(|| format!("inbox artifact '{}' is unavailable", path.display()))?;
    if !metadata.is_file() || metadata.len() > MAX_INBOX_ARTIFACT_BYTES {
        bail!(
            "inbox artifact '{}' is not a bounded regular file",
            path.display()
        );
    }
    let bytes = std::fs::read(&path)
        .with_context(|| format!("read inbox artifact '{}'", path.display()))?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(content_hash.trim()) {
        bail!(
            "inbox artifact content_hash mismatch: request {}, artifact {}",
            content_hash,
            actual
        );
    }
    let _ = std::fs::remove_file(&path);
    Ok(bytes)
}

/// How long an AI agent replay waits for its turn. The agent has 45 s in total
/// by default, so it is better told that the sandbox is busy.
const REPLAY_QUEUE_LIMIT: Duration = Duration::from_secs(5);

static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Run one package at a time, because runs share the network sinkhole. The
/// time limit starts when the package's turn comes, not while it waits.
async fn run_in_turn<T>(
    limit: Duration,
    run: impl Future<Output = T>,
) -> Result<T, tokio::time::error::Elapsed> {
    let _turn = TURN.lock().await;
    tokio::time::timeout(limit, run).await
}

pub async fn handle_sandbox_request(sender: ZoneId, req: ZoneRequest) -> ZoneResponse {
    match req {
        ZoneRequest::Health {} => ZoneResponse::Health {
            zone: ZoneId::Sandbox,
            status: "ok".into(),
        },
        ZoneRequest::Capabilities {} => {
            let status = validator::sandbox::engine_status().await;
            let mut available_engines = Vec::new();
            if validator::kernel_sandbox::detect_firecracker_ready().await {
                available_engines.push("firecracker".into());
            }
            if validator::kernel_sandbox::detect_nsjail_ready(None, None).await {
                available_engines.push("nsjail".into());
            }
            if status.dev_bypass {
                available_engines.push("dev-bypass".into());
            }
            let rootfs_configured = std::env::var("CREG_SANDBOX_ROOTFS_DIR")
                .or_else(|_| std::env::var("CREG_SANDBOX_ROOTFS"))
                .ok()
                .is_some_and(|v| !v.trim().is_empty());
            let report = ZoneCapabilityReportV1 {
                schema_version: 1,
                zone: ZoneId::Sandbox,
                status: "ok".into(),
                capabilities: ZoneCapabilitiesV1::Sandbox {
                    selected_engine: status.engine,
                    available_engines,
                    fallback_active: !status.isolated,
                    rootfs_configured,
                    max_timeout_secs: 10,
                    self_test_error: status.self_test_error,
                },
            };
            match serde_json::to_string(&report) {
                Ok(report_json) => ZoneResponse::Capabilities { report_json },
                Err(err) => ZoneResponse::Error {
                    code: 500,
                    message: format!("serialize sandbox capability report failed: {err}"),
                },
            }
        }
        ZoneRequest::RunSandboxReplay {
            package_canonical,
            content_hash,
            tarball_b64,
            manifest_json,
            trigger_spec_json,
            timeout_secs,
        } => {
            if !matches!(sender, ZoneId::Consensus | ZoneId::AgentRunner) {
                return ZoneResponse::Error {
                    code: 403,
                    message: format!("zone '{sender}' is not authorized to invoke sandbox replay"),
                };
            }
            let tarball = match decode_b64(&tarball_b64) {
                Ok(b) => b,
                Err(e) => {
                    return ZoneResponse::Error {
                        code: 400,
                        message: format!("invalid tarball_b64: {e}"),
                    }
                }
            };
            let actual_hash = hex::encode(Sha256::digest(&tarball));
            if !actual_hash.eq_ignore_ascii_case(content_hash.trim()) {
                return ZoneResponse::Error {
                    code: 400,
                    message: format!(
                        "sandbox replay content_hash mismatch: request {}, tarball {}",
                        content_hash, actual_hash
                    ),
                };
            }
            let pkg_id = match parse_package_canonical(&package_canonical) {
                Ok(id) => id,
                Err(e) => {
                    return ZoneResponse::Error {
                        code: 400,
                        message: e.to_string(),
                    }
                }
            };
            let manifest: PackageManifest = match serde_json::from_str(&manifest_json) {
                Ok(m) => m,
                Err(e) => {
                    return ZoneResponse::Error {
                        code: 400,
                        message: format!("invalid manifest_json: {e}"),
                    }
                }
            };
            let trigger_spec: TriggerSpecV1 = match serde_json::from_str(&trigger_spec_json) {
                Ok(t) => t,
                Err(e) => {
                    return ZoneResponse::Error {
                        code: 400,
                        message: format!("invalid trigger_spec_json: {e}"),
                    }
                }
            };
            let capped = Duration::from_secs(timeout_secs.clamp(1, 10));
            let config = SandboxConfig {
                timeout_secs: capped.as_secs(),
                trigger_spec: trigger_spec.clone(),
                bypass_cache: true,
                ..SandboxConfig::default()
            };
            let Ok(_turn) = tokio::time::timeout(REPLAY_QUEUE_LIMIT, TURN.lock()).await else {
                return ZoneResponse::Error {
                    code: 503,
                    message: "the sandbox is busy with another package; continue without a replay"
                        .into(),
                };
            };
            let res = tokio::time::timeout(
                capped.saturating_add(Duration::from_secs(2)),
                run_with_config(&pkg_id, &tarball, &manifest, config),
            )
            .await;

            match res {
                Ok(Ok(outcome)) => match serde_json::to_string(&outcome) {
                    Ok(sandbox_result_json) => {
                        let policy_bundle_id = SandboxConfig::default().policy_bundle_id;
                        ZoneResponse::SandboxReplayResult {
                            sandbox_result_json,
                            content_hash: actual_hash,
                            manifest_sha256: hex::encode(Sha256::digest(manifest_json.as_bytes())),
                            trigger_sha256: hex::encode(Sha256::digest(
                                trigger_spec_json.as_bytes(),
                            )),
                            policy_bundle_id,
                        }
                    }
                    Err(e) => ZoneResponse::Error {
                        code: 500,
                        message: format!("serialize SandboxResult failed: {e}"),
                    },
                },
                Ok(Err(e)) => ZoneResponse::Error {
                    code: 500,
                    message: format!("sandbox replay failed: {e:#}"),
                },
                Err(_) => ZoneResponse::Error {
                    code: 504,
                    message: format!("sandbox replay timed out after {}s", capped.as_secs()),
                },
            }
        }
        ZoneRequest::RunSandbox {
            package_canonical,
            content_hash,
            artifact_ref,
            manifest_json,
            policy_bundle_id,
            phase_plan_id,
            trigger_spec_json,
        } => {
            if !matches!(sender, ZoneId::Consensus | ZoneId::Operator) {
                return ZoneResponse::Error {
                    code: 403,
                    message: format!(
                        "zone '{sender}' is not authorized to invoke sandbox execution"
                    ),
                };
            }
            let pkg_id = match parse_package_canonical(&package_canonical) {
                Ok(id) => id,
                Err(e) => {
                    return ZoneResponse::Error {
                        code: 400,
                        message: e.to_string(),
                    }
                }
            };
            let manifest: PackageManifest = match serde_json::from_str(&manifest_json) {
                Ok(m) => m,
                Err(e) => {
                    return ZoneResponse::Error {
                        code: 400,
                        message: format!("invalid manifest_json: {e}"),
                    }
                }
            };
            let tarball = match read_inbox_artifact(&artifact_ref, &content_hash) {
                Ok(bytes) => bytes,
                Err(e) => {
                    return ZoneResponse::Error {
                        code: 400,
                        message: e.to_string(),
                    }
                }
            };
            let actual_hash = hex::encode(Sha256::digest(&tarball));
            let effective_policy = if policy_bundle_id.trim().is_empty() {
                SandboxConfig::default().policy_bundle_id
            } else {
                policy_bundle_id.clone()
            };
            // P4-06: a witness replay must run the exact trigger the prover
            // signed. Baseline callers omit the field and keep the default.
            let trigger_spec = match trigger_spec_json.as_deref() {
                Some(raw) if !raw.trim().is_empty() => {
                    match serde_json::from_str::<TriggerSpecV1>(raw) {
                        Ok(spec) => spec,
                        Err(e) => {
                            return ZoneResponse::Error {
                                code: 400,
                                message: format!("invalid trigger_spec_json: {e}"),
                            }
                        }
                    }
                }
                _ => TriggerSpecV1::default(),
            };
            let config = SandboxConfig {
                timeout_secs: 120,
                policy_bundle_id: effective_policy.clone(),
                trigger_spec,
                bypass_cache: true,
                ..SandboxConfig::default()
            };
            let res = run_in_turn(
                Duration::from_secs(120 + 60),
                run_with_config(&pkg_id, &tarball, &manifest, config),
            )
            .await;
            match res {
                Ok(Ok(outcome)) => match serde_json::to_string(&outcome) {
                    Ok(result_json) => ZoneResponse::SandboxRunResult {
                        result_json,
                        content_hash: actual_hash,
                        manifest_sha256: hex::encode(Sha256::digest(manifest_json.as_bytes())),
                        policy_bundle_id: effective_policy,
                        phase_plan_id,
                    },
                    Err(e) => ZoneResponse::Error {
                        code: 500,
                        message: format!("serialize SandboxResult failed: {e}"),
                    },
                },
                Ok(Err(e)) => ZoneResponse::Error {
                    code: 500,
                    message: format!("sandbox execution failed: {e:#}"),
                },
                Err(_) => ZoneResponse::Error {
                    code: 504,
                    message: "sandbox execution timed out after 180s".into(),
                },
            }
        }
        _ => ZoneResponse::Error {
            code: 403,
            message: "unsupported zone request in creg-sandboxd".into(),
        },
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    enforce_zone_forbidden_env(ZoneId::Sandbox, SANDBOX_FORBIDDEN_ENV)?;
    validator::kernel_sandbox::validate_sandbox_uid_isolation()?;

    let keyring = ZoneKeyring::from_env_for_zone(ZoneId::Sandbox)?;
    let bind_addr =
        std::env::var("CREG_SANDBOX_IPC_ADDR").unwrap_or_else(|_| "127.0.0.1:19003".into());
    let endpoint = ZoneEndpoint::parse(&bind_addr)?;
    let peer_policy = PeerUidPolicy::from_env(ZoneId::Sandbox)?;
    let server = ZoneIpcServer::bind_with_keyring_and_peer_policy(
        ZoneId::Sandbox,
        endpoint,
        keyring,
        peer_policy,
    )
    .await?;

    tracing::info!(ipc = %bind_addr, "Zone 3 creg-sandboxd online (INV-01 enforced)");
    // Run the engine self-test now, so its result is in the log and ready
    // before the validator asks for it.
    tokio::spawn(async {
        let status = validator::sandbox::engine_status().await;
        tracing::info!(
            engine = %status.engine,
            isolated = status.isolated,
            self_test_error = status.self_test_error.as_deref().unwrap_or("none"),
            "sandbox engine status"
        );
    });
    server
        .serve(|sender, req| Box::pin(handle_sandbox_request(sender, req)))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use zone_ipc::check_forbidden_env_map;

    #[test]
    fn parse_package_canonical_handles_scoped_and_invalid() {
        let scoped = parse_package_canonical("npm:@scope/pkg@1.2.3").unwrap();
        assert_eq!(scoped.ecosystem, "npm");
        assert_eq!(scoped.name, "@scope/pkg");
        assert_eq!(scoped.version, "1.2.3");

        let pypi = parse_package_canonical("pypi:requests@2.31.0").unwrap();
        assert_eq!(pypi.canonical(), "pypi:requests@2.31.0");

        assert!(parse_package_canonical("invalid").is_err());
        assert!(parse_package_canonical("npm:@scope/").is_err());
    }

    #[test]
    fn inv_01_sandbox_guard_blocks_all_forbidden_keys() {
        let clean = [("CREG_SANDBOX_ENGINE", "nsjail")];
        assert!(check_forbidden_env_map(ZoneId::Sandbox, &clean, SANDBOX_FORBIDDEN_ENV).is_ok());

        for &key in SANDBOX_FORBIDDEN_ENV {
            let poisoned = [(key, "secret-value")];
            assert!(
                check_forbidden_env_map(ZoneId::Sandbox, &poisoned, SANDBOX_FORBIDDEN_ENV).is_err()
            );
        }
    }

    #[tokio::test]
    async fn sandbox_replay_rejects_a_tarball_hash_mismatch() {
        let response = handle_sandbox_request(
            ZoneId::AgentRunner,
            ZoneRequest::RunSandboxReplay {
                package_canonical: "npm:foo@1.0.0".into(),
                content_hash: "00".repeat(32),
                tarball_b64: zone_ipc::encode_b64(b"not-the-hashed-bytes"),
                manifest_json: serde_json::to_string(&PackageManifest::default()).unwrap(),
                trigger_spec_json: serde_json::to_string(&TriggerSpecV1::default()).unwrap(),
                timeout_secs: 5,
            },
        )
        .await;
        match response {
            ZoneResponse::Error { code, message } => {
                assert_eq!(code, 400);
                assert!(message.contains("content_hash"), "{message}");
            }
            other => panic!("expected 400, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn packages_run_one_at_a_time_and_waiting_is_not_timed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        let run = || {
            run_in_turn(Duration::from_millis(900), async {
                assert_eq!(RUNNING.fetch_add(1, Ordering::SeqCst), 0, "runs overlap");
                tokio::time::sleep(Duration::from_millis(400)).await;
                RUNNING.fetch_sub(1, Ordering::SeqCst);
            })
        };
        // The fourth run starts after 1.2 s, later than its own limit.
        let (a, b, c, d) = tokio::join!(run(), run(), run(), run());
        assert!([a, b, c, d].iter().all(Result::is_ok));
    }

    #[tokio::test]
    async fn an_agent_replay_does_not_wait_behind_a_long_run() {
        let _running = TURN.lock().await;
        let tarball = b"package";
        let replay = handle_sandbox_request(
            ZoneId::AgentRunner,
            ZoneRequest::RunSandboxReplay {
                package_canonical: "npm:foo@1.0.0".into(),
                content_hash: hex::encode(Sha256::digest(tarball)),
                tarball_b64: zone_ipc::encode_b64(tarball),
                manifest_json: serde_json::to_string(&PackageManifest::default()).unwrap(),
                trigger_spec_json: serde_json::to_string(&TriggerSpecV1::default()).unwrap(),
                timeout_secs: 10,
            },
        );
        let response = tokio::time::timeout(Duration::from_secs(10), replay)
            .await
            .expect("the replay is refused well before the running package ends");
        assert!(matches!(response, ZoneResponse::Error { code: 503, .. }));
    }

    #[test]
    fn inbox_rejects_path_traversal() {
        assert!(read_inbox_artifact("../artifact", &"00".repeat(32)).is_err());
        assert!(read_inbox_artifact("/etc/passwd", &"00".repeat(32)).is_err());
    }

    #[tokio::test]
    async fn run_sandbox_blocks_gateway() {
        let response = handle_sandbox_request(
            ZoneId::Gateway,
            ZoneRequest::RunSandbox {
                package_canonical: "npm:foo@1.0.0".into(),
                content_hash: "00".repeat(32),
                artifact_ref: "artifact".into(),
                manifest_json: "{}".into(),
                policy_bundle_id: "test".into(),
                phase_plan_id: "plan".into(),
                trigger_spec_json: None,
            },
        )
        .await;
        match response {
            ZoneResponse::Error { code, .. } => assert_eq!(code, 403),
            other => panic!("expected 403, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sandbox_dispatch_blocks_gateway_and_answers_health() {
        let ok = handle_sandbox_request(ZoneId::AgentRunner, ZoneRequest::Health {}).await;
        assert_eq!(
            ok,
            ZoneResponse::Health {
                zone: ZoneId::Sandbox,
                status: "ok".into(),
            }
        );

        let denied = handle_sandbox_request(
            ZoneId::Gateway,
            ZoneRequest::RunSandboxReplay {
                package_canonical: "npm:foo@1.0.0".into(),
                content_hash: "00".repeat(32),
                tarball_b64: String::new(),
                manifest_json: "{}".into(),
                trigger_spec_json: "{}".into(),
                timeout_secs: 5,
            },
        )
        .await;
        assert!(matches!(denied, ZoneResponse::Error { code: 403, .. }));

        let cap = handle_sandbox_request(ZoneId::Operator, ZoneRequest::Capabilities {}).await;
        match cap {
            ZoneResponse::Capabilities { report_json } => {
                let parsed: ZoneCapabilityReportV1 = serde_json::from_str(&report_json).unwrap();
                assert_eq!(parsed.zone, ZoneId::Sandbox);
                let expected = validator::sandbox::engine_status().await;
                let ZoneCapabilitiesV1::Sandbox {
                    fallback_active,
                    max_timeout_secs: 10,
                    self_test_error,
                    ..
                } = parsed.capabilities
                else {
                    panic!("unexpected capabilities: {:?}", parsed.capabilities);
                };
                assert_eq!(fallback_active, !expected.isolated);
                assert_eq!(self_test_error, expected.self_test_error);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
