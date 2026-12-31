//! P4-06 (SBX-31): feature-flagged peer `TriggerWitnessV1` replay.
//!
//! A node that receives a signed witness must re-execute the declared
//! `TriggerSpecV1` itself instead of trusting the prover's assertion
//! (`INV-04`). This module wires the existing pieces into one bounded flow:
//!
//! 1. [`WitnessReplayGuard::preflight_and_reserve`] authenticates the prover,
//!    deduplicates the witness and reserves one of the two replay slots for
//!    the package version — before any sandbox work happens.
//! 2. The tarball is replayed through the **Zone 3 IPC** sandbox backend with
//!    the witness trigger, so package code never executes in the key-holding
//!    process.
//! 3. The returned `KernelBehaviorGraphV1` digest and violation codes are
//!    compared with the witness.
//! 4. [`WitnessReplayGuard::record_replay_outcome`] records the result (a
//!    non-reproducing witness becomes a bogus-witness penalty), and the guard
//!    is persisted through [`crate::chain_store::ChainStore`] so a restart
//!    cannot reset budgets or penalties.
//!
//! # Rollout
//!
//! The feature is off by default. `CREG_WITNESS_REPLAY=shadow` enables the
//! replay-and-record flow for diagnostics only: the returned
//! [`WitnessReplayReport`] is never fed into a vote, a block proposal or a
//! status transition, so enabling shadow mode cannot change consensus. The
//! promotion to a consensus input requires the P3-08 determinism study to
//! cover witness triggers (≥ 99 % graph-digest agreement across two hosts and
//! a two-week live shadow soak) plus an ADR-018 update; no `enforce` mode is
//! implemented here.

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use common::{
    sha256_hex, ConsensusParams, PackageManifest, TriggerSpecWireV1, TriggerWitnessV1, Validator,
};
use consensus::vote_v4::{WitnessPrecheckDecision, WitnessReplayGuard};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use tokio::sync::Mutex;
use validator::kernel_sandbox::TriggerSpecV1;
use validator::sandbox::SandboxResult;
use zone_ipc::{
    ServerUidPolicy, ZoneEndpoint, ZoneId, ZoneIpcClient, ZoneIpcToken, ZoneLinkKey, ZoneRequest,
    ZoneResponse,
};

/// Environment switch for the feature. Unset (the default) means off.
pub const WITNESS_REPLAY_ENV: &str = "CREG_WITNESS_REPLAY";

/// Phase-plan id echoed by the Zone 3 baseline executor.
pub const WITNESS_REPLAY_PHASE_PLAN_ID: &str = "creg-baseline-v1";

/// Bounded IPFS artifact size for witness replay (matches the sandbox inbox
/// cap used by `creg-sandboxd`).
pub const MAX_WITNESS_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// Bounded IPFS fetch timeout for witness replay.
pub const WITNESS_ARTIFACT_FETCH_TIMEOUT_SECS: u64 = 300;

/// Process-wide serialization of load → preflight → replay → record → save.
///
/// Replay is deliberately serialized: two witnesses for the same version must
/// not both observe a stale guard snapshot, and a replay (≤ 180 s) is rare
/// enough that serial execution is the stronger DoS bound. Nothing else in
/// this module takes a lock while holding this one.
static GUARD_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// Sanitized violation code that reflects a broken sandbox, not package
/// behaviour. Ignored when comparing (parity with
/// `validator::ai_agent::runner::replay_witness_without_llm`).
const SANDBOX_HEALTH_VIOLATION: &str = "KB-ROOTFS-DIGEST-MISMATCH";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessReplayMode {
    /// Feature off: no guard read/write, no sandbox work, no budget consumed.
    Off,
    /// Replay, compare, record and persist, but expose the result to an
    /// operator only. Never changes votes or block selection.
    Shadow,
}

impl WitnessReplayMode {
    /// Fail-closed parser: unknown values disable the feature.
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "shadow" | "1" | "on" | "true" | "enabled" => Self::Shadow,
            _ => Self::Off,
        }
    }

    pub fn from_env() -> Self {
        let raw = std::env::var(WITNESS_REPLAY_ENV).unwrap_or_default();
        let mode = Self::parse(&raw);
        if mode == Self::Off && !raw.trim().is_empty() {
            tracing::warn!(
                value = %raw,
                "unknown CREG_WITNESS_REPLAY value; witness replay stays off \
                 (only 'shadow' is implemented)"
            );
        }
        mode
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Shadow => "shadow",
        }
    }
}

/// Durable guard storage. Implemented for [`crate::chain_store::ChainStore`],
/// which already keeps the guard in `cf_meta` under a rebuild-safe key.
pub trait WitnessReplayGuardStore: Send + Sync {
    fn load_witness_replay_guard(&self) -> Result<WitnessReplayGuard>;
    fn save_witness_replay_guard(&self, guard: &WitnessReplayGuard) -> Result<()>;
}

impl WitnessReplayGuardStore for crate::chain_store::ChainStore {
    fn load_witness_replay_guard(&self) -> Result<WitnessReplayGuard> {
        crate::chain_store::ChainStore::load_witness_replay_guard(self)
    }

    fn save_witness_replay_guard(&self, guard: &WitnessReplayGuard) -> Result<()> {
        crate::chain_store::ChainStore::save_witness_replay_guard(self, guard)
    }
}

/// Minimal graph view a replay backend must return. Keeping it small lets
/// tests exercise the state machine without a Linux sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedWitnessGraph {
    pub canonical_digest: String,
    pub trigger_spec_sha256: String,
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessReplayObservation {
    pub engine: String,
    /// `None` means the sandbox ran but produced no kernel graph, so the
    /// witness cannot be confirmed or refuted.
    pub graph: Option<ObservedWitnessGraph>,
}

/// One sandbox replay transport. The production implementation is
/// [`Zone3WitnessReplayBackend`].
#[async_trait]
pub trait WitnessReplayBackend: Send + Sync {
    async fn replay(
        &self,
        package_canonical: &str,
        content_hash: &str,
        tarball: &[u8],
        manifest: &PackageManifest,
        policy_bundle_id: &str,
        trigger_spec: &TriggerSpecWireV1,
    ) -> Result<WitnessReplayObservation>;

    fn name(&self) -> &'static str;
}

/// Zone 3 IPC backend: writes the tarball by reference into the shared inbox,
/// asks `creg-sandboxd` to run it with the witness trigger, verifies every
/// binding the daemon echoes, and removes the local artifact.
pub struct Zone3WitnessReplayBackend {
    client: ZoneIpcClient,
    inbox_dir: PathBuf,
}

impl Zone3WitnessReplayBackend {
    pub fn new(client: ZoneIpcClient, inbox_dir: impl Into<PathBuf>) -> Self {
        Self {
            client,
            inbox_dir: inbox_dir.into(),
        }
    }

    /// Uses the same link-key/token environment as the validator's Zone 3
    /// backend (`CREG_SANDBOX_IPC_ADDR`, `CREG_SANDBOX_LINK_KEY` or
    /// `CREG_ZONE_IPC_TOKEN`, `CREG_SANDBOX_INBOX_DIR`).
    pub fn from_env() -> Result<Self> {
        let addr =
            std::env::var("CREG_SANDBOX_IPC_ADDR").unwrap_or_else(|_| "127.0.0.1:19003".into());
        let endpoint = ZoneEndpoint::parse(&addr)?;
        let link_key = match std::env::var("CREG_SANDBOX_LINK_KEY") {
            Ok(raw) if !raw.trim().is_empty() => {
                ZoneLinkKey::from_hex(&raw).context("parse CREG_SANDBOX_LINK_KEY")?
            }
            _ => {
                let master = ZoneIpcToken::from_env("CREG_ZONE_IPC_TOKEN").context(
                    "witness replay requires CREG_SANDBOX_LINK_KEY or CREG_ZONE_IPC_TOKEN",
                )?;
                master.derive_link_key(ZoneId::Consensus, ZoneId::Sandbox)
            }
        };
        let inbox = std::env::var("CREG_SANDBOX_INBOX_DIR")
            .unwrap_or_else(|_| "/var/lib/creg-sandbox/inbox".into());
        let server_uids = ServerUidPolicy::from_env(ZoneId::Consensus)?;
        Ok(Self::new(
            ZoneIpcClient::with_link_key(ZoneId::Consensus, ZoneId::Sandbox, endpoint, link_key)
                .with_server_uid_policy(server_uids.as_ref()),
            inbox,
        ))
    }

    fn artifact_path(&self, content_hash: &str) -> PathBuf {
        self.inbox_dir.join(content_hash)
    }

    fn write_artifact(&self, content_hash: &str, bytes: &[u8]) -> Result<PathBuf> {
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
impl WitnessReplayBackend for Zone3WitnessReplayBackend {
    async fn replay(
        &self,
        package_canonical: &str,
        content_hash: &str,
        tarball: &[u8],
        manifest: &PackageManifest,
        policy_bundle_id: &str,
        trigger_spec: &TriggerSpecWireV1,
    ) -> Result<WitnessReplayObservation> {
        if policy_bundle_id.trim().is_empty() {
            bail!("witness replay requires a non-empty policy bundle id");
        }
        let actual_content_hash = hex::encode(Sha256::digest(tarball));
        if !actual_content_hash.eq_ignore_ascii_case(content_hash.trim()) {
            bail!(
                "witness artifact content hash {} does not match the expected {}",
                actual_content_hash,
                content_hash
            );
        }
        let manifest_json =
            serde_json::to_string(manifest).context("serialize package manifest")?;
        let expected_manifest = sha256_hex(manifest_json.as_bytes());
        let trigger_spec_json =
            serde_json::to_string(trigger_spec).context("serialize witness trigger spec")?;
        // `creg-sandboxd` hashes the parsed `TriggerSpecV1`; derive the same
        // value locally so a daemon that ignored the trigger is detected.
        let parsed_trigger: TriggerSpecV1 =
            serde_json::from_str(&trigger_spec_json).context("round-trip witness trigger spec")?;
        let expected_trigger_sha256 = parsed_trigger.canonical_sha256();

        let _turn = validator::sandbox_backend::zone3_run_turn().await;
        let path = self.write_artifact(content_hash, tarball)?;
        let request = ZoneRequest::RunSandbox {
            package_canonical: package_canonical.to_string(),
            content_hash: content_hash.trim().to_string(),
            artifact_ref: content_hash.trim().to_string(),
            manifest_json,
            policy_bundle_id: policy_bundle_id.to_string(),
            phase_plan_id: WITNESS_REPLAY_PHASE_PLAN_ID.to_string(),
            trigger_spec_json: Some(trigger_spec_json),
        };
        // Packages wait for this turn, so a silent sandbox must not hold it.
        let result = tokio::time::timeout(
            validator::sandbox_backend::ZONE3_RUN_TIMEOUT,
            self.client.call(zone_ipc::next_request_id(), &request),
        )
        .await;
        let _ = std::fs::remove_file(&path);
        match result
            .context("Zone 3 witness replay did not finish in time")?
            .context("Zone 3 witness replay request failed")?
        {
            ZoneResponse::SandboxRunResult {
                result_json,
                content_hash: echoed_content_hash,
                manifest_sha256,
                policy_bundle_id: echoed_policy,
                phase_plan_id,
            } => {
                if !echoed_content_hash.eq_ignore_ascii_case(content_hash.trim()) {
                    bail!("Zone 3 witness replay content binding mismatch");
                }
                if manifest_sha256 != expected_manifest {
                    bail!("Zone 3 witness replay manifest binding mismatch");
                }
                if echoed_policy.trim() != policy_bundle_id.trim() {
                    bail!("Zone 3 witness replay policy bundle binding mismatch");
                }
                if phase_plan_id != WITNESS_REPLAY_PHASE_PLAN_ID {
                    bail!("Zone 3 witness replay phase plan binding mismatch");
                }
                let result: SandboxResult =
                    serde_json::from_str(&result_json).context("parse Zone 3 sandbox result")?;
                let graph = match result.kernel_graph.as_ref() {
                    None => None,
                    Some(graph) => {
                        if !graph
                            .trigger_spec_sha256
                            .eq_ignore_ascii_case(&expected_trigger_sha256)
                        {
                            bail!("Zone 3 witness replay did not apply the witness trigger");
                        }
                        Some(ObservedWitnessGraph {
                            canonical_digest: graph.canonical_digest(),
                            trigger_spec_sha256: graph.trigger_spec_sha256.clone(),
                            violations: graph
                                .violations
                                .iter()
                                .map(|violation| violation.code.as_str().to_string())
                                .collect(),
                        })
                    }
                };
                Ok(WitnessReplayObservation {
                    engine: result.metrics.engine_used,
                    graph,
                })
            }
            ZoneResponse::Error { code, message } => {
                bail!("Zone 3 witness replay returned error {code}: {message}")
            }
            other => bail!("unexpected Zone 3 witness replay response: {other:?}"),
        }
    }

    fn name(&self) -> &'static str {
        "zone3-ipc"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessReplayStatus {
    /// `CREG_WITNESS_REPLAY` is unset/off.
    Disabled,
    /// Preflight rejected the witness (bad target, inactive prover, bad
    /// signature, budget exhausted). Bogus penalties, if any, were persisted.
    Rejected,
    /// A previous identical replay already reproduced the witness.
    CachedReproduced,
    /// A previous identical replay already failed to reproduce the witness.
    CachedNotReproduced,
    /// The replay matched the witness graph digest and violation codes.
    Reproduced,
    /// The replay ran and contradicted the witness.
    NotReproduced,
    /// The sandbox produced no kernel graph, so the witness is neither
    /// confirmed nor refuted. No outcome is recorded.
    Inconclusive,
    /// The sandbox or the artifact was unavailable. No outcome is recorded.
    Unavailable,
}

impl WitnessReplayStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Rejected => "rejected",
            Self::CachedReproduced => "cached_reproduced",
            Self::CachedNotReproduced => "cached_not_reproduced",
            Self::Reproduced => "reproduced",
            Self::NotReproduced => "not_reproduced",
            Self::Inconclusive => "inconclusive",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessReplayReport {
    pub status: WitnessReplayStatus,
    pub witness_digest: String,
    pub graph_digest: Option<String>,
    pub observed_violations: Vec<String>,
    pub replays_used: usize,
    pub backend: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy)]
pub struct WitnessReplayTarget<'a> {
    pub package_canonical: &'a str,
    pub content_hash: &'a str,
}

#[derive(Debug, Clone, Copy)]
pub struct WitnessReplayArtifact<'a> {
    pub tarball: &'a [u8],
    pub manifest: &'a PackageManifest,
}

/// Replay orchestrator. Holds only configuration; the guard is loaded from and
/// saved to the durable store on every review, under [`GUARD_LOCK`].
pub struct PeerWitnessReplay {
    mode: WitnessReplayMode,
    backend: Option<Arc<dyn WitnessReplayBackend>>,
    policy_bundle_id: String,
}

impl PeerWitnessReplay {
    /// Explicitly disabled service (no backend required).
    pub fn disabled() -> Self {
        Self {
            mode: WitnessReplayMode::Off,
            backend: None,
            policy_bundle_id: String::new(),
        }
    }

    /// Test/embedding constructor.
    pub fn with_backend(
        mode: WitnessReplayMode,
        backend: Arc<dyn WitnessReplayBackend>,
        policy_bundle_id: impl Into<String>,
    ) -> Self {
        Self {
            mode,
            backend: Some(backend),
            policy_bundle_id: policy_bundle_id.into(),
        }
    }

    /// Build from `CREG_WITNESS_REPLAY`. Off by default; when shadow is
    /// selected the Zone 3 IPC credentials are required up front so a
    /// misconfigured node fails closed instead of half-running the feature.
    pub fn from_env() -> Result<Self> {
        let mode = WitnessReplayMode::from_env();
        if mode == WitnessReplayMode::Off {
            return Ok(Self::disabled());
        }
        let backend = Arc::new(Zone3WitnessReplayBackend::from_env()?);
        Ok(Self::with_backend(
            mode,
            backend,
            validator::sandbox::SandboxConfig::default().policy_bundle_id,
        ))
    }

    pub fn mode(&self) -> WitnessReplayMode {
        self.mode
    }

    pub fn policy_bundle_id(&self) -> &str {
        &self.policy_bundle_id
    }

    /// Preflight → reserve → replay → compare → record → persist.
    ///
    /// Errors are reserved for the local store/configuration: a rejected
    /// witness, a sandbox failure or a contradictory replay is a report, not
    /// an error. The guard is saved after every mutation, including a failed
    /// preflight (bogus penalty) and the reservation that precedes the
    /// sandbox call, so a crash cannot reset replay budgets.
    #[allow(clippy::too_many_arguments)]
    pub async fn review(
        &self,
        store: &dyn WitnessReplayGuardStore,
        witness: &TriggerWitnessV1,
        target: WitnessReplayTarget<'_>,
        validators: &[Validator],
        height: u64,
        params: &ConsensusParams,
        artifact: WitnessReplayArtifact<'_>,
    ) -> Result<WitnessReplayReport> {
        let witness_digest = witness.canonical_digest();
        if self.mode == WitnessReplayMode::Off {
            return Ok(WitnessReplayReport {
                status: WitnessReplayStatus::Disabled,
                witness_digest,
                graph_digest: None,
                observed_violations: Vec::new(),
                replays_used: 0,
                backend: "none".into(),
                detail: format!("{WITNESS_REPLAY_ENV} is not set to 'shadow'"),
            });
        }
        let Some(backend) = self.backend.as_ref() else {
            bail!("witness replay is enabled without a replay backend");
        };
        let _serial = GUARD_LOCK.lock().await;
        let mut guard = store.load_witness_replay_guard()?;

        let decision = guard.preflight_and_reserve(
            witness,
            target.package_canonical,
            target.content_hash,
            Some(self.policy_bundle_id.as_str()),
            validators,
            height,
            params,
        );
        let decision = match decision {
            Ok(decision) => decision,
            Err(error) => {
                let detail = format!("{error:#}");
                // `preflight_and_reserve` records a bogus penalty before it
                // fails; persist it so the penalty survives a restart.
                store.save_witness_replay_guard(&guard)?;
                return Ok(WitnessReplayReport {
                    status: WitnessReplayStatus::Rejected,
                    witness_digest,
                    graph_digest: None,
                    observed_violations: Vec::new(),
                    replays_used: guard.replays_used(target.package_canonical, target.content_hash),
                    backend: backend.name().into(),
                    detail,
                });
            }
        };

        let (witness_digest, replays_used) = match decision {
            WitnessPrecheckDecision::CachedResult {
                witness_digest,
                reproduced,
            } => {
                return Ok(WitnessReplayReport {
                    status: if reproduced {
                        WitnessReplayStatus::CachedReproduced
                    } else {
                        WitnessReplayStatus::CachedNotReproduced
                    },
                    witness_digest,
                    graph_digest: None,
                    observed_violations: Vec::new(),
                    replays_used: guard.replays_used(target.package_canonical, target.content_hash),
                    backend: backend.name().into(),
                    detail: "identical witness already replayed; cached outcome reused".into(),
                });
            }
            WitnessPrecheckDecision::RunReplay { witness_digest } => {
                // Persist the reservation before executing anything. A crash
                // during the replay must not hand the budget back.
                store.save_witness_replay_guard(&guard)?;
                let replays_used =
                    guard.replays_used(target.package_canonical, target.content_hash);
                (witness_digest, replays_used)
            }
        };

        let expected_manifest_sha256 = manifest_sha256(artifact.manifest)?;
        if !witness
            .manifest_sha256
            .trim()
            .eq_ignore_ascii_case(&expected_manifest_sha256)
        {
            guard.record_replay_outcome(witness, false);
            store.save_witness_replay_guard(&guard)?;
            return Ok(WitnessReplayReport {
                status: WitnessReplayStatus::NotReproduced,
                witness_digest,
                graph_digest: None,
                observed_violations: Vec::new(),
                replays_used,
                backend: backend.name().into(),
                detail: format!(
                    "witness manifest digest {} does not match the committed manifest {}",
                    witness.manifest_sha256, expected_manifest_sha256
                ),
            });
        }

        let actual_content_hash = hex::encode(Sha256::digest(artifact.tarball));
        if !actual_content_hash.eq_ignore_ascii_case(target.content_hash.trim()) {
            return Ok(WitnessReplayReport {
                status: WitnessReplayStatus::Unavailable,
                witness_digest,
                graph_digest: None,
                observed_violations: Vec::new(),
                replays_used,
                backend: backend.name().into(),
                detail: format!(
                    "replay artifact hashes to {} but the witness targets {}",
                    actual_content_hash, target.content_hash
                ),
            });
        }

        let observation = match backend
            .replay(
                target.package_canonical,
                target.content_hash,
                artifact.tarball,
                artifact.manifest,
                self.policy_bundle_id.as_str(),
                &witness.trigger_spec,
            )
            .await
        {
            Ok(observation) => observation,
            Err(error) => {
                return Ok(WitnessReplayReport {
                    status: WitnessReplayStatus::Unavailable,
                    witness_digest,
                    graph_digest: None,
                    observed_violations: Vec::new(),
                    replays_used,
                    backend: backend.name().into(),
                    detail: format!("sandbox replay unavailable: {error:#}"),
                });
            }
        };

        let Some(graph) = observation.graph else {
            return Ok(WitnessReplayReport {
                status: WitnessReplayStatus::Inconclusive,
                witness_digest,
                graph_digest: None,
                observed_violations: Vec::new(),
                replays_used,
                backend: backend.name().into(),
                detail: format!(
                    "sandbox engine '{}' produced no kernel graph; witness not evaluated",
                    observation.engine
                ),
            });
        };

        let mismatch = compare_observation(witness, &graph);
        let reproduced = mismatch.is_none();
        guard.record_replay_outcome(witness, reproduced);
        store.save_witness_replay_guard(&guard)?;
        Ok(WitnessReplayReport {
            status: if reproduced {
                WitnessReplayStatus::Reproduced
            } else {
                WitnessReplayStatus::NotReproduced
            },
            witness_digest,
            graph_digest: Some(graph.canonical_digest.clone()),
            observed_violations: graph.violations.clone(),
            replays_used,
            backend: backend.name().into(),
            detail: mismatch.unwrap_or_else(|| {
                format!(
                    "replay reproduced graph {} and every claimed violation code",
                    graph.canonical_digest
                )
            }),
        })
    }
}

/// `sha256` over the same canonical manifest encoding the validator pipeline
/// uses for `TriggerWitnessV1.manifest_sha256`.
pub fn manifest_sha256(manifest: &PackageManifest) -> Result<String> {
    let encoded = serde_json::to_vec(manifest).context("serialize package manifest")?;
    Ok(sha256_hex(&encoded))
}

/// `None` when the replay confirms the witness, otherwise a human-readable
/// reason. Parity with the validator's zero-LLM replay:
/// * the graph digest must match exactly (it commits to the trigger hash,
///   phase coverage and every normalised event);
/// * every claimed violation code must be present;
/// * `KB-ROOTFS-DIGEST-MISMATCH` is a sandbox-health signal, never evidence.
fn compare_observation(witness: &TriggerWitnessV1, graph: &ObservedWitnessGraph) -> Option<String> {
    if !graph
        .canonical_digest
        .trim()
        .eq_ignore_ascii_case(witness.graph_canonical_digest.trim())
    {
        return Some(format!(
            "graph digest mismatch: witness {}, replay {}",
            witness.graph_canonical_digest.trim(),
            graph.canonical_digest.trim()
        ));
    }
    let observed: HashSet<&str> = graph
        .violations
        .iter()
        .map(|code| code.trim())
        .filter(|code| *code != SANDBOX_HEALTH_VIOLATION)
        .collect();
    let mut missing: Vec<&str> = witness
        .observed_violations
        .iter()
        .map(|code| code.trim())
        .filter(|code| !code.is_empty() && !observed.contains(code))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    if !missing.is_empty() {
        return Some(format!(
            "replay did not reproduce violation code(s): {}",
            missing.join(", ")
        ));
    }
    None
}

/// Fetch and hash-check the committed artifact for an operator-triggered
/// review. Kept here so the API handler and future consensus callers share one
/// bounded path.
pub async fn fetch_witness_artifact(
    ipfs_cid: &str,
    ipfs_url: &str,
    expected_content_hash: &str,
) -> Result<Vec<u8>> {
    let bytes = crate::ipfs_fetch::fetch_ipfs_bounded(
        ipfs_cid,
        ipfs_url,
        MAX_WITNESS_ARTIFACT_BYTES,
        WITNESS_ARTIFACT_FETCH_TIMEOUT_SECS,
    )
    .await?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(expected_content_hash.trim()) {
        bail!(
            "fetched witness artifact hashes to {} but the record commits to {}",
            actual,
            expected_content_hash
        );
    }
    Ok(bytes)
}

/// The sandbox inbox must be a directory the node can write and sandboxd can
/// read. Exposed for deployment checks next to the P4-03 two-container gate.
pub fn default_witness_inbox() -> PathBuf {
    PathBuf::from("/var/lib/creg-sandbox/inbox")
}

/// True when `path` is a safe leaf under the inbox (same rule as the P4-02
/// backend).
pub fn is_safe_witness_artifact_ref(path: &str) -> bool {
    !path.is_empty()
        && Path::new(path).file_name().and_then(|value| value.to_str()) == Some(path)
        && !path.contains('/')
        && !path.contains('\\')
        && path != "."
        && path != ".."
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::crypto::SigningKey;
    use common::MAX_WITNESS_REPLAYS_PER_PACKAGE;
    use consensus::vote_v4::WitnessReplayGuardStateV1;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BUNDLE: &str = "creg-policy-test-bundle";
    const PACKAGE: &str = "npm:witness-test@1.0.0";

    fn test_params(activation_height: Option<u64>) -> ConsensusParams {
        ConsensusParams {
            consensus_encoding: Some("phase-c-v1".into()),
            block_time_seconds: 5,
            vote_timeout_ms: 5_000,
            quorum_percentage: 67,
            min_validator_stake_wei: "0".into(),
            min_publisher_stake_wei: "0".into(),
            unbonding_period_seconds: 604_800,
            slash_penalty_low_bp: 500,
            slash_penalty_medium_bp: 2_500,
            slash_penalty_critical_bp: 10_000,
            max_validators: 50,
            namespace_authority_activation_height: None,
            namespace_authority_policies: vec![],
            hybrid_signature_activation_height: activation_height,
            vote_v4_quorum: None,
        }
    }

    fn validator_pair(id: &str, seed: u8) -> (Validator, SigningKey) {
        let ed_seed = [seed; 32];
        let ed_sk = SigningKey::from_ed25519_seed(&ed_seed);
        let validator = Validator {
            id: id.into(),
            alias: id.into(),
            pubkey: ed_sk.public_key().to_hex(),
            eth_address: format!("0x{seed:040x}"),
            stake: 1_000,
            reputation: 100,
            status: "active".into(),
            ..Default::default()
        };
        (validator, ed_sk)
    }

    struct Fixture {
        validators: Vec<Validator>,
        signer: SigningKey,
        params: ConsensusParams,
        manifest: PackageManifest,
        tarball: Vec<u8>,
        content_hash: String,
    }

    impl Fixture {
        fn new() -> Self {
            let (validator, signer) = validator_pair("witness-prover", 7);
            let manifest = PackageManifest::default();
            let tarball = b"deterministic-witness-artifact".to_vec();
            let content_hash = hex::encode(Sha256::digest(&tarball));
            Self {
                validators: vec![validator],
                signer,
                params: test_params(None),
                manifest,
                tarball,
                content_hash,
            }
        }

        fn target(&self) -> WitnessReplayTarget<'_> {
            WitnessReplayTarget {
                package_canonical: PACKAGE,
                content_hash: &self.content_hash,
            }
        }

        fn artifact(&self) -> WitnessReplayArtifact<'_> {
            WitnessReplayArtifact {
                tarball: &self.tarball,
                manifest: &self.manifest,
            }
        }

        fn witness(
            &self,
            graph_digest: &str,
            codes: &[&str],
            clock_offset: i64,
        ) -> TriggerWitnessV1 {
            let mut witness = TriggerWitnessV1 {
                schema_version: 1,
                package_canonical: PACKAGE.into(),
                content_hash: self.content_hash.clone(),
                manifest_sha256: manifest_sha256(&self.manifest).unwrap(),
                sandbox_policy_bundle_id: BUNDLE.into(),
                trigger_spec: TriggerSpecWireV1 {
                    schema_version: 1,
                    env_overrides: Default::default(),
                    clock_offset_secs: clock_offset,
                    entry_function: None,
                    args: Vec::new(),
                },
                observed_violations: codes.iter().map(|code| code.to_string()).collect(),
                graph_canonical_digest: normalize_digest(graph_digest),
                witness_prover_id: self.validators[0].id.clone(),
                prover_key_id: String::new(),
                prover_signature: String::new(),
                prover_pq_signature: None,
            };
            witness.sign_with(&self.signer).unwrap();
            witness
        }
    }

    #[derive(Default)]
    struct MemoryGuardStore {
        state: std::sync::Mutex<Option<WitnessReplayGuardStateV1>>,
        saves: AtomicUsize,
    }

    impl MemoryGuardStore {
        fn guard(&self) -> WitnessReplayGuard {
            match self.state.lock().unwrap().as_ref() {
                None => WitnessReplayGuard::new(),
                Some(state) => WitnessReplayGuard::restore(state).unwrap(),
            }
        }
    }

    impl WitnessReplayGuardStore for MemoryGuardStore {
        fn load_witness_replay_guard(&self) -> Result<WitnessReplayGuard> {
            Ok(self.guard())
        }

        fn save_witness_replay_guard(&self, guard: &WitnessReplayGuard) -> Result<()> {
            self.saves.fetch_add(1, Ordering::SeqCst);
            *self.state.lock().unwrap() = Some(guard.snapshot());
            Ok(())
        }
    }

    struct FakeBackend {
        calls: AtomicUsize,
        observation: std::sync::Mutex<Option<WitnessReplayObservation>>,
        error: std::sync::Mutex<Option<String>>,
        triggers: std::sync::Mutex<Vec<TriggerSpecWireV1>>,
    }

    impl FakeBackend {
        fn new(observation: WitnessReplayObservation) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                observation: std::sync::Mutex::new(Some(observation)),
                error: std::sync::Mutex::new(None),
                triggers: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn failing(message: &str) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                observation: std::sync::Mutex::new(None),
                error: std::sync::Mutex::new(Some(message.into())),
                triggers: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl WitnessReplayBackend for FakeBackend {
        async fn replay(
            &self,
            _package_canonical: &str,
            _content_hash: &str,
            _tarball: &[u8],
            _manifest: &PackageManifest,
            _policy_bundle_id: &str,
            trigger_spec: &TriggerSpecWireV1,
        ) -> Result<WitnessReplayObservation> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.triggers.lock().unwrap().push(trigger_spec.clone());
            if let Some(error) = self.error.lock().unwrap().clone() {
                bail!("{error}");
            }
            Ok(self
                .observation
                .lock()
                .unwrap()
                .clone()
                .expect("fake observation configured"))
        }

        fn name(&self) -> &'static str {
            "fake"
        }
    }

    fn observation(graph_digest: &str, codes: &[&str]) -> WitnessReplayObservation {
        WitnessReplayObservation {
            engine: "fake-nsjail".into(),
            graph: Some(ObservedWitnessGraph {
                canonical_digest: normalize_digest(graph_digest),
                trigger_spec_sha256: String::new(),
                violations: codes.iter().map(|code| code.to_string()).collect(),
            }),
        }
    }

    /// Witnesses require a 64-char hex digest; tests use short labels.
    fn normalize_digest(raw: &str) -> String {
        if raw.len() == 64 {
            raw.to_string()
        } else {
            raw.repeat(32)
        }
    }

    fn service(backend: Arc<FakeBackend>) -> PeerWitnessReplay {
        PeerWitnessReplay::with_backend(WitnessReplayMode::Shadow, backend, BUNDLE)
    }

    async fn review(
        service: &PeerWitnessReplay,
        store: &MemoryGuardStore,
        fixture: &Fixture,
        witness: &TriggerWitnessV1,
    ) -> WitnessReplayReport {
        service
            .review(
                store,
                witness,
                fixture.target(),
                &fixture.validators,
                10,
                &fixture.params,
                fixture.artifact(),
            )
            .await
            .unwrap()
    }

    #[test]
    fn mode_parsing_is_fail_closed() {
        assert_eq!(WitnessReplayMode::parse(""), WitnessReplayMode::Off);
        assert_eq!(WitnessReplayMode::parse("0"), WitnessReplayMode::Off);
        assert_eq!(WitnessReplayMode::parse("off"), WitnessReplayMode::Off);
        assert_eq!(WitnessReplayMode::parse("enforce"), WitnessReplayMode::Off);
        assert_eq!(WitnessReplayMode::parse("nonsense"), WitnessReplayMode::Off);
        assert_eq!(
            WitnessReplayMode::parse("shadow"),
            WitnessReplayMode::Shadow
        );
        assert_eq!(
            WitnessReplayMode::parse(" SHADOW "),
            WitnessReplayMode::Shadow
        );
        assert_eq!(WitnessReplayMode::parse("1"), WitnessReplayMode::Shadow);
    }

    #[tokio::test]
    async fn disabled_mode_never_reads_the_guard_or_runs_the_sandbox() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::new(observation("aa", &["KB-CANARY-EXFIL"])));
        let store = MemoryGuardStore::default();
        let witness = fixture.witness("aa", &["KB-CANARY-EXFIL"], 0);
        let service = PeerWitnessReplay::with_backend(
            WitnessReplayMode::Off,
            Arc::clone(&backend) as Arc<dyn WitnessReplayBackend>,
            BUNDLE,
        );
        let report = review(&service, &store, &fixture, &witness).await;
        assert_eq!(report.status, WitnessReplayStatus::Disabled);
        assert_eq!(backend.calls(), 0);
        assert_eq!(store.saves.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.guard().replays_used(PACKAGE, &fixture.content_hash),
            0
        );
    }

    #[tokio::test]
    async fn reproduced_witness_is_recorded_and_the_cache_skips_the_second_replay() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::new(observation(
            "cc",
            &["KB-CANARY-EXFIL", "KB-NET-UNDECLARED"],
        )));
        let store = MemoryGuardStore::default();
        let witness = fixture.witness("cc", &["KB-CANARY-EXFIL"], 86_400);
        let service = service(Arc::clone(&backend));

        let first = review(&service, &store, &fixture, &witness).await;
        assert_eq!(first.status, WitnessReplayStatus::Reproduced);
        assert_eq!(first.replays_used, 1);
        assert_eq!(first.graph_digest, Some(normalize_digest("cc")));
        assert_eq!(backend.calls(), 1);
        assert_eq!(
            backend.triggers.lock().unwrap()[0].clock_offset_secs,
            86_400,
            "the witness trigger must be the one replayed"
        );

        let second = review(&service, &store, &fixture, &witness).await;
        assert_eq!(second.status, WitnessReplayStatus::CachedReproduced);
        assert_eq!(
            backend.calls(),
            1,
            "cached outcome must not re-run the sandbox"
        );

        // A fresh store from the persisted snapshot behaves the same.
        let restarted = MemoryGuardStore {
            state: std::sync::Mutex::new(store.state.lock().unwrap().clone()),
            saves: AtomicUsize::new(0),
        };
        let after_restart = review(&service, &restarted, &fixture, &witness).await;
        assert_eq!(after_restart.status, WitnessReplayStatus::CachedReproduced);
        assert_eq!(backend.calls(), 1);
    }

    #[tokio::test]
    async fn graph_digest_mismatch_records_a_bogus_witness_and_caches_the_negative() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::new(observation("dd", &["KB-CANARY-EXFIL"])));
        let store = MemoryGuardStore::default();
        let witness = fixture.witness("cc", &["KB-CANARY-EXFIL"], 0);
        let service = service(Arc::clone(&backend));

        let report = review(&service, &store, &fixture, &witness).await;
        assert_eq!(report.status, WitnessReplayStatus::NotReproduced);
        assert!(report.detail.contains("graph digest mismatch"));
        assert_eq!(store.guard().bogus_count("witness-prover"), 1);

        let cached = review(&service, &store, &fixture, &witness).await;
        assert_eq!(cached.status, WitnessReplayStatus::CachedNotReproduced);
        assert_eq!(backend.calls(), 1);
    }

    #[tokio::test]
    async fn missing_violation_code_is_not_reproduced_even_with_a_matching_digest() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::new(observation("cc", &["KB-NET-UNDECLARED"])));
        let store = MemoryGuardStore::default();
        let witness = fixture.witness("cc", &["KB-CANARY-EXFIL"], 0);
        let service = service(Arc::clone(&backend));

        let report = review(&service, &store, &fixture, &witness).await;
        assert_eq!(report.status, WitnessReplayStatus::NotReproduced);
        assert!(report.detail.contains("KB-CANARY-EXFIL"));
        assert_eq!(store.guard().bogus_count("witness-prover"), 1);
    }

    #[tokio::test]
    async fn replay_budget_is_two_distinct_witnesses_per_package_version() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::new(observation("cc", &["KB-CANARY-EXFIL"])));
        let store = MemoryGuardStore::default();
        let service = service(Arc::clone(&backend));

        for offset in [0, 60] {
            let report = review(
                &service,
                &store,
                &fixture,
                &fixture.witness("cc", &["KB-CANARY-EXFIL"], offset),
            )
            .await;
            assert_eq!(report.status, WitnessReplayStatus::Reproduced);
        }
        assert_eq!(
            store.guard().replays_used(PACKAGE, &fixture.content_hash),
            MAX_WITNESS_REPLAYS_PER_PACKAGE
        );

        let exhausted = review(
            &service,
            &store,
            &fixture,
            &fixture.witness("cc", &["KB-CANARY-EXFIL"], 120),
        )
        .await;
        assert_eq!(exhausted.status, WitnessReplayStatus::Rejected);
        assert!(exhausted.detail.contains("budget exhausted"));
        assert_eq!(backend.calls(), MAX_WITNESS_REPLAYS_PER_PACKAGE);
    }

    #[tokio::test]
    async fn foreign_package_is_rejected_and_the_bogus_penalty_survives_a_restart() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::new(observation("cc", &["KB-CANARY-EXFIL"])));
        let store = MemoryGuardStore::default();
        let mut witness = fixture.witness("cc", &["KB-CANARY-EXFIL"], 0);
        witness.package_canonical = "npm:someone-else@1.0.0".into();
        witness.sign_with(&fixture.signer).unwrap();
        let service = service(Arc::clone(&backend));

        let report = review(&service, &store, &fixture, &witness).await;
        assert_eq!(report.status, WitnessReplayStatus::Rejected);
        assert!(report.detail.contains("target mismatch"));
        assert_eq!(backend.calls(), 0);

        let restarted = MemoryGuardStore {
            state: std::sync::Mutex::new(store.state.lock().unwrap().clone()),
            saves: AtomicUsize::new(0),
        };
        assert_eq!(restarted.guard().bogus_count("witness-prover"), 1);
    }

    #[tokio::test]
    async fn sandbox_failure_is_unavailable_and_keeps_the_reserved_slot() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::failing("sandboxd disconnected"));
        let store = MemoryGuardStore::default();
        let witness = fixture.witness("cc", &["KB-CANARY-EXFIL"], 0);
        let service = service(Arc::clone(&backend));

        let report = review(&service, &store, &fixture, &witness).await;
        assert_eq!(report.status, WitnessReplayStatus::Unavailable);
        assert!(report.detail.contains("sandboxd disconnected"));
        assert_eq!(
            store.guard().replays_used(PACKAGE, &fixture.content_hash),
            1
        );
        assert_eq!(store.guard().bogus_count("witness-prover"), 0);

        // The failure did not cache an outcome, so a retry is allowed and
        // consumes the second (final) slot.
        let retry = review(&service, &store, &fixture, &witness).await;
        assert_eq!(retry.status, WitnessReplayStatus::Unavailable);
        assert_eq!(
            store.guard().replays_used(PACKAGE, &fixture.content_hash),
            2
        );
    }

    #[tokio::test]
    async fn missing_kernel_graph_is_inconclusive_without_recording_an_outcome() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::new(WitnessReplayObservation {
            engine: "fake-none".into(),
            graph: None,
        }));
        let store = MemoryGuardStore::default();
        let witness = fixture.witness("cc", &["KB-CANARY-EXFIL"], 0);
        let service = service(Arc::clone(&backend));

        let report = review(&service, &store, &fixture, &witness).await;
        assert_eq!(report.status, WitnessReplayStatus::Inconclusive);
        assert_eq!(store.guard().bogus_count("witness-prover"), 0);
        let again = review(&service, &store, &fixture, &witness).await;
        assert_eq!(again.status, WitnessReplayStatus::Inconclusive);
        assert_eq!(backend.calls(), 2, "no cached outcome was recorded");
    }

    #[tokio::test]
    async fn manifest_mismatch_is_a_bogus_witness_without_running_the_sandbox() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::new(observation("cc", &["KB-CANARY-EXFIL"])));
        let store = MemoryGuardStore::default();
        let mut witness = fixture.witness("cc", &["KB-CANARY-EXFIL"], 0);
        witness.manifest_sha256 = "bb".repeat(32);
        witness.sign_with(&fixture.signer).unwrap();
        let service = service(Arc::clone(&backend));

        let report = review(&service, &store, &fixture, &witness).await;
        assert_eq!(report.status, WitnessReplayStatus::NotReproduced);
        assert!(report.detail.contains("manifest digest"));
        assert_eq!(backend.calls(), 0);
        assert_eq!(store.guard().bogus_count("witness-prover"), 1);
    }

    #[tokio::test]
    async fn artifact_mismatch_is_unavailable_without_recording_an_outcome() {
        let fixture = Fixture::new();
        let backend = Arc::new(FakeBackend::new(observation("cc", &["KB-CANARY-EXFIL"])));
        let store = MemoryGuardStore::default();
        let witness = fixture.witness("cc", &["KB-CANARY-EXFIL"], 0);
        let service = service(Arc::clone(&backend));
        let wrong_tarball = b"not-the-committed-artifact".to_vec();

        let report = service
            .review(
                &store,
                &witness,
                fixture.target(),
                &fixture.validators,
                10,
                &fixture.params,
                WitnessReplayArtifact {
                    tarball: &wrong_tarball,
                    manifest: &fixture.manifest,
                },
            )
            .await
            .unwrap();
        assert_eq!(report.status, WitnessReplayStatus::Unavailable);
        assert!(report.detail.contains("hashes to"));
        assert_eq!(backend.calls(), 0);
        assert_eq!(store.guard().bogus_count("witness-prover"), 0);
        assert_eq!(
            store.guard().replays_used(PACKAGE, &fixture.content_hash),
            1
        );
    }

    #[tokio::test]
    async fn chain_store_round_trips_the_guard_through_the_supported_api() {
        let fixture = Fixture::new();
        let directory = tempfile::tempdir().unwrap();
        let chain = crate::chain_store::ChainStore::open(directory.path()).unwrap();
        let backend = Arc::new(FakeBackend::new(observation("cc", &["KB-CANARY-EXFIL"])));
        let service = service(Arc::clone(&backend));
        let witness = fixture.witness("cc", &["KB-CANARY-EXFIL"], 0);

        let report = service
            .review(
                &chain,
                &witness,
                fixture.target(),
                &fixture.validators,
                10,
                &fixture.params,
                fixture.artifact(),
            )
            .await
            .unwrap();
        assert_eq!(report.status, WitnessReplayStatus::Reproduced);

        let persisted = WitnessReplayGuardStore::load_witness_replay_guard(&chain).unwrap();
        assert_eq!(persisted.replays_used(PACKAGE, &fixture.content_hash), 1);

        let mut guard = WitnessReplayGuard::new();
        guard.record_replay_outcome(&witness, false);
        WitnessReplayGuardStore::save_witness_replay_guard(&chain, &guard).unwrap();
        let reloaded = WitnessReplayGuardStore::load_witness_replay_guard(&chain).unwrap();
        assert_eq!(reloaded.bogus_count("witness-prover"), 1);
    }

    fn sandbox_result(trigger_spec_sha256: String) -> validator::sandbox::SandboxResult {
        use validator::kernel_sandbox::{
            ExecutionTier, KernelBehaviorGraphV1, KernelViolation, KernelViolationCode,
        };
        use validator::sandbox::{SandboxMetrics, SandboxResult};

        SandboxResult {
            findings: Vec::new(),
            observed_network_hosts: Vec::new(),
            observed_fs_writes: Vec::new(),
            observed_process_spawns: Vec::new(),
            kernel_graph: Some(KernelBehaviorGraphV1 {
                schema_version: 2,
                tier: ExecutionTier::Tier2Nsjail,
                trigger_spec_sha256,
                processes: Vec::new(),
                files_written: Vec::new(),
                overlay_added: Vec::new(),
                overlay_modified: Vec::new(),
                network_events: Vec::new(),
                memory_anomalies: Vec::new(),
                kernel_escapes: Vec::new(),
                canary_exfiltrations: Vec::new(),
                violations: vec![KernelViolation {
                    code: KernelViolationCode::KbCanaryExfil,
                    severity: common::FindingSeverity::Critical,
                    subject: "canary".into(),
                    detail: "deterministic test violation".into(),
                }],
                coverage: Default::default(),
            }),
            metrics: SandboxMetrics {
                engine_used: "nsjail".into(),
                ..Default::default()
            },
        }
    }

    /// End-to-end IPC check: the backend sends `RunSandbox` with the witness
    /// trigger, verifies the echo bindings, and rejects a daemon that did not
    /// apply the trigger.
    #[tokio::test]
    async fn zone3_backend_carries_the_witness_trigger_and_checks_bindings() {
        use zone_ipc::{ZoneEndpoint, ZoneIpcClient, ZoneIpcServer, ZoneIpcToken};

        let token = ZoneIpcToken::generate();
        let address: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server =
            ZoneIpcServer::bind(ZoneId::Sandbox, ZoneEndpoint::Tcp(address), token.clone())
                .await
                .unwrap();
        let endpoint = server.local_endpoint().unwrap();
        tokio::spawn(server.serve(|_sender, request| {
            Box::pin(async move {
                match request {
                    ZoneRequest::RunSandbox {
                        content_hash,
                        manifest_json,
                        policy_bundle_id,
                        phase_plan_id,
                        trigger_spec_json,
                        ..
                    } => {
                        let raw = trigger_spec_json.expect("witness trigger must be sent");
                        let spec: TriggerSpecV1 = serde_json::from_str(&raw).unwrap();
                        assert_eq!(spec.clock_offset_secs, 86_400);
                        let result = sandbox_result(spec.canonical_sha256());
                        ZoneResponse::SandboxRunResult {
                            result_json: serde_json::to_string(&result).unwrap(),
                            content_hash,
                            manifest_sha256: sha256_hex(manifest_json.as_bytes()),
                            policy_bundle_id,
                            phase_plan_id,
                        }
                    }
                    other => ZoneResponse::Error {
                        code: 400,
                        message: format!("unexpected request: {other:?}"),
                    },
                }
            })
        }));

        let inbox = tempfile::tempdir().unwrap();
        let client = ZoneIpcClient::new(ZoneId::Consensus, ZoneId::Sandbox, endpoint, token);
        let backend = Zone3WitnessReplayBackend::new(client, inbox.path());
        let manifest = PackageManifest::default();
        let tarball = b"zone3-witness-artifact".to_vec();
        let content_hash = hex::encode(Sha256::digest(&tarball));
        let trigger = TriggerSpecWireV1 {
            schema_version: 1,
            clock_offset_secs: 86_400,
            ..Default::default()
        };

        let observation = backend
            .replay(
                PACKAGE,
                &content_hash,
                &tarball,
                &manifest,
                BUNDLE,
                &trigger,
            )
            .await
            .unwrap();
        assert_eq!(observation.engine, "nsjail");
        let graph = observation.graph.expect("kernel graph");
        assert_eq!(graph.violations, vec!["KB-CANARY-EXFIL".to_string()]);
        assert_eq!(graph.trigger_spec_sha256, {
            let parsed: TriggerSpecV1 =
                serde_json::from_str(&serde_json::to_string(&trigger).unwrap()).unwrap();
            parsed.canonical_sha256()
        });
    }

    #[tokio::test]
    async fn zone3_backend_rejects_a_daemon_that_did_not_apply_the_trigger() {
        use zone_ipc::{ZoneEndpoint, ZoneIpcClient, ZoneIpcServer, ZoneIpcToken};

        let token = ZoneIpcToken::generate();
        let address: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server =
            ZoneIpcServer::bind(ZoneId::Sandbox, ZoneEndpoint::Tcp(address), token.clone())
                .await
                .unwrap();
        let endpoint = server.local_endpoint().unwrap();
        tokio::spawn(server.serve(|_sender, request| {
            Box::pin(async move {
                match request {
                    ZoneRequest::RunSandbox {
                        content_hash,
                        manifest_json,
                        policy_bundle_id,
                        phase_plan_id,
                        ..
                    } => {
                        let result = sandbox_result("00".repeat(32));
                        ZoneResponse::SandboxRunResult {
                            result_json: serde_json::to_string(&result).unwrap(),
                            content_hash,
                            manifest_sha256: sha256_hex(manifest_json.as_bytes()),
                            policy_bundle_id,
                            phase_plan_id,
                        }
                    }
                    other => ZoneResponse::Error {
                        code: 400,
                        message: format!("unexpected request: {other:?}"),
                    },
                }
            })
        }));

        let inbox = tempfile::tempdir().unwrap();
        let client = ZoneIpcClient::new(ZoneId::Consensus, ZoneId::Sandbox, endpoint, token);
        let backend = Zone3WitnessReplayBackend::new(client, inbox.path());
        let manifest = PackageManifest::default();
        let tarball = b"zone3-witness-artifact".to_vec();
        let content_hash = hex::encode(Sha256::digest(&tarball));
        let error = backend
            .replay(
                PACKAGE,
                &content_hash,
                &tarball,
                &manifest,
                BUNDLE,
                &TriggerSpecWireV1 {
                    schema_version: 1,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("did not apply the witness trigger"),
            "{error:#}"
        );
    }
}
