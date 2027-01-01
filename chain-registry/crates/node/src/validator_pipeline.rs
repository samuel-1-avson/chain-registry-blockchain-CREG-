// crates/node/src/validator_pipeline.rs
// Drives packages from pending pool through VRF → 3-stage validation →
// PBFT consensus → writes finalised Transaction to the channel.

use crate::vote_v4_round::RoundDecision;
use crate::{
    finalized_tx::FinalizedTxSender,
    state::{PackageRound, VotedOn},
    NodeState,
};
use chrono::Utc;
use common::{ChainRecord, PackageStatus, PublishRequest, Transaction, ValidatorVote};
use consensus::{aggregate_evidence_votes, EvidenceVoteOutcome};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{interval, Duration};

const POLL_INTERVAL_SECS: u64 = 1;
const VOTE_POLL_MS: u64 = 500;
/// Attempts per package when the sandbox cannot run it, and the pause between
/// them. Together they cover a sandbox container that is restarting.
const MAX_SANDBOX_ATTEMPTS: u32 = 4;
const SANDBOX_RETRY_SECS: u64 = 30;
/// Longest time `creg-sandboxd` spends on one package.
const SANDBOX_PACKAGE_LIMIT_SECS: u64 = 180;
/// Queued packages a vote round waits for before it is reported as late.
const MAX_QUEUED_PACKAGES_PER_ROUND: u64 = 3;

pub async fn run(
    state: Arc<RwLock<NodeState>>,
    tx_out: FinalizedTxSender,
    p2p_handle: crate::p2p::P2PHandle,
) {
    let mut ticker = interval(Duration::from_secs(POLL_INTERVAL_SECS));
    tracing::info!("Validator pipeline started");

    // Deterministic vote delivery. Gossipsub is a probabilistic mesh, so a
    // validator that is not grafted onto `creg/v1/votes` never sees a peer's
    // vote and the round times out short of quorum even though every peer
    // approved (observed as `votes=2 ... quorum=3` across a 4-validator fleet).
    // Blocks survive that because they also re-sync over HTTP; votes had no
    // second path until now. Receivers dedupe by validator, so the overlap with
    // gossipsub costs nothing.
    let http_vote_gossip = {
        let peers = state.read().await.config.peers.clone();
        let enabled = http_vote_fanout_enabled();
        match http_vote_fanout_peers(&peers, enabled) {
            Some(peers) => {
                tracing::info!(
                    peers = peers.len(),
                    "HTTP vote fan-out enabled (deterministic vote delivery)"
                );
                Some(Arc::new(crate::gossip::Gossip::new(peers)))
            }
            None => {
                tracing::info!(
                    configured = peers.len(),
                    enabled,
                    "HTTP vote fan-out disabled; evidence votes rely on gossipsub only"
                );
                None
            }
        }
    };

    let mut running = RunningPackages::new();
    loop {
        ticker.tick().await;
        if let Err(e) = tick(
            Arc::clone(&state),
            &tx_out,
            p2p_handle.clone(),
            http_vote_gossip.clone(),
            &mut running,
        )
        .await
        {
            tracing::error!("Validator pipeline error: {}", e);
        }
    }
}

/// `CREG_HTTP_VOTE_FANOUT` — default on; set to `0`/`false`/`off`/`no` to
/// disable when gossipsub alone is trusted for the deployment.
fn http_vote_fanout_enabled() -> bool {
    match std::env::var("CREG_HTTP_VOTE_FANOUT") {
        Ok(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        Err(_) => true,
    }
}

/// Peers above which HTTP vote fan-out is off: full fan-out is quadratic and
/// does not scale to a large validator set (gossipsub carries those).
const HTTP_VOTE_FANOUT_MAX_PEERS: usize = 64;

/// Decide the exact peer list to push votes to, or `None` to stay on gossipsub.
///
/// Pure so the policy is testable: disabled, no peers, or a set too large for
/// full fan-out all yield `None`.
fn http_vote_fanout_peers(peers: &[String], enabled: bool) -> Option<Vec<String>> {
    if !enabled {
        return None;
    }
    let mut seen = HashSet::new();
    let urls: Vec<String> = peers
        .iter()
        .map(|peer| peer.trim().trim_end_matches('/').to_string())
        .filter(|peer| !peer.is_empty())
        .filter(|peer| seen.insert(peer.clone()))
        .collect();
    if urls.is_empty() || urls.len() > HTTP_VOTE_FANOUT_MAX_PEERS {
        return None;
    }
    Some(urls)
}

/// Tasks of the packages being processed, by canonical name.
pub(crate) type RunningPackages = HashMap<String, tokio::task::JoinHandle<()>>;

/// Start every package that is ready, without waiting for any of them: a vote
/// round can stay open for minutes, and peers may need this validator's vote on
/// the next package meanwhile.
pub(crate) async fn tick(
    state: Arc<RwLock<NodeState>>,
    tx_out: &FinalizedTxSender,
    p2p_handle: crate::p2p::P2PHandle,
    http_vote_gossip: Option<Arc<crate::gossip::Gossip>>,
    running: &mut RunningPackages,
) -> anyhow::Result<()> {
    for (canonical, task) in running.extract_if(|_, task| task.is_finished()) {
        if let Err(e) = task.await {
            tracing::error!("Package task for {canonical} panicked: {e}");
        }
    }

    // Observer nodes sync validator-set state from L1 but do not run local
    // validation. Draining the pending pool here would remove submissions with
    // no chain record, so `GET /v1/packages/:canonical` would 404 immediately.
    if !state.read().await.config.is_validator {
        return Ok(());
    }

    let pending: Vec<PublishRequest> = {
        let mut s = state.write().await;
        s.pending_pool
            .ready_for_validation(|canonical| running.contains_key(canonical))
    };

    if pending.is_empty() {
        return Ok(());
    }
    tracing::info!("Pipeline processing {} package(s)", pending.len());

    for req in pending {
        let canonical = req.id.canonical();
        let state = Arc::clone(&state);
        let sender = tx_out.clone();
        let p2p_handle = p2p_handle.clone();
        let http_vote_gossip = http_vote_gossip.clone();
        let task = tokio::spawn(async move {
            process_package(state, req, sender, p2p_handle, http_vote_gossip.as_deref()).await;
        });
        running.insert(canonical, task);
    }
    Ok(())
}

/// Whether a stored block already holds this package, so its vote round has
/// nothing left to decide. Storing the block retires the pending entry and
/// clears the votes. Both signs are needed: a quarantined package keeps its
/// chain record when it is submitted again, but is pending then.
pub(crate) fn retired_by_a_block(state: &NodeState, canonical: &str, content_hash: &str) -> bool {
    !state.pending_pool.contains(canonical)
        && matches!(
            state.chain.get_package(canonical),
            Ok(Some(record)) if record.content_hash == content_hash
                && record.status != common::PackageStatus::Pending
        )
}

/// When a vote round is reported as late. With a separate sandbox container
/// each validator checks one package at a time, in its own order, so peers may
/// be busy with the other pending packages before they vote on this one.
fn vote_round_limit_secs(vote_timeout_secs: u64, other_pending: usize, one_at_a_time: bool) -> u64 {
    if !one_at_a_time {
        return vote_timeout_secs;
    }
    let queued = (other_pending as u64).min(MAX_QUEUED_PACKAGES_PER_ROUND);
    vote_timeout_secs.saturating_add(queued * SANDBOX_PACKAGE_LIMIT_SECS)
}

/// Unix time until which an undecided package is kept: when the publisher's
/// authorization expires, because blocks refuse the package from then on. The
/// cap is for legacy submissions, whose expiry admission does not check.
fn keep_undecided_until(publisher_expires_at: u64, now: i64) -> i64 {
    i64::try_from(publisher_expires_at)
        .unwrap_or(i64::MAX)
        .min(now.saturating_add(crate::package_admission::MAX_PUBLISHER_PROOF_LIFETIME_SECS))
}

/// The request that replaced `req`, with other content or a later
/// authorization. The pending entry and the round then belong to it.
fn replacement<'a>(state: &'a NodeState, req: &PublishRequest) -> Option<&'a PublishRequest> {
    let pending = &state.pending_pool.get(&req.id.canonical())?.request;
    let same = pending.content_hash == req.content_hash
        && pending.publisher_expires_at == req.publisher_expires_at;
    (!same).then_some(pending)
}

fn was_replaced(state: &NodeState, req: &PublishRequest) -> bool {
    replacement(state, req).is_some()
}

/// Digest of a v4 authorization, which votes are bound to. Otherwise empty.
pub(crate) fn authorization_digest(req: &PublishRequest) -> String {
    if req.publisher_authorization_version == 4 {
        common::PublisherAuthorizationV1::from_publish_request(req)
            .authorization_digest(&req.id, &req.content_hash)
    } else {
        String::new()
    }
}

/// The votes, chain tip and validator set that a round was last checked with.
pub(crate) type CheckedRound = Option<(u64, u64, Arc<common::ValidatorSet>)>;

/// Whether anything a round's outcome depends on changed since the last call.
/// Checking a round verifies all its signatures, too costly to repeat for
/// every waiting package twice a second.
pub(crate) fn has_news(
    state: &NodeState,
    round: &PackageRound,
    checked: &mut CheckedRound,
) -> bool {
    let revision = round.revision();
    let tip = state.chain.tip_height().unwrap_or(0);
    let validators = state.validator_set_snapshot.load_full();
    let unchanged = checked.as_ref().is_some_and(|last| {
        last.0 == revision && last.1 == tip && Arc::ptr_eq(&last.2, &validators)
    });
    *checked = Some((revision, tip, validators));
    !unchanged
}

/// After a sandbox fault, keep the package for another attempt. Returns false
/// when the error is about the package itself or the attempts are used up.
fn retry_after_sandbox_fault(
    pool: &mut crate::pending_pool::PendingPool,
    canonical: &str,
    error: &anyhow::Error,
) -> bool {
    if error
        .downcast_ref::<validator::sandbox_backend::SandboxFault>()
        .is_none()
    {
        return false;
    }
    let delay = chrono::Duration::seconds(SANDBOX_RETRY_SECS as i64);
    let Some(attempt) = pool.retry_later(canonical, MAX_SANDBOX_ATTEMPTS, delay) else {
        return false;
    };
    tracing::warn!(
        "Sandbox could not run {canonical} (attempt {attempt} of {MAX_SANDBOX_ATTEMPTS}); \
         retrying in {SANDBOX_RETRY_SECS}s: {error:#}"
    );
    true
}

/// Limits the packages that are downloaded and checked at once. One that waits
/// for votes holds no permit.
pub(crate) static PIPELINE_SEMAPHORE: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| {
        let permits = std::env::var("CREG_MAX_CONCURRENT_VALIDATIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| (n.get() * 2).max(4))
                    .unwrap_or(16)
            });
        tracing::info!(
            "Initializing validator pipeline semaphore with {} concurrent permits",
            permits
        );
        Arc::new(tokio::sync::Semaphore::new(permits))
    });

async fn process_package(
    state: Arc<RwLock<NodeState>>,
    req: PublishRequest,
    tx_out: FinalizedTxSender,
    p2p_handle: crate::p2p::P2PHandle,
    http_vote_gossip: Option<&crate::gossip::Gossip>,
) {
    let permit = match PIPELINE_SEMAPHORE.acquire().await {
        Ok(permit) => permit,
        Err(e) => {
            tracing::error!("Failed to acquire pipeline semaphore permit: {}", e);
            return;
        }
    };

    let canonical = req.id.canonical();
    tracing::info!("Processing {}", canonical);

    let ipfs_url = {
        let s = state.read().await;
        s.config.ipfs_url.clone()
    };

    // ── Fetch tarball from IPFS ───────────────────────────────────────────────
    let mut tarball = match fetch_from_ipfs(&req.ipfs_cid, &ipfs_url).await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("IPFS fetch failed for {}: {}", canonical, e);
            cleanup(&state, &req).await;
            return;
        }
    };

    if tarball.is_empty() {
        tracing::error!("Empty tarball received for {} — rejecting", canonical);
        cleanup(&state, &req).await;
        return;
    }

    // ── 2.5. Decrypt if shielded ──────────────────────────────────────────────
    if req.shielded {
        let Some(bundle) = &req.key_bundle else {
            tracing::warn!(
                canonical = %canonical,
                "Dropping shielded submission {} with missing key_bundle (VNA-01)",
                canonical
            );
            cleanup(&state, &req).await;
            return;
        };
        tracing::info!("Decrypting shielded package: {}", canonical);
        match decrypt_shielded(&tarball, bundle, &state).await {
            Ok(decrypted) => {
                tarball = decrypted;
            }
            Err(e) => {
                tracing::error!("Decryption failed for {}: {}", canonical, e);
                cleanup(&state, &req).await;
                return;
            }
        }
    }

    // ── Verify content hash (never auto-emit Transaction::Revoke on pre-vote mismatch, VNA-01) ──
    let actual = common::sha256_hex(&tarball);
    if let Some(reason) = precheck_fetched_tarball_drop_reason(
        req.shielded,
        req.key_bundle.is_some(),
        &req.content_hash,
        &actual,
    ) {
        tracing::warn!(
            canonical = %canonical,
            declared = %req.content_hash,
            actual = %actual,
            "Dropping unverified submission {}: {} (no automatic Transaction::Revoke)",
            canonical,
            reason
        );
        cleanup(&state, &req).await;
        return;
    }

    let (
        is_validator,
        node_id,
        privkey_opt,
        evidence_inputs,
        assigned_validator_count,
        admitted_committee,
        chain_id,
        genesis_hash,
    ) = {
        let s = state.read().await;
        // Publisher history and previous version, read at a height every
        // validator agrees on rather than at this node's tip (HI-12).
        let evidence_inputs = crate::evidence_inputs::evidence_inputs(&s.chain, &req);
        let genesis_hash = if !s.config.network_genesis_hash.is_empty() {
            s.config.network_genesis_hash.clone()
        } else {
            s.chain
                .get_block_by_height(0)
                .ok()
                .flatten()
                .map(|b| b.hash())
                .unwrap_or_default()
        };
        (
            s.config.is_validator,
            s.config.node_id.clone(),
            s.config.validator_privkey.clone(),
            evidence_inputs,
            s.validator_set.validators.len(),
            s.pending_pool.get_committee(&canonical).cloned(),
            s.config.chain_id.clone(),
            genesis_hash,
        )
    };

    // === CANONICAL COMMITTEE ASSIGNMENT ===
    // Admission persists the assignment. Do not recompute a second sampling
    // predicate here: that previously allowed a validator to be mandatory in
    // the recorded committee but ineligible for the expensive analysis.
    let committee = match admitted_committee {
        Some(committee) => committee,
        None => match compute_hybrid_committee(&state, &canonical, &req.content_hash).await {
            Ok(committee) => committee,
            Err(error) => {
                tracing::error!("No validator set to assign {}: {}", canonical, error);
                cleanup(&state, &req).await;
                return;
            }
        },
    };
    // A committee that claims a transition certificate must be reproducible
    // from that exact persisted certificate. Do not fall back to the mutable
    // current validator set: doing so would make fork/replay substitution
    // possible after a rotation.
    if !committee.validator_snapshot_certificate_hash.is_empty() {
        let verified = {
            let s = state.read().await;
            let expected_selection_randomness =
                s.chain
                    .get_block_by_hash(&committee.validator_snapshot_anchor_block_hash)
                    .ok()
                    .flatten()
                    .filter(|block| block.hash() == committee.validator_snapshot_anchor_block_hash)
                    .map(|block| {
                        block.header.vrf_output.unwrap_or_else(|| {
                            committee.validator_snapshot_anchor_block_hash.clone()
                        })
                    });
            expected_selection_randomness
                .as_deref()
                .and_then(|expected_selection_randomness| {
                    crate::validator_set_history::committee_authority_at(
                        &s.config.data_dir,
                        committee.validator_snapshot_height,
                        &s.validator_set_bootstrap,
                    )
                    .ok()
                    .flatten()
                    .filter(|snapshot| {
                        crate::package_admission::verify_analysis_committee_assignment(
                            snapshot,
                            &canonical,
                            &req.content_hash,
                            expected_selection_randomness,
                            &committee,
                        )
                        .is_ok()
                    })
                })
                .is_some()
        };
        if !verified {
            tracing::error!(
                canonical = %canonical,
                "Rejecting package with an invalid certified committee assignment"
            );
            cleanup(&state, &req).await;
            return;
        }
    }
    {
        let mut sw = state.write().await;
        sw.pending_pool
            .set_analysis_committee(&canonical, committee.clone());
        sw.package_committees
            .insert(canonical.clone(), committee.clone());
    }

    let is_mandatory = committee
        .members
        .iter()
        .take(committee.effective_size.max(committee.size) as usize)
        .any(|member| member == &node_id);

    // === LARGE-SCALE ANALYSIS SAMPLING (critical for 10k+ validators) ===
    // We only run the expensive full pipeline (IPFS fetch already done + sandbox etc.)
    // on a subset of validators. The rest will rely on evidence votes gossiped by
    // the selected analyzers.
    let should_analyze = is_validator && is_mandatory;

    let (
        vote,
        pgp_fingerprint,
        findings,
        analysis_bundles,
        evidence_digest,
        deterministic_risk,
        ml_model_version,
        semantic_vote,
    ) = if should_analyze {
        if let Some(privkey) = privkey_opt.as_ref() {
            tracing::info!(
                "[Consensus] Running FULL analysis for {} (set size: {}, this node selected)",
                canonical,
                assigned_validator_count
            );
            let evidence_inputs = match evidence_inputs {
                Ok(inputs) => inputs,
                Err(e) => {
                    tracing::error!(
                        "Cannot read the agreed publication history for {}: {:#}",
                        canonical,
                        e
                    );
                    cleanup(&state, &req).await;
                    return;
                }
            };
            match validator::validate_package_with_reputation(
                &req,
                &tarball,
                privkey,
                evidence_inputs.previous_manifest.as_ref(),
                None,
                evidence_inputs.reputation.as_ref(),
            )
            .await
            {
                Ok(res) => {
                    let evidence_digest = res.deterministic_risk.evidence_digest.clone();
                    let deterministic_risk = res.deterministic_risk.to_common_summary();
                    let ml_model_version = if res.ml_model_version.trim().is_empty() {
                        ml_validator::DeepScanner::default().model_version()
                    } else {
                        res.ml_model_version.clone()
                    };
                    (
                        res.vote,
                        res.pgp_fingerprint,
                        res.findings,
                        res.analysis_bundles.to_refs(),
                        evidence_digest,
                        deterministic_risk,
                        ml_model_version,
                        res.semantic_vote,
                    )
                }
                Err(e) => {
                    let retrying = {
                        let mut s = state.write().await;
                        retry_after_sandbox_fault(&mut s.pending_pool, &canonical, &e)
                    };
                    if retrying {
                        return;
                    }
                    tracing::error!("Validation error for {}: {}", canonical, e);
                    cleanup(&state, &req).await;
                    return;
                }
            }
        } else {
            tracing::error!(
                "[Consensus] Validator node missing private key — cannot analyze {}",
                canonical
            );
            cleanup(&state, &req).await;
            return;
        }
    } else {
        // Non-validator nodes should NOT cast votes — they observe consensus
        // results from validators but do not participate in the vote.
        tracing::info!(
            "[Consensus] Node is NOT a validator — not participating in consensus for {}",
            canonical
        );
        cleanup(&state, &req).await;
        return;
    };

    // Sampling guard moved earlier; the expensive validate_package is now guarded by `should_analyze`.

    // Peers keep one round per package name, so a vote on the old content would
    // end up among those on the new one.
    let replaced = was_replaced(&*state.read().await, &req);
    if replaced {
        tracing::info!("{canonical} was submitted with other content; not voting on the old one");
        cleanup(&state, &req).await;
        return;
    }

    // ── Generate our own signature (validators only) ──────────────────────────
    // Non-validators skipped consensus steps already; guard here defensively.
    let privkey_str = match privkey_opt.as_ref() {
        Some(k) => k,
        None => {
            tracing::warn!("No validator key — skipping signing for {}", canonical);
            cleanup(&state, &req).await;
            return;
        }
    };

    let publisher_authorization_digest = authorization_digest(&req);

    let (signing_key, validator_pubkey) = {
        use common::crypto::SigningKey;
        let key_bytes = match hex::decode(privkey_str) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!("Invalid validator key hex for {}: {}", canonical, e);
                cleanup(&state, &req).await;
                return;
            }
        };
        let key_arr: [u8; 32] = match key_bytes.try_into() {
            Ok(a) => a,
            Err(_) => {
                tracing::error!("Validator key must be 32 bytes for {}", canonical);
                cleanup(&state, &req).await;
                return;
            }
        };
        let signing_key = SigningKey::from_ed25519_seed(&key_arr);
        let validator_pubkey = signing_key.public_key().to_hex();
        (signing_key, validator_pubkey)
    };

    let our_sig = {
        let approved = matches!(vote, ValidatorVote::Approve);
        let scanner_profile_digest =
            common::scanner_profile_digest(&ml_model_version, &analysis_bundles);
        let reject_reason = match &vote {
            ValidatorVote::Approve => None,
            ValidatorVote::Reject { reason } => Some(reason.as_str()),
        };
        let vote_metadata_digest =
            crate::gossip::vote_metadata_digest(should_analyze, &deterministic_risk, reject_reason);

        // Use the same domain-separated message format for both local records
        // and gossiped votes so synced blocks can verify every validator vote
        // against one canonical payload.
        let msg = if publisher_authorization_digest.is_empty() {
            crate::gossip::canonical_vote_message(
                &canonical,
                &req.content_hash,
                approved,
                &validator_pubkey,
                &scanner_profile_digest,
                &evidence_digest,
            )
        } else {
            crate::gossip::canonical_authorized_vote_message(
                &canonical,
                &req.content_hash,
                approved,
                &validator_pubkey,
                &scanner_profile_digest,
                &evidence_digest,
                &publisher_authorization_digest,
                &vote_metadata_digest,
            )
        };
        let signature = signing_key.sign(msg.as_bytes());

        common::ValidatorSignature {
            validator_id: node_id.clone(),
            validator_pubkey: validator_pubkey.clone(),
            signature: signature.to_hex(),
            vote: vote.clone(),
            signed_at: Utc::now(),
            ml_model_version,
            analysis_bundles: analysis_bundles.clone(),
            evidence_digest: evidence_digest.clone(),
            deterministic_risk: deterministic_risk.clone(),
            is_mandatory: should_analyze, // in hybrid: true only for selected mandatory nodes
            ..Default::default()
        }
    };

    // ADR-019: from hybrid activation, sign with the hybrid key (2b) the
    // committee certificate for our own decision and (3c) a `creg-vote-v4`
    // envelope, and gossip both with the vote. `v4_params` is `Some` exactly
    // when the signed spec has activated v4 for the next height.
    let approved_vote = matches!(vote, ValidatorVote::Approve);
    let reject_reason = match &vote {
        ValidatorVote::Approve => None,
        ValidatorVote::Reject { reason } => Some(reason.clone()),
    };
    let (v4_params, hybrid_key) = {
        let s = state.read().await;
        let next_height = s.chain.tip_height().unwrap_or(0).saturating_add(1);
        let params = s
            .config
            .consensus_params
            .clone()
            .filter(|params| params.vote_v4_active_at(next_height));
        let key = if params.is_some() && should_analyze {
            match s.config.validator_signing_keys() {
                Ok(Some(crate::config::ValidatorSigningKeys {
                    hybrid: Some(key), ..
                })) => Some(key),
                Ok(_) | Err(_) => {
                    // Fail closed: below activation a classical vote is the
                    // protocol's own answer, but from activation onward a vote
                    // we cannot certificate is a vote nobody can count. Refuse
                    // instead of degrading the quorum silently.
                    tracing::error!(
                        canonical = %canonical,
                        next_height,
                        "hybrid signatures are active but no hybrid validator key is available; refusing to vote"
                    );
                    drop(s);
                    cleanup(&state, &req).await;
                    return;
                }
            }
        } else {
            None
        };
        (params, key)
    };
    let committee_qc_signature = hybrid_key.as_ref().map(|key| {
        crate::committee_qc::sign_qc(
            &committee,
            crate::committee_qc::vote_qc_domain(approved_vote),
            &canonical,
            &req.content_hash,
            &evidence_digest,
            &node_id,
            key,
        )
    });
    let vote_v4 = hybrid_key.as_ref().and_then(|key| {
        let mut envelope = common::VoteV4Envelope {
            package_canonical: canonical.clone(),
            content_hash: req.content_hash.clone(),
            approved: approved_vote,
            reject_reason: reject_reason.clone(),
            validator_id: node_id.clone(),
            voter_key_id: String::new(),
            scanner_profile_digest: common::scanner_profile_digest(
                &our_sig.ml_model_version,
                &analysis_bundles,
            ),
            evidence_digest: evidence_digest.clone(),
            publisher_authorization_digest: publisher_authorization_digest.clone(),
            vote_metadata_digest: crate::gossip::vote_metadata_digest(
                should_analyze,
                &deterministic_risk,
                reject_reason.as_deref(),
            ),
            ml_model_version: our_sig.ml_model_version.clone(),
            analysis_bundles: analysis_bundles.clone(),
            deterministic_risk: deterministic_risk.clone(),
            is_mandatory: should_analyze,
            witness: None,
            semantic_vote: semantic_vote.clone(),
            signature: String::new(),
            pq_signature: None,
        };
        match envelope.sign_with(key) {
            Ok(()) => Some(envelope),
            Err(error) => {
                tracing::warn!(canonical = %canonical, "Could not sign the v4 vote envelope: {error:#}");
                None
            }
        }
    });

    // Store our own vote locally
    {
        let mut sw = state.write().await;
        let voted_on = VotedOn::new(&req.content_hash, &publisher_authorization_digest);
        sw.record_package_vote(canonical.clone(), voted_on, our_sig.clone());
        if let Some(signature) = committee_qc_signature.clone() {
            sw.record_package_qc_signature(
                &canonical,
                crate::committee_qc::QcVoteSignature {
                    domain: crate::committee_qc::vote_qc_domain(approved_vote).to_string(),
                    content_hash: req.content_hash.clone(),
                    evidence_digest: evidence_digest.clone(),
                    signature,
                },
            );
        }
        if let Some(envelope) = vote_v4.clone() {
            sw.record_package_v4_vote(&canonical, envelope);
        }
    }

    // Gossip our vote to peers via P2P Gossipsub. Only mandatory (or
    // voluntary) analyzers reach this point; the same signed vote is resent
    // later with a quarantine certificate signature when the round holds.
    let gossip_vote = crate::gossip::VoteGossip {
        consensus_subject: canonical.clone(),
        content_hash: req.content_hash.clone(),
        publisher_authorization_digest: publisher_authorization_digest.clone(),
        validator_id: node_id.clone(),
        validator_pubkey: our_sig.validator_pubkey.clone(),
        ml_model_version: our_sig.ml_model_version.clone(),
        analysis_bundles: analysis_bundles.clone(),
        evidence_digest: evidence_digest.clone(),
        deterministic_risk: deterministic_risk.clone(),
        phase: "commit".into(),
        approved: approved_vote,
        reject_reason: reject_reason.clone(),
        signature: our_sig.signature.clone(),
        is_mandatory: our_sig.is_mandatory,
        committee_qc_signature: committee_qc_signature.clone(),
        committee_qc_domain: None,
        vote_v4: vote_v4.clone(),
    };
    if should_analyze {
        let gossip_delivered = broadcast_vote(&p2p_handle, &gossip_vote, &canonical).await;
        // Push the same signed vote straight to every configured peer: gossipsub
        // alone loses votes on a partially connected mesh, which is exactly how
        // a round ends up at `votes=2 quorum=3` with every peer approved. This
        // runs even when the libp2p broadcast reports failure — a node that is
        // not on the mesh is the case the HTTP path exists for.
        let mut http_delivered = 0;
        if let Some(http_gossip) = http_vote_gossip {
            http_delivered = http_gossip.broadcast_vote(&gossip_vote).await;
            tracing::debug!(
                canonical = %canonical,
                delivered = http_delivered,
                "HTTP vote fan-out complete"
            );
        }
        if !gossip_delivered && http_delivered == 0 {
            cleanup(&state, &req).await;
            return;
        }
    }

    // Waiting takes long and needs neither.
    drop(tarball);
    drop(permit);

    // ── WAIT FOR QUORUM OUTCOME ───────────────────────────────────────────────
    let (assigned_validator_count, vote_timeout_secs) = {
        let s = state.read().await;
        (
            s.validator_set.validators.len(),
            s.config.vote_timeout_secs.max(1),
        )
    };
    let mut decision: Option<RoundDecision> = None;
    // Whether this member has signed the round's quarantine certificate.
    let mut hold_signed = false;
    let mut hold_reason: Option<String> = None;
    // Why an approved round is still waiting for its approval certificate.
    let mut approval_wait: Option<String> = None;
    let mut already_in_a_block = false;
    let mut replaced = false;
    let mut checked: CheckedRound = None;

    // Get committee for hybrid quorum
    let mut committee = {
        let sr = state.read().await;
        sr.package_committees
            .get(&canonical)
            .cloned()
            .unwrap_or_default()
    };

    let one_at_a_time = validator::sandbox_backend::runs_in_zone3();
    let mut round_limit_secs = vote_timeout_secs;
    let keep_until = keep_undecided_until(req.publisher_expires_at, Utc::now().timestamp());
    // Blocks enforce the expiry of this version only. Older requests may have
    // none and get the whole round.
    let expiry_is_enforced = req.publisher_authorization_version == 4;
    let mut late = false;
    let mut i = 0;
    loop {
        let mut sign_hold = false;
        {
            let sr = state.read().await;
            if retired_by_a_block(&sr, &canonical, &req.content_hash) {
                already_in_a_block = true;
                break;
            }
            replaced = was_replaced(&sr, &req);
            if replaced {
                break;
            }
            // Only ever extended: peers may still have a package queued that
            // has already left this node's pool.
            let other_pending = sr.pending_pool.others_to_check(&canonical);
            round_limit_secs = round_limit_secs.max(vote_round_limit_secs(
                vote_timeout_secs,
                other_pending,
                one_at_a_time,
            ));
            if let Some(round) = sr
                .package_round(&canonical)
                .filter(|round| has_news(&sr, round, &mut checked))
            {
                // Use hybrid quorum logic (mandatory core first, volunteers for liveness)
                let v3 = aggregate_evidence_votes(round.signatures(), &committee);
                match &v4_params {
                    // Before activation the v3 evidence quorum decides alone.
                    None => decision = v3.map(RoundDecision::Final),
                    Some(params) => {
                        let height = sr.chain.tip_height().unwrap_or(0).saturating_add(1);
                        let config = crate::vote_v4_round::quorum_config(
                            params,
                            &committee,
                            sr.pbft_engine.allow_small_cluster_quorum(),
                        );
                        let v4 = consensus::vote_v4::aggregate_vote_v4_quorum(
                            &round.v4_votes(),
                            &canonical,
                            &req.content_hash,
                            &sr.validator_set.validators,
                            height,
                            params,
                            &config,
                            &HashSet::new(),
                            Utc::now().timestamp(),
                        );
                        match v4.map(|v4| crate::vote_v4_round::combine_outcomes(v3, &v4)) {
                            Ok(Some(RoundDecision::Hold { final_sigs, reason })) => {
                                if hold_reason.is_none() {
                                    tracing::info!(canonical = %canonical, "Class C hold: {reason}");
                                }
                                hold_reason = Some(reason);
                                if !hold_signed {
                                    sign_hold = true;
                                } else {
                                    // Probe record with the committee the
                                    // final record will carry, so the check
                                    // resolves it as block validation will.
                                    let probe = ChainRecord {
                                        id: req.id.clone(),
                                        content_hash: req.content_hash.clone(),
                                        evidence_digest: evidence_digest.clone(),
                                        analysis_committee: Some(committee.clone()),
                                        ..ChainRecord::default()
                                    };
                                    if let Ok(Some(certificate)) =
                                        crate::committee_qc::qc_for_record(
                                            common::QUARANTINE_QC_DOMAIN,
                                            &probe,
                                            round.qc_signatures(),
                                            sr.chain.data_dir(),
                                            &sr.validator_set_bootstrap,
                                            params.hybrid_signature_activation_height,
                                            height,
                                        )
                                    {
                                        decision = Some(RoundDecision::HoldCertified {
                                            final_sigs,
                                            certificate: Box::new(certificate),
                                        });
                                    }
                                }
                            }
                            // ADR-019 2b: from activation an approval is
                            // published only with its committee approval
                            // certificate, which block validation and the
                            // resolver require. Wait until the gossiped
                            // member signatures form one.
                            Ok(Some(RoundDecision::Final(EvidenceVoteOutcome::Verified(
                                final_sigs,
                            )))) => {
                                let probe = ChainRecord {
                                    id: req.id.clone(),
                                    content_hash: req.content_hash.clone(),
                                    evidence_digest: evidence_digest.clone(),
                                    analysis_committee: Some(committee.clone()),
                                    ..ChainRecord::default()
                                };
                                match crate::committee_qc::approval_qc_for_record(
                                    &probe,
                                    round.qc_signatures(),
                                    sr.chain.data_dir(),
                                    &sr.validator_set_bootstrap,
                                    params.hybrid_signature_activation_height,
                                    height,
                                ) {
                                    Ok(_) => {
                                        decision = Some(RoundDecision::Final(
                                            EvidenceVoteOutcome::Verified(final_sigs),
                                        ))
                                    }
                                    Err(error) => {
                                        if approval_wait.is_none() {
                                            tracing::info!(
                                                canonical = %canonical,
                                                "Approved; waiting for the committee approval certificate: {error:#}"
                                            );
                                        }
                                        approval_wait = Some(format!("{error:#}"));
                                    }
                                }
                            }
                            Ok(other) => decision = other,
                            Err(error) => tracing::debug!(
                                canonical = %canonical,
                                "v4 aggregation not decidable yet: {error:#}"
                            ),
                        }
                    }
                }
            }
        }
        if decision.is_some() {
            break;
        }
        if sign_hold {
            // Second phase of a hold: sign the quarantine certificate and
            // resend the vote carrying it.
            match hybrid_key.as_ref() {
                Some(key) => {
                    let signature = crate::committee_qc::sign_qc(
                        &committee,
                        common::QUARANTINE_QC_DOMAIN,
                        &canonical,
                        &req.content_hash,
                        &evidence_digest,
                        &node_id,
                        key,
                    );
                    {
                        let mut sw = state.write().await;
                        sw.record_package_qc_signature(
                            &canonical,
                            crate::committee_qc::QcVoteSignature {
                                domain: common::QUARANTINE_QC_DOMAIN.to_string(),
                                content_hash: req.content_hash.clone(),
                                evidence_digest: evidence_digest.clone(),
                                signature: signature.clone(),
                            },
                        );
                    }
                    let mut hold_vote = gossip_vote.clone();
                    hold_vote.committee_qc_signature = Some(signature);
                    hold_vote.committee_qc_domain = Some(common::QUARANTINE_QC_DOMAIN.to_string());
                    broadcast_vote(&p2p_handle, &hold_vote, &canonical).await;
                    if let Some(http_gossip) = http_vote_gossip {
                        http_gossip.broadcast_vote(&hold_vote).await;
                    }
                }
                None => tracing::warn!(
                    canonical = %canonical,
                    "Class C hold without a hybrid key: this member cannot sign the quarantine certificate"
                ),
            }
            hold_signed = true;
        }

        let now = Utc::now().timestamp();
        if !late && i >= round_limit_secs.saturating_mul(1000).div_ceil(VOTE_POLL_MS) {
            late = true;
            let mut s = state.write().await;
            report_late_round(
                &s,
                &canonical,
                round_limit_secs,
                assigned_validator_count,
                hold_reason.as_deref(),
                approval_wait.as_deref(),
            );
            s.pending_pool.mark_overdue(&canonical);
            // Votes may still arrive, and only a validator that has them can
            // propose the package.
            if now < keep_until {
                tracing::info!(
                    "{canonical} stays pending for {}s, until its authorization expires",
                    keep_until - now
                );
            }
        }
        if now >= keep_until && (late || expiry_is_enforced) {
            break;
        }

        // Hybrid expansion: after primary timeout, expand eligible committee
        if i > (round_limit_secs * 1000 / VOTE_POLL_MS) / 2
            && (committee.effective_size as usize) < committee.members.len().min(256)
        {
            let mut sw = state.write().await;
            let expanded_size = sw.package_committees.get_mut(&canonical).and_then(|c| {
                if c.effective_size < (c.members.len() as u32).min(256) {
                    let expand_by =
                        32u32.min((c.members.len() as u32).saturating_sub(c.effective_size));
                    c.effective_size += expand_by;
                    Some(c.effective_size)
                } else {
                    None
                }
            });
            if let Some(new_size) = expanded_size {
                committee.effective_size = new_size;
                checked = None;
                sw.pending_pool
                    .update_effective_committee_size(&canonical, new_size);
            }
        }

        tokio::time::sleep(tokio::time::Duration::from_millis(VOTE_POLL_MS)).await;
        i += 1;
    }

    if already_in_a_block {
        tracing::info!("{canonical} is already in a block; no longer waiting for votes");
        cleanup(&state, &req).await;
        return;
    }

    if replaced {
        tracing::info!("{canonical} was submitted with other content; starting over");
        cleanup(&state, &req).await;
        return;
    }

    let Some(decision) = decision else {
        tracing::warn!("No decision on {canonical} in time for a block; dropping it");
        cleanup(&state, &req).await;
        return;
    };

    match (&vote, &decision) {
        (
            ValidatorVote::Approve,
            RoundDecision::Final(EvidenceVoteOutcome::Rejected { reason }),
        ) => {
            tracing::warn!(
                "{} local validator approved, but consensus rejected: {}",
                canonical,
                reason
            );
        }
        (
            ValidatorVote::Reject { reason },
            RoundDecision::Final(EvidenceVoteOutcome::Verified(_))
            | RoundDecision::HoldCertified { .. },
        ) => {
            tracing::warn!(
                "{} local validator rejected ({}), but consensus verified or held",
                canonical,
                reason
            );
        }
        _ => {}
    }

    // ── Write finalised transactions ──────────────────────────────────────────
    let (txs, outcome_label): (Vec<Transaction>, &str) = match decision {
        RoundDecision::Final(EvidenceVoteOutcome::Rejected { reason }) => {
            let mut request = common::SignedRevocationRequest {
                chain_id,
                genesis_hash,
                package_canonical: canonical.clone(),
                reason,
                revoker_pubkey: validator_pubkey,
                signature: String::new(),
                signature_version: 1,
                // ADR-017 §10.11: from hybrid activation the validator signs
                // its revocation hybrid, so it stays valid past the sunset.
                revoker_pq_pubkey: hybrid_key
                    .as_ref()
                    .and_then(common::validator_signature::validator_mldsa44_pubkey_hex),
                pq_signature: None,
            };
            match hybrid_key
                .as_ref()
                .filter(|_| request.revoker_pq_pubkey.is_some())
            {
                Some(key) => {
                    let (ed25519, mldsa44) = common::publisher_signature::sign_publisher_message(
                        key,
                        &request.signing_message(),
                    );
                    request.signature = ed25519;
                    request.pq_signature = mldsa44;
                }
                None => {
                    request.signature = signing_key
                        .sign(request.signing_message().as_bytes())
                        .to_hex();
                }
            }
            (
                vec![common::Transaction::RevokeV2 {
                    request,
                    evidence_hash: evidence_digest,
                    witness: None,
                    quorum_certificate: None,
                }],
                "REJECTED",
            )
        }
        // Never finalized: an uncertified hold keeps the loop waiting.
        RoundDecision::Hold { .. } => {
            cleanup(&state, &req).await;
            return;
        }
        publish_decision => {
            let (final_sigs, hold_certificate) = match publish_decision {
                RoundDecision::Final(EvidenceVoteOutcome::Verified(final_sigs)) => {
                    (final_sigs, None)
                }
                RoundDecision::HoldCertified {
                    final_sigs,
                    certificate,
                } => (final_sigs, Some(*certificate)),
                _ => {
                    cleanup(&state, &req).await;
                    return;
                }
            };
            let mandatory_contributed = final_sigs.iter().filter(|s| s.is_mandatory).count() as u32;

            // Snapshot pre-finality performance scores without mutating state
            // before canonical block commit; deterministic updates run in
            // NodeState::on_block_committed.
            let mut committee_for_record = committee.clone();
            {
                let s = state.read().await;
                for mid in &committee.members {
                    if let Some(v) = s.validator_set.validators.iter().find(|vv| &vv.id == mid) {
                        committee_for_record
                            .member_performance_at_finalization
                            .insert(mid.clone(), v.performance_score);
                    }
                }
            }

            let record = ChainRecord {
                id: req.id.clone(),
                content_hash: req.content_hash.clone(),
                ipfs_cid: req.ipfs_cid.clone(),
                publisher_pubkey: req.publisher_pubkey.clone(),
                publisher_pubkeys: req.publisher_pubkeys.clone(),
                block_hash: "pending".into(),
                published_at: Utc::now(),
                validator_signatures: final_sigs.clone(),
                status: PackageStatus::Verified,
                shielded: req.shielded,
                key_bundle: req.key_bundle.clone(),
                pgp_fingerprint,
                pgp_signature_sha256: req
                    .pgp_signature
                    .as_ref()
                    .map(|value| common::sha256_hex(value.as_bytes()))
                    .unwrap_or_default(),
                pgp_public_key_sha256: req
                    .pgp_public_key
                    .as_ref()
                    .map(|value| common::sha256_hex(value.as_bytes()))
                    .unwrap_or_default(),
                findings,
                analysis_bundles,
                evidence_digest,
                deterministic_risk,
                access_count: 0,
                last_accessed: None,
                manifest: Some(req.manifest.clone()),
                threshold: req.threshold,
                // Full committee data now captured in the immutable on-chain record
                analysis_committee_size: committee.size,
                analysis_selection_seed: committee.seed.clone(),
                analysis_effective_size: committee.effective_size,
                analysis_mandatory_contributed: mandatory_contributed,
                analysis_committee: Some(committee_for_record),
            };
            // ADR-019 part 2b: from hybrid activation an approval carries the
            // certificate assembled from gossiped member signatures, checked
            // as block validation checks it (same committee resolution, signer
            // rule and verifier). Block validation and the resolver refuse an
            // approval without one, so a round that cannot form it is not
            // published. `None` means the next height is not activated. A
            // held version carries none: it was not approved.
            let committee_qc = if hold_certificate.is_some() {
                None
            } else {
                let certificate = {
                    let s = state.read().await;
                    let height = s.chain.tip_height().unwrap_or(0).saturating_add(1);
                    crate::committee_qc::approval_qc_for_record(
                        &record,
                        s.package_round(&canonical)
                            .into_iter()
                            .flat_map(|round| round.qc_signatures()),
                        s.chain.data_dir(),
                        &s.validator_set_bootstrap,
                        s.config.vote_v4_activation_height,
                        height,
                    )
                };
                match certificate {
                    Ok(certificate) => certificate,
                    Err(error) => {
                        tracing::error!(
                            canonical = %canonical,
                            "Not publishing: the committee approval certificate required after hybrid activation is incomplete: {error:#}"
                        );
                        cleanup(&state, &req).await;
                        return;
                    }
                }
            };
            // This path runs before canonical block finality. Reward sends are
            // held until a durable, governance-authorized dispatcher can bind
            // them to the finalized record and recover their receipts.
            {
                let mut s = state.write().await;
                s.reward_emissions_skipped = s.reward_emissions_skipped.saturating_add(1);
            }
            tracing::info!(
                target: "reward_emission",
                canonical = %canonical,
                "Reward dispatch skipped pending canonical finality and an authorized durable dispatcher"
            );

            let transaction = if req.publisher_authorization_version == 4 {
                let authorization = common::PublisherAuthorizationV1::from_publish_request(&req);
                if let Err(error) = authorization.validate_record_binding(&record) {
                    tracing::error!(
                        canonical = %canonical,
                        "Refusing to finalize invalid publisher v4 authorization: {}",
                        error
                    );
                    cleanup(&state, &req).await;
                    return;
                }
                Transaction::PublishAuthorizedV1 {
                    record,
                    authorization,
                    committee_qc,
                }
            } else if committee_qc.is_some() {
                // A legacy `Publish` has no field for the certificate, and
                // after activation an uncertified approval is invalid.
                tracing::error!(
                    canonical = %canonical,
                    "Not publishing: a legacy publisher authorization cannot carry the approval certificate required after hybrid activation"
                );
                cleanup(&state, &req).await;
                return;
            } else {
                Transaction::Publish(record)
            };
            match hold_certificate {
                // ADR-019 3c: a Class C hold is the publication plus its
                // `QuarantineV1`, persisted hold-first; the block producer
                // includes the pair together or not at all, so the version is
                // never verified at a committed height.
                Some(certificate) => {
                    let Some(held_record) = transaction.published_record().cloned() else {
                        cleanup(&state, &req).await;
                        return;
                    };
                    let hold = Transaction::QuarantineV1 {
                        record: held_record,
                        reason_code: common::CregFindingCategoryV1::Other,
                        quorum_certificate: certificate,
                    };
                    (vec![hold, transaction], "QUARANTINED")
                }
                None => (vec![transaction], "VERIFIED"),
            }
        }
    };

    let replaced = was_replaced(&*state.read().await, &req);
    if replaced {
        tracing::info!("{canonical} was submitted with other content; not publishing the old one");
        cleanup(&state, &req).await;
        return;
    }

    // Persist in order and stop at the first failure: a hold persisted
    // without its publication only waits, never publishes alone.
    let mut persisted = Vec::with_capacity(txs.len());
    for tx in txs {
        if let Err(error) =
            crate::finalized_tx::persist_and_notify(&state, &tx_out, tx.clone()).await
        {
            tracing::error!(
                "Finalized work persisted but could not notify block producer for {}: {}",
                canonical,
                error
            );
            break;
        }
        persisted.push(tx);
    }
    if !persisted.is_empty() {
        tracing::info!("{} → {}", canonical, outcome_label);
        let mut s = state.write().await;
        let height = s.chain.tip_height().unwrap_or(0);
        for tx in persisted {
            s.forced_inclusion_tracker.submit(tx, height);
        }
    }

    cleanup(&state, &req).await;
}

/// Say why a round has no outcome at its time limit. It stays open.
fn report_late_round(
    state: &NodeState,
    canonical: &str,
    round_limit_secs: u64,
    assigned_validator_count: usize,
    hold_reason: Option<&str>,
    approval_wait: Option<&str>,
) {
    let detail = state
        .package_round(canonical)
        .map(|round| summarize_vote_round(round.signatures(), assigned_validator_count))
        .unwrap_or_else(|| "no votes recorded".to_string());
    if let Some(reason) = hold_reason {
        // Fail closed: a hold without its quarantine certificate is not
        // published at all.
        tracing::error!(
            "Class C hold for {} did not gather a quarantine certificate within {}s ({}); not published: {}",
            canonical,
            round_limit_secs,
            reason,
            detail
        );
    } else if let Some(reason) = approval_wait {
        // Fail closed: after activation an approval without its certificate
        // is refused by every node and every client.
        tracing::error!(
            "{} was approved but its committee approval certificate did not form within {}s ({}); not published: {}",
            canonical,
            round_limit_secs,
            reason,
            detail
        );
    } else {
        tracing::error!(
            "Consensus timeout for package {} after {}s (quorum needs {} of {} validators): {}",
            canonical,
            round_limit_secs,
            (assigned_validator_count * 2 / 3) + 1,
            assigned_validator_count,
            detail
        );
    }
}

/// Gossip a vote; `false` only when it cannot be serialized (a closed P2P
/// channel is logged and tolerated, as before).
async fn broadcast_vote(
    p2p_handle: &crate::p2p::P2PHandle,
    vote: &crate::gossip::VoteGossip,
    canonical: &str,
) -> bool {
    let bytes = match serde_json::to_vec(vote) {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::error!("Failed to serialize gossip vote for {}: {}", canonical, e);
            return false;
        }
    };
    if p2p_handle
        .sender
        .send(crate::p2p::P2PCommand::Broadcast {
            topic: "creg/v1/votes".into(),
            data: bytes,
        })
        .await
        .is_err()
    {
        tracing::warn!(
            "P2P broadcast channel closed while gossiping vote for {}",
            canonical
        );
    }
    true
}

fn summarize_vote_round(
    signatures: &[common::ValidatorSignature],
    assigned_validator_count: usize,
) -> String {
    let quorum = (assigned_validator_count * 2 / 3) + 1;
    let mut degraded = 0usize;
    let mut approve_profiles: HashMap<String, usize> = HashMap::new();
    let mut reject_count = 0usize;

    for sig in signatures {
        if !common::is_consensus_grade_vote(
            &sig.ml_model_version,
            &sig.analysis_bundles,
            &sig.evidence_digest,
        ) {
            degraded += 1;
            continue;
        }
        let profile_key = format!(
            "{}:{}",
            common::scanner_profile_digest(&sig.ml_model_version, &sig.analysis_bundles),
            &sig.evidence_digest[..sig.evidence_digest.len().min(12)]
        );
        match &sig.vote {
            ValidatorVote::Approve => {
                *approve_profiles.entry(profile_key).or_default() += 1;
            }
            ValidatorVote::Reject { .. } => reject_count += 1,
        }
    }

    let best_profile = approve_profiles
        .iter()
        .max_by_key(|(_, count)| *count)
        .map(|(profile, count)| format!("{profile}={count}"))
        .unwrap_or_else(|| "none".to_string());

    format!(
        "votes={} degraded={} rejects={} quorum={} top_approve_profile={}",
        signatures.len(),
        degraded,
        reject_count,
        quorum,
        best_profile
    )
}

/// Drop the package and its votes. If another request replaced this one, keep
/// what belongs to that.
pub(crate) async fn cleanup(state: &Arc<RwLock<NodeState>>, req: &PublishRequest) {
    let canonical = req.id.canonical();
    let mut s = state.write().await;
    let newer = replacement(&s, req)
        .map(|newer| VotedOn::new(&newer.content_hash, &authorization_digest(newer)));
    match newer {
        Some(newer) => s.keep_package_votes_for(&canonical, &newer),
        None => {
            s.pending_pool.remove(&canonical);
            s.clear_package_round(&canonical);
        }
    }
}

/// Maximum IPFS payload size (512 MB). Packages larger than this are rejected
/// to prevent OOM attacks via malicious CIDs.
const MAX_IPFS_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Timeout for IPFS fetch operations (5 minutes).
const IPFS_FETCH_TIMEOUT_SECS: u64 = 300;

fn precheck_fetched_tarball_drop_reason(
    shielded: bool,
    has_key_bundle: bool,
    declared_hash: &str,
    actual_hash: &str,
) -> Option<&'static str> {
    if shielded && !has_key_bundle {
        return Some("shielded submission missing key_bundle");
    }
    if !declared_hash.eq_ignore_ascii_case(actual_hash) {
        return Some("content hash mismatch");
    }
    None
}

async fn fetch_from_ipfs(cid: &str, ipfs_url: &str) -> anyhow::Result<Vec<u8>> {
    crate::ipfs_fetch::fetch_ipfs_bounded(
        cid,
        ipfs_url,
        MAX_IPFS_PAYLOAD_BYTES,
        IPFS_FETCH_TIMEOUT_SECS,
    )
    .await
    .map_err(Into::into)
}

/// Compute the hybrid analysis committee for a package.
/// Mandatory core of ~100 (or scaled for small sets) using deterministic hash selection.
/// Returns AnalysisCommittee with members ordered for selection and expansion.
/// This is the core of the hybrid mandatory + voluntary model.
async fn compute_hybrid_committee(
    state: &Arc<RwLock<NodeState>>,
    canonical: &str,
    content_hash: &str,
) -> Result<common::AnalysisCommittee, String> {
    let s = state.read().await;
    let tip = s.chain.tip_hash().unwrap_or_default();
    let recent_vrf = s
        .chain
        .get_block_by_hash(&tip)
        .ok()
        .flatten()
        .and_then(|b| b.header.vrf_output.clone());
    // The set blocks are checked against, as at admission.
    let authority = crate::validator_set_history::verification_set_at(
        &s.config.data_dir,
        s.chain.tip_height().unwrap_or(0).saturating_add(1),
        &s.validator_set_bootstrap,
    )?;
    // Delegate to the canonical admission-time implementation (which now includes stake-weighting + cap + VRF seed)
    Ok(
        crate::package_admission::compute_analysis_committee_at_admission(
            &authority,
            canonical,
            content_hash,
            tip,
            recent_vrf,
        ),
    )
}

/// Decrypt a shielded package produced by `creg publish --shield`.
///
/// Matches the on-wire format emitted by `cli/src/publish.rs::encrypt_for_validators`:
///
///   * **Tarball** (uploaded to IPFS): `nonce (12) || aes256_gcm_ciphertext`.
///   * **Key bundle** (stored on-chain in `PublishRequest.key_bundle`):
///       - `"plain:<aes_key_hex>:<nonce_hex>"` — dev fallback when no
///         validator-set X25519 pubkey is configured.
///       - `"ecies:<eph_pub_hex>:<wrap_nonce_hex>:<encrypted_bundle_hex>"` —
///         X25519 ECDH to the validator-set pubkey, HKDF-SHA256-derived wrap
///         key, AES-256-GCM wrap of the raw `"<aes_key_hex>:<nonce_hex>"` tuple.
///
/// When the chain spec enables `threshold_encryption`, this path **fails closed**
/// instead of falling back to single-node X25519 (ISSUE-014). A future t-of-n
/// upgrade needs share-collection gossip plus `crates/threshold-encryption`.
async fn decrypt_shielded(
    data: &[u8],
    bundle: &str,
    state: &crate::SharedState,
) -> anyhow::Result<Vec<u8>> {
    let threshold_encryption = state.read().await.config.threshold_encryption;
    let plaintext = decrypt_shielded_with_policy(threshold_encryption, data, bundle)?;
    tracing::info!(
        "Shielded package decrypted successfully: {} bytes",
        plaintext.len()
    );
    Ok(plaintext)
}

fn decrypt_shielded_with_policy(
    threshold_encryption: bool,
    data: &[u8],
    bundle: &str,
) -> anyhow::Result<Vec<u8>> {
    if threshold_encryption {
        anyhow::bail!(
            "chain spec enables threshold_encryption but validator share collection is not active; \
             refusing single-node X25519 fallback"
        );
    }
    common::decrypt_shielded_package(data, bundle)
}

// Note: The Shamir secret-sharing threshold-decryption path (decrypt_share,
// broadcast_decryption_share, collect_decryption_shares, reconstruct_key,
// decrypt_with_key) is not wired. Shielded packages on Sepolia use experimental
// single-node X25519 only while `feature_flags.threshold_encryption` is false.
// Enabling that flag without share distribution fails closed.

#[cfg(test)]
mod shielded_tests {
    /// `decrypt_shielded` delegates to `common::decrypt_shielded_package`; exercise the same wire format the CLI publishes.
    #[tokio::test]
    async fn decrypt_shielded_matches_common_plain_round_trip() {
        let plaintext = b"shielded e2e plain path";
        let (wire, bundle) = common::encrypt_shielded_package(plaintext, None).unwrap();
        let got = common::decrypt_shielded_package(&wire, &bundle).unwrap();
        assert_eq!(got, plaintext);
    }

    #[tokio::test]
    async fn decrypt_shielded_matches_common_ecies_round_trip() {
        let secret = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let public = x25519_dalek::PublicKey::from(&secret);
        std::env::set_var(
            "CREG_VALIDATOR_PRIVKEY_X25519",
            hex::encode(secret.to_bytes()),
        );

        let plaintext = b"shielded e2e ecies path";
        let (wire, bundle) =
            common::encrypt_shielded_package(plaintext, Some(public.as_bytes())).unwrap();
        let got = common::decrypt_shielded_package(&wire, &bundle).unwrap();
        assert_eq!(got, plaintext);

        std::env::remove_var("CREG_VALIDATOR_PRIVKEY_X25519");
    }

    #[test]
    fn threshold_flag_refuses_x25519_fallback() {
        let plaintext = b"must not decrypt when threshold flag is on";
        let (wire, bundle) = common::encrypt_shielded_package(plaintext, None).unwrap();
        let err = super::decrypt_shielded_with_policy(true, &wire, &bundle)
            .expect_err("threshold mode must fail closed without share collection");
        assert!(err.to_string().contains("refusing single-node X25519"));

        let got = super::decrypt_shielded_with_policy(false, &wire, &bundle).unwrap();
        assert_eq!(got, plaintext);
    }

    #[test]
    fn mismatch_and_missing_key_bundle_drop_without_revocation() {
        assert_eq!(
            super::precheck_fetched_tarball_drop_reason(true, false, "aa", "aa"),
            Some("shielded submission missing key_bundle")
        );
        assert_eq!(
            super::precheck_fetched_tarball_drop_reason(false, false, "aa", "bb"),
            Some("content hash mismatch")
        );
        assert_eq!(
            super::precheck_fetched_tarball_drop_reason(false, false, "AA", "aa"),
            None
        );
    }
}

#[cfg(test)]
mod sandbox_queue_tests {
    use super::*;
    use anyhow::Context;
    use validator::sandbox_backend::SandboxFault;

    /// Worst case: this validator checks a package first and votes, while a
    /// peer checks it last, after every other package used its full time.
    #[test]
    fn a_round_outlasts_a_peer_that_checks_the_package_last() {
        for packages in 1..=MAX_QUEUED_PACKAGES_PER_ROUND + 1 {
            let first_vote = SANDBOX_PACKAGE_LIMIT_SECS;
            let last_vote = packages * SANDBOX_PACKAGE_LIMIT_SECS;
            let limit = vote_round_limit_secs(120, packages as usize - 1, true);
            assert!(first_vote + limit > last_vote, "{packages} packages");
        }
    }

    #[test]
    fn the_extension_is_capped_and_only_for_a_separate_sandbox() {
        let cap = 120 + MAX_QUEUED_PACKAGES_PER_ROUND * SANDBOX_PACKAGE_LIMIT_SECS;
        assert_eq!(vote_round_limit_secs(120, 2_000, true), cap);
        assert_eq!(vote_round_limit_secs(120, 0, true), 120);
        assert_eq!(vote_round_limit_secs(120, 2_000, false), 120);
    }

    #[test]
    fn only_a_sandbox_fault_keeps_the_package() {
        let request = PublishRequest {
            id: common::PackageId::new("npm", "pkg", "1.0.0"),
            ..Default::default()
        };
        let canonical = request.id.canonical();
        let mut pool = crate::pending_pool::PendingPool::new();
        pool.insert(request);
        pool.ready_for_validation(|_| false);

        let refused = anyhow::anyhow!("Zone 3 content binding mismatch");
        assert!(!retry_after_sandbox_fault(&mut pool, &canonical, &refused));

        // As the backend builds it: the fault is context on the real cause.
        let fault = Err::<(), _>(std::io::Error::other("connection refused"))
            .context(SandboxFault("Zone 3 sandbox request failed".into()))
            .unwrap_err();
        assert!(retry_after_sandbox_fault(&mut pool, &canonical, &fault));
        assert!(pool.contains(&canonical));
    }
}

#[cfg(test)]
mod vote_fanout_tests {
    use super::http_vote_fanout_peers;

    fn peers(list: &[&str]) -> Vec<String> {
        list.iter().map(|peer| peer.to_string()).collect()
    }

    #[test]
    fn fanout_targets_every_configured_peer_once() {
        let configured = peers(&[
            "http://10.0.0.1:8081/",
            "http://10.0.0.2:8081",
            " http://10.0.0.2:8081/ ",
            "",
        ]);
        let planned = http_vote_fanout_peers(&configured, true).expect("fan-out should be on");
        assert_eq!(
            planned,
            vec![
                "http://10.0.0.1:8081".to_string(),
                "http://10.0.0.2:8081".to_string()
            ],
            "trailing slashes trimmed and duplicates collapsed"
        );
    }

    #[test]
    fn fanout_is_off_without_peers() {
        assert_eq!(http_vote_fanout_peers(&[], true), None);
        assert_eq!(http_vote_fanout_peers(&peers(&["", "  "]), true), None);
    }

    #[test]
    fn fanout_can_be_disabled_explicitly() {
        assert_eq!(
            http_vote_fanout_peers(&peers(&["http://10.0.0.1:8081"]), false),
            None
        );
    }

    /// Full fan-out is quadratic: above the cap the deployment must rely on
    /// gossipsub again rather than flooding every peer from every validator.
    #[test]
    fn fanout_is_off_above_the_peer_cap() {
        let too_many: Vec<String> = (0..super::HTTP_VOTE_FANOUT_MAX_PEERS + 1)
            .map(|index| format!("http://10.0.{}.{}:8081", index / 250, index % 250))
            .collect();
        assert_eq!(http_vote_fanout_peers(&too_many, true), None);

        let at_cap: Vec<String> = too_many[..super::HTTP_VOTE_FANOUT_MAX_PEERS].to_vec();
        assert_eq!(
            http_vote_fanout_peers(&at_cap, true).map(|urls| urls.len()),
            Some(super::HTTP_VOTE_FANOUT_MAX_PEERS)
        );
    }
}
