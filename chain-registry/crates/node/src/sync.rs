// crates/node/src/sync.rs
// Chain synchronisation — brings a lagging node up to the network tip.
#![allow(dead_code)] // Sync loop invoked by creg-node main binary.
                     //
                     // On startup, and periodically during operation, this module:
                     //   1. Asks peers for their chain tip height.
                     //   2. If we are behind, fetches each missing block in order.
                     //   3. Validates each block's prev_hash linkage before inserting.
                     //   4. Applies each block to the publisher index.
                     //
                     // This is a simple linear sync. In a production network with thousands of
                     // blocks, a state-snapshot sync (download a snapshot + apply delta) would
                     // be more efficient, but for a registry where each block contains a handful
                     // of package verification transactions, linear sync is perfectly adequate.

use crate::NodeState;
use anyhow::Context;
use common::{AuthenticatedValidatorSetSnapshot, Transaction, ValidatorSet};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tokio::time::{interval, Duration};

/// Sync interval — check for new blocks from peers every 10 seconds.
const SYNC_INTERVAL_SECS: u64 = 10;

/// Log peer heights when local tip has not advanced for this many sync polls.
const STALL_LOG_AFTER_POLLS: u32 = 3;

/// Maximum reorg depth this node will automatically recover from. Forks
/// deeper than this require operator intervention (they indicate either a
/// long partition or an attack and should not be auto-adopted).
const MAX_REORG_DEPTH: u64 = 64;

/// Bound untrusted history responses before deserializing them. A checkpointed
/// deployment retains the complete certificate chain, so this is intentionally
/// much larger than the compatibility retention window while still preventing
/// an HTTP peer from forcing unbounded allocation.
const MAX_TRANSITION_HISTORY_BYTES: usize = 16 * 1024 * 1024;
const MAX_TRANSITION_HISTORY_ENTRIES: usize = 16_384;

/// Bound a block response in the same way. A full block needs 512 KiB for its
/// transactions and, with the 50 validators a chain spec allows, about as much
/// again for its certificates.
const MAX_BLOCK_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
struct PeerTransitionHistory {
    source: String,
    advertised_tip: u64,
    transitions: Vec<AuthenticatedValidatorSetSnapshot>,
}

struct SyncStallTracker {
    last_height: u64,
    stall_polls: u32,
}

static SYNC_STALL: Mutex<SyncStallTracker> = Mutex::new(SyncStallTracker {
    last_height: 0,
    stall_polls: 0,
});

/// Compute lag between a local tip and the highest peer tip.
pub fn sync_lag_blocks(local_tip: u64, max_peer_tip: u64) -> u64 {
    max_peer_tip.saturating_sub(local_tip)
}

async fn query_peer_heights(
    client: &reqwest::Client,
    peer_urls: &[String],
) -> (u64, HashMap<String, u64>) {
    #[derive(serde::Deserialize)]
    struct Stats {
        tip_height: u64,
    }

    let mut max_tip = 0u64;
    let mut per_peer = HashMap::new();
    for url in peer_urls {
        let full_url = format!("{}/v1/chain/stats", url.trim_end_matches('/'));
        let height = match client.get(&full_url).send().await {
            Ok(resp) if resp.status().is_success() => resp
                .json::<Stats>()
                .await
                .map(|stats| stats.tip_height)
                .unwrap_or(0),
            _ => 0,
        };
        per_peer.insert(url.clone(), height);
        max_tip = max_tip.max(height);
    }
    (max_tip, per_peer)
}

async fn fetch_peer_transition_histories(
    client: &reqwest::Client,
    peer_urls: &[String],
    peer_heights: &HashMap<String, u64>,
) -> Vec<PeerTransitionHistory> {
    let mut histories = Vec::new();
    for url in peer_urls {
        let full_url = format!("{}/v1/validator/set-transitions", url.trim_end_matches('/'));
        let response = match client.get(&full_url).send().await {
            Ok(response) if response.status().is_success() => response,
            Ok(response) => {
                tracing::debug!(
                    peer = %url,
                    status = %response.status(),
                    "Peer did not serve validator-set transition history"
                );
                continue;
            }
            Err(error) => {
                tracing::debug!(
                    peer = %url,
                    error = %error,
                    "Could not fetch validator-set transition history"
                );
                continue;
            }
        };
        if response
            .content_length()
            .is_some_and(|length| length > MAX_TRANSITION_HISTORY_BYTES as u64)
        {
            tracing::warn!(peer = %url, "Rejected oversized validator-set history response");
            continue;
        }
        let bytes = match response.bytes().await {
            Ok(bytes) if bytes.len() <= MAX_TRANSITION_HISTORY_BYTES => bytes,
            Ok(_) => {
                tracing::warn!(peer = %url, "Rejected oversized validator-set history response");
                continue;
            }
            Err(error) => {
                tracing::debug!(peer = %url, error = %error, "Could not read validator-set history response");
                continue;
            }
        };
        let transitions: Vec<AuthenticatedValidatorSetSnapshot> = match serde_json::from_slice(
            &bytes,
        ) {
            Ok(transitions) => transitions,
            Err(error) => {
                tracing::warn!(peer = %url, error = %error, "Rejected malformed validator-set history response");
                continue;
            }
        };
        if transitions.len() > MAX_TRANSITION_HISTORY_ENTRIES {
            tracing::warn!(peer = %url, "Rejected validator-set history with too many entries");
            continue;
        }
        histories.push(PeerTransitionHistory {
            source: url.clone(),
            advertised_tip: peer_heights.get(url).copied().unwrap_or_default(),
            transitions,
        });
    }
    histories
}

/// Validate certificate continuity and the exact out-of-band checkpoint
/// without assuming that the peer is on our current fork. Canonical anchors
/// are deliberately a separate phase: a peer history needed to validate a
/// candidate reorg suffix cannot be rejected against the abandoned local fork.
fn validate_peer_transition_certificate_chain(
    history: &PeerTransitionHistory,
    bootstrap: &ValidatorSet,
    checkpoint: Option<&AuthenticatedValidatorSetSnapshot>,
    hybrid_activation_height: Option<u64>,
) -> Result<(), String> {
    if history.transitions.len() > MAX_TRANSITION_HISTORY_ENTRIES {
        return Err("validator-set transition history exceeds the entry limit".into());
    }

    let mut previous_height = None;
    for transition in &history.transitions {
        transition
            .validate_structure()
            .map_err(|error| format!("malformed transition certificate: {error}"))?;
        if previous_height.is_some_and(|height| transition.effective_from_height <= height) {
            return Err(
                "validator-set transition history is unordered or contains duplicate heights"
                    .into(),
            );
        }
        if transition.effective_from_height > history.advertised_tip.saturating_add(1) {
            return Err(format!(
                "transition at height {} is ahead of the peer's advertised tip {}",
                transition.effective_from_height, history.advertised_tip
            ));
        }
        previous_height = Some(transition.effective_from_height);
    }

    let (mut authority, first_untrusted_index) = match checkpoint {
        Some(checkpoint) => {
            let checkpoint_id = common::validator_snapshot_certificate_hash(checkpoint);
            let Some(index) = history.transitions.iter().position(|transition| {
                common::validator_snapshot_certificate_hash(transition) == checkpoint_id
            }) else {
                return Err(
                    "peer history does not contain the configured weak-subjectivity checkpoint"
                        .into(),
                );
            };
            // The checkpoint certificate was independently verified before
            // out-of-band provisioning and is the weak-subjectivity trust
            // root. Pre-checkpoint history may have been pruned; every
            // descendant received here is still independently quorum-checked.
            (checkpoint.validators.clone(), index.saturating_add(1))
        }
        None => (bootstrap.clone(), 0),
    };
    for transition in history.transitions.iter().skip(first_untrusted_index) {
        transition
            .validate_against(&authority, hybrid_activation_height)
            .map_err(|error| format!("invalid transition certificate: {error}"))?;
        authority = transition.validators.clone();
    }
    Ok(())
}

fn validate_peer_transition_anchors(
    history: &PeerTransitionHistory,
    canonical_tip: u64,
    canonical_anchors: &HashMap<u64, String>,
) -> Result<(), String> {
    for transition in &history.transitions {
        let anchor_height = transition.effective_from_height.saturating_sub(1);
        if anchor_height > canonical_tip {
            continue;
        }
        let canonical_hash = canonical_anchors
            .get(&anchor_height)
            .ok_or_else(|| format!("local canonical block {anchor_height} is unavailable"))?;
        if transition.previous_block_hash.as_str() != canonical_hash.as_str() {
            return Err(format!(
                "transition at height {} anchors a conflicting fork",
                transition.effective_from_height
            ));
        }
    }
    Ok(())
}

/// Full validation for a linear extension of the current canonical chain.
fn validate_peer_transition_history(
    history: &PeerTransitionHistory,
    bootstrap: &ValidatorSet,
    checkpoint: Option<&AuthenticatedValidatorSetSnapshot>,
    canonical_tip: u64,
    canonical_anchors: &HashMap<u64, String>,
    hybrid_activation_height: Option<u64>,
) -> Result<(), String> {
    validate_peer_transition_certificate_chain(
        history,
        bootstrap,
        checkpoint,
        hybrid_activation_height,
    )?;
    validate_peer_transition_anchors(history, canonical_tip, canonical_anchors)
}

/// Histories may differ only by a suffix. Alternate valid signature witnesses
/// for the same logical transition are compatible; a different transition or
/// a missing intermediate transition before both tips is a conflicting
/// authority timeline and is rejected rather than peer-voted.
fn ensure_histories_are_prefix_compatible(
    left: &[AuthenticatedValidatorSetSnapshot],
    right: &[AuthenticatedValidatorSetSnapshot],
) -> Result<(), String> {
    let left_tip = left
        .last()
        .map(|transition| transition.effective_from_height)
        .unwrap_or_default();
    let right_tip = right
        .last()
        .map(|transition| transition.effective_from_height)
        .unwrap_or_default();
    let shared_tip = left_tip.min(right_tip);
    // A retained local history may begin after a pruned pre-checkpoint prefix.
    // Compare the complete overlapping interval; each history has already
    // passed bootstrap/checkpoint continuity validation independently.
    let shared_start = left
        .first()
        .map(|transition| transition.effective_from_height)
        .unwrap_or_default()
        .max(
            right
                .first()
                .map(|transition| transition.effective_from_height)
                .unwrap_or_default(),
        );
    let left_prefix: HashMap<u64, String> = left
        .iter()
        .filter(|transition| {
            transition.effective_from_height >= shared_start
                && transition.effective_from_height <= shared_tip
        })
        .map(|transition| {
            (
                transition.effective_from_height,
                common::validator_snapshot_certificate_hash(transition),
            )
        })
        .collect();
    let right_prefix: HashMap<u64, String> = right
        .iter()
        .filter(|transition| {
            transition.effective_from_height >= shared_start
                && transition.effective_from_height <= shared_tip
        })
        .map(|transition| {
            (
                transition.effective_from_height,
                common::validator_snapshot_certificate_hash(transition),
            )
        })
        .collect();
    if left_prefix != right_prefix {
        return Err("conflicting validator-set transition histories".into());
    }
    Ok(())
}

fn transition_history_set_at(
    transitions: &[AuthenticatedValidatorSetSnapshot],
    bootstrap: &ValidatorSet,
    height: u64,
) -> ValidatorSet {
    transitions
        .iter()
        .filter(|transition| transition.effective_from_height <= height)
        .max_by_key(|transition| transition.effective_from_height)
        .map(|transition| transition.validators.clone())
        .unwrap_or_else(|| bootstrap.clone())
}

fn record_sync_stall(local_tip: u64, peer_heights: &HashMap<String, u64>) {
    let mut tracker = SYNC_STALL.lock().expect("sync stall mutex poisoned");
    if local_tip > tracker.last_height {
        tracker.last_height = local_tip;
        tracker.stall_polls = 0;
        return;
    }
    tracker.stall_polls = tracker.stall_polls.saturating_add(1);
    if tracker.stall_polls >= STALL_LOG_AFTER_POLLS {
        let peer_summary: Vec<String> = peer_heights
            .iter()
            .map(|(url, height)| format!("{url}={height}"))
            .collect();
        tracing::warn!(
            local_tip,
            stall_polls = tracker.stall_polls,
            peers = %peer_summary.join(", "),
            "Chain sync stalled — no local progress while peers report heights"
        );
    }
}

async fn select_transition_history_for_sync(
    state: &Arc<RwLock<NodeState>>,
    client: &reqwest::Client,
    peer_urls: &[String],
    peer_heights: &HashMap<String, u64>,
) -> anyhow::Result<Option<Vec<AuthenticatedValidatorSetSnapshot>>> {
    let candidates = fetch_peer_transition_histories(client, peer_urls, peer_heights).await;
    let (bootstrap, data_dir, hybrid_activation_height) = {
        let state = state.read().await;
        (
            state.validator_set_bootstrap.clone(),
            state.config.data_dir.clone(),
            state.config.vote_v4_activation_height,
        )
    };
    let checkpoint =
        crate::validator_set_history::checkpoint_from_env().map_err(anyhow::Error::msg)?;
    let local_transitions: Vec<AuthenticatedValidatorSetSnapshot> =
        crate::validator_set_history::load_checked(&data_dir)?
            .into_iter()
            .filter_map(|entry| entry.certificate)
            .collect();

    let canonical_tip = state.read().await.chain.tip_height()?;
    let required_anchor_heights: HashSet<u64> = local_transitions
        .iter()
        .map(|transition| transition.effective_from_height.saturating_sub(1))
        .filter(|height| *height <= canonical_tip)
        .collect();
    let canonical_anchors = {
        let state = state.read().await;
        let mut anchors = HashMap::new();
        for height in required_anchor_heights {
            if let Some(block) = state.chain.get_block_by_height(height)? {
                anchors.insert(height, block.hash());
            }
        }
        anchors
    };

    let mut valid = Vec::new();
    for candidate in candidates {
        match validate_peer_transition_certificate_chain(
            &candidate,
            &bootstrap,
            checkpoint.as_ref(),
            hybrid_activation_height,
        ) {
            Ok(()) => valid.push(candidate),
            Err(error) => tracing::warn!(
                source = %candidate.source,
                error = %error,
                "Rejected validator-set transition history"
            ),
        }
    }

    if valid.is_empty() && !local_transitions.is_empty() {
        let local = PeerTransitionHistory {
            source: "local-persisted-history".into(),
            advertised_tip: canonical_tip,
            transitions: local_transitions.clone(),
        };
        validate_peer_transition_history(
            &local,
            &bootstrap,
            checkpoint.as_ref(),
            canonical_tip,
            &canonical_anchors,
            hybrid_activation_height,
        )
        .map_err(anyhow::Error::msg)?;
        return Ok(Some(local_transitions));
    }

    if valid.is_empty() {
        if checkpoint.is_some() {
            anyhow::bail!(
                "no peer supplied a validator-set history containing the configured weak-subjectivity checkpoint"
            );
        }
        return Ok(None);
    }

    for left_index in 0..valid.len() {
        for right_index in (left_index + 1)..valid.len() {
            ensure_histories_are_prefix_compatible(
                &valid[left_index].transitions,
                &valid[right_index].transitions,
            )
            .map_err(|error| {
                anyhow::anyhow!(
                    "{error}: {} conflicts with {}",
                    valid[left_index].source,
                    valid[right_index].source
                )
            })?;
        }
    }

    let selected = valid
        .into_iter()
        .max_by_key(|candidate| {
            (
                candidate
                    .transitions
                    .last()
                    .map(|transition| transition.effective_from_height)
                    .unwrap_or_default(),
                candidate.transitions.len(),
            )
        })
        .expect("non-empty validated candidate list");
    if selected.transitions.is_empty() {
        Ok(None)
    } else {
        tracing::info!(
            source = %selected.source,
            transitions = selected.transitions.len(),
            "Selected independently validated validator-set transition history"
        );
        Ok(Some(selected.transitions))
    }
}

/// Index of the first transition to record from a validated peer history.
///
/// Peers may have pruned the history before a configured checkpoint; the
/// import then starts at the checkpoint. When the earlier transitions are
/// there, they are recorded too: a node rebuilt from genesis needs them to
/// verify the blocks between the first transition and the checkpoint. They are
/// used only if they lead from the deployment's bootstrap set, quorum by
/// quorum, to the exact checkpoint.
fn first_import_index(
    transitions: &[AuthenticatedValidatorSetSnapshot],
    bootstrap: &ValidatorSet,
    checkpoint: Option<&AuthenticatedValidatorSetSnapshot>,
    hybrid_activation_height: Option<u64>,
) -> usize {
    let Some(checkpoint) = checkpoint else {
        return 0;
    };
    let checkpoint_id = common::validator_snapshot_certificate_hash(checkpoint);
    let Some(checkpoint_index) = transitions.iter().position(|transition| {
        common::validator_snapshot_certificate_hash(transition) == checkpoint_id
    }) else {
        return 0;
    };
    if leads_from_bootstrap(
        &transitions[..checkpoint_index],
        bootstrap,
        checkpoint,
        hybrid_activation_height,
    ) {
        0
    } else {
        checkpoint_index
    }
}

/// Whether `earlier` leads from the bootstrap set to the exact checkpoint,
/// every step signed by a quorum of the set before it.
fn leads_from_bootstrap(
    earlier: &[AuthenticatedValidatorSetSnapshot],
    bootstrap: &ValidatorSet,
    checkpoint: &AuthenticatedValidatorSetSnapshot,
    hybrid_activation_height: Option<u64>,
) -> bool {
    let mut authority = bootstrap;
    earlier.iter().chain([checkpoint]).all(|transition| {
        let is_signed = transition
            .validate_against(authority, hybrid_activation_height)
            .is_ok();
        authority = &transition.validators;
        is_signed
    })
}

/// Whether a node at `tip` needs transitions from before `checkpoint` that
/// `transitions`, the best history of its peers, does not contain.
fn lacks_history_before_checkpoint(
    tip: u64,
    transitions: &[AuthenticatedValidatorSetSnapshot],
    bootstrap: &ValidatorSet,
    checkpoint: &AuthenticatedValidatorSetSnapshot,
    hybrid_activation_height: Option<u64>,
) -> bool {
    let earlier: Vec<_> = transitions
        .iter()
        .take_while(|transition| {
            transition.effective_from_height < checkpoint.effective_from_height
        })
        .cloned()
        .collect();
    tip.saturating_add(1) < checkpoint.effective_from_height
        && !leads_from_bootstrap(&earlier, bootstrap, checkpoint, hybrid_activation_height)
}

/// A transition that passed every check and may be recorded.
struct StagedTransition {
    transition: AuthenticatedValidatorSetSnapshot,
    previous: ValidatorSet,
    is_configured_checkpoint: bool,
}

/// Whether `block` carries a commit quorum of the set that `transition` names,
/// at the height where it takes effect.
fn is_certified_under(
    block: &common::Block,
    transition: &AuthenticatedValidatorSetSnapshot,
    hybrid_activation_height: Option<u64>,
) -> bool {
    block.header.height == transition.effective_from_height
        && block.header.prev_hash == transition.previous_block_hash
        && verify_block_consensus_certificate(
            block,
            &transition.validators,
            hybrid_activation_height,
        )
        .is_ok()
}

/// Select the prefix whose anchors are already present on the local canonical
/// chain. The complete eligible prefix is validated before the first write,
/// preventing an invalid peer suffix from causing partial state mutation.
/// `next_block` is the next block as a peer serves it, if it is at hand.
fn stage_transition_history_through(
    state: &NodeState,
    transitions: &[AuthenticatedValidatorSetSnapshot],
    requested_effective_height: u64,
    next_block: Option<&common::Block>,
) -> anyhow::Result<Vec<StagedTransition>> {
    let bootstrap = state.validator_set_bootstrap.clone();
    let canonical_tip = state.chain.tip_height()?;
    let max_effective_height = requested_effective_height.min(canonical_tip.saturating_add(1));
    let checkpoint =
        crate::validator_set_history::checkpoint_from_env().map_err(anyhow::Error::msg)?;
    let history = PeerTransitionHistory {
        source: "transition-import".into(),
        advertised_tip: u64::MAX,
        transitions: transitions.to_vec(),
    };
    let hybrid_activation_height = state.config.vote_v4_activation_height;
    validate_peer_transition_certificate_chain(
        &history,
        &bootstrap,
        checkpoint.as_ref(),
        hybrid_activation_height,
    )
    .map_err(anyhow::Error::msg)?;

    let first_import_index = first_import_index(
        transitions,
        &bootstrap,
        checkpoint.as_ref(),
        hybrid_activation_height,
    );
    let importable = transitions
        .iter()
        .enumerate()
        .skip(first_import_index)
        .filter(|(_, transition)| transition.effective_from_height <= max_effective_height);
    let mut anchors = HashMap::new();
    for (_, transition) in importable.clone() {
        let anchor_height = transition.effective_from_height.saturating_sub(1);
        let block = state
            .chain
            .get_block_by_height(anchor_height)?
            .ok_or_else(|| {
                anyhow::anyhow!("local canonical block {anchor_height} is unavailable")
            })?;
        anchors.insert(anchor_height, block.hash());
    }
    // The configured checkpoint itself needs no prior set, so this is used
    // only when the import starts at the first transition.
    let mut authority = bootstrap;
    let mut staged = Vec::new();
    for transition in transitions.iter().skip(first_import_index) {
        let is_configured_checkpoint = checkpoint.as_ref().is_some_and(|checkpoint| {
            common::validator_snapshot_certificate_hash(transition)
                == common::validator_snapshot_certificate_hash(checkpoint)
        });
        if !is_configured_checkpoint {
            transition
                .validate_against(&authority, hybrid_activation_height)
                .map_err(|error| anyhow::anyhow!("invalid transition certificate: {error}"))?;
        }
        if transition.effective_from_height <= max_effective_height {
            let anchor_height = transition.effective_from_height.saturating_sub(1);
            let canonical_hash = anchors.get(&anchor_height).ok_or_else(|| {
                anyhow::anyhow!("local canonical block {anchor_height} is unavailable")
            })?;
            if transition.previous_block_hash.as_str() != canonical_hash.as_str() {
                anyhow::bail!(
                    "transition at height {} anchors a conflicting fork",
                    transition.effective_from_height
                );
            }
            // Everything after this transition descends from it, so nothing
            // later can be recorded either. The blocks stay verifiable under
            // the history already recorded here.
            let certified_under_new_set = next_block.is_some_and(|block| {
                is_certified_under(block, transition, hybrid_activation_height)
            });
            if let Some(reason) = state.transition_conflict(transition, certified_under_new_set)? {
                tracing::warn!(
                    effective_from_height = transition.effective_from_height,
                    %reason,
                    "Not recording a peer's validator-set transition"
                );
                break;
            }
            staged.push(StagedTransition {
                transition: transition.clone(),
                previous: authority.clone(),
                is_configured_checkpoint,
            });
        }
        authority = transition.validators.clone();
    }

    Ok(staged)
}

/// Record `staged` in order. Returns how many were recorded, also when a
/// write failed after some of them.
fn record_staged_transitions(
    state: &NodeState,
    staged: &[StagedTransition],
) -> (usize, anyhow::Result<()>) {
    let data_dir = &state.config.data_dir;
    for (recorded, item) in staged.iter().enumerate() {
        let result = if item.is_configured_checkpoint {
            crate::validator_set_history::record_configured_checkpoint(data_dir, &item.transition)
        } else {
            crate::validator_set_history::record_authenticated(
                data_dir,
                item.transition.clone(),
                &item.previous,
                state.config.vote_v4_activation_height,
            )
        };
        if let Err(error) = result {
            return (recorded, Err(error.into()));
        }
    }
    (staged.len(), Ok(()))
}

/// Record the transitions of a validated peer history that take effect through
/// `requested_effective_height`, and follow the newest one.
pub(crate) async fn import_transition_history_through(
    state: &Arc<RwLock<NodeState>>,
    transitions: &[AuthenticatedValidatorSetSnapshot],
    requested_effective_height: u64,
) -> anyhow::Result<usize> {
    import_transition_history(state, transitions, requested_effective_height, None).await
}

/// [`import_transition_history_through`] the height of `next_block`, the next
/// block as a peer serves it.
pub(crate) async fn import_transition_history_for_block(
    state: &Arc<RwLock<NodeState>>,
    transitions: &[AuthenticatedValidatorSetSnapshot],
    next_block: &common::Block,
) -> anyhow::Result<usize> {
    let height = next_block.header.height;
    import_transition_history(state, transitions, height, Some(next_block)).await
}

async fn import_transition_history(
    state: &Arc<RwLock<NodeState>>,
    transitions: &[AuthenticatedValidatorSetSnapshot],
    requested_effective_height: u64,
    next_block: Option<&common::Block>,
) -> anyhow::Result<usize> {
    // Keep the state write guard through synchronous history persistence and
    // the runtime refresh. That makes the local tip/anchor snapshot and the
    // resulting file replacement one serialization interval with canonical
    // writers, and no vote is signed under a superseded set in between.
    let imported = {
        let mut state_guard = state.write().await;
        let staged = stage_transition_history_through(
            &state_guard,
            transitions,
            requested_effective_height,
            next_block,
        )?;
        let (recorded, result) = record_staged_transitions(&state_guard, &staged);
        // Also after a failed write: the transitions before it are recorded,
        // and the node must not go on with the set that they superseded.
        let followed = match staged[..recorded].last() {
            Some(newest) => state_guard.follow_recorded_transition(&newest.transition),
            None => Ok(()),
        };
        if let Err(error) = &followed {
            tracing::error!("{error:#}");
        }
        result?;
        followed?;
        recorded
    };
    if imported > 0 {
        if let Err(error) =
            crate::consensus_admission::try_activate_candidate_validator(state).await
        {
            tracing::warn!(%error, "Candidate auto-activation check failed after transition import");
        }
    }
    Ok(imported)
}

pub async fn run(state: Arc<RwLock<NodeState>>) {
    // Initial sync at startup.
    if let Err(e) = sync_once(Arc::clone(&state)).await {
        tracing::warn!("Initial chain sync failed: {}", e);
    }

    let mut ticker = interval(Duration::from_secs(SYNC_INTERVAL_SECS));
    let (peer_count, is_validator) = {
        let s = state.read().await;
        (s.config.peers.len(), s.config.is_validator)
    };
    if peer_count == 0 {
        // Block backfill is the only recovery path once commit gossip for a
        // block is lost (commits are round-scoped), so a validator without
        // HTTP peers can never rejoin a fleet it fell behind.
        tracing::warn!(
            is_validator,
            "Chain sync has no HTTP peers (CREG_PEERS is empty): this node cannot \
             backfill blocks it missed. Set CREG_PEERS to the other validators' API URLs."
        );
    }
    tracing::info!(
        "Chain sync running (interval: {}s, peers: {})",
        SYNC_INTERVAL_SECS,
        peer_count
    );

    loop {
        ticker.tick().await;
        if let Err(e) = sync_once(Arc::clone(&state)).await {
            tracing::debug!("Chain sync tick failed: {}", e);
        }
    }
}

async fn sync_once(state: Arc<RwLock<NodeState>>) -> anyhow::Result<()> {
    let (our_height, peer_urls) = {
        let mut s = state.write().await;
        s.reconcile_committed_pending_packages()?;
        s.reconcile_committed_pbft_rounds()?;
        (s.chain.tip_height()?, s.config.peers.clone())
    };

    let client = reqwest::Client::new();
    let (peer_height, peer_heights) = query_peer_heights(&client, &peer_urls).await;
    let transition_history =
        select_transition_history_for_sync(&state, &client, &peer_urls, &peer_heights).await?;

    {
        let mut s = state.write().await;
        s.sync_max_peer_tip = peer_height;
        s.sync_lag_blocks = sync_lag_blocks(our_height, peer_height);
    }

    if peer_height <= our_height {
        // A rebuilt node may already have all canonical blocks while its
        // durable authority history is missing. Recover the entire currently
        // anchored prefix even when there are no blocks to download.
        if let Some(transitions) = transition_history.as_deref() {
            import_transition_history_through(&state, transitions, our_height.saturating_add(1))
                .await?;
        }
        {
            let mut tracker = SYNC_STALL.lock().expect("sync stall mutex poisoned");
            tracker.last_height = our_height;
            tracker.stall_polls = 0;
        }
        tracing::debug!("Chain is up to date (height {})", our_height);
        return Ok(());
    }

    tracing::info!(
        "Chain sync: our height={} peer height={} — fetching {} blocks",
        our_height,
        peer_height,
        peer_height - our_height
    );
    {
        let s = state.read().await;
        let checkpoint =
            crate::validator_set_history::checkpoint_from_env().map_err(anyhow::Error::msg)?;
        if let (Some(checkpoint), Some(transitions)) = (checkpoint, transition_history.as_deref()) {
            if lacks_history_before_checkpoint(
                our_height,
                transitions,
                &s.validator_set_bootstrap,
                &checkpoint,
                s.config.vote_v4_activation_height,
            ) {
                // Blocks are still tried: those before the first missing
                // transition can be verified.
                tracing::error!(
                    checkpoint_height = checkpoint.effective_from_height,
                    "No peer serves the validator-set transitions from before the configured \
                     checkpoint, so the blocks they cover cannot be verified. Add a peer with the \
                     full transition history to CREG_PEERS"
                );
            }
        }
    }

    // Fetch each missing block in order and validate the chain linkage.
    let mut prev_hash = {
        let s = state.read().await;
        s.chain.tip_hash()?
    };

    for height in (our_height + 1)..=peer_height {
        let block = match fetch_block(&client, &peer_urls, height).await {
            Some(b) => b,
            None => {
                tracing::warn!("Could not fetch block {} from any peer", height);
                break;
            }
        };

        // Validate chain linkage. A mismatch means our local chain forked
        // from the network's canonical chain — attempt reorg recovery
        // instead of halting sync forever.
        if block.header.prev_hash != prev_hash {
            tracing::warn!(
                "Block {} has wrong prev_hash (expected {}, got {}) — \
                 local chain has diverged from peers, attempting reorg recovery",
                height,
                &prev_hash[..12],
                &block.header.prev_hash[..12]
            );
            match attempt_reorg_recovery(
                &state,
                &client,
                &peer_urls,
                height - 1,
                peer_height,
                transition_history.as_deref(),
            )
            .await
            {
                Ok(true) => {
                    tracing::info!("Reorg recovery succeeded — chain re-aligned with peers");
                }
                Ok(false) => {
                    tracing::warn!("Reorg recovery not applied — will retry on next sync tick");
                }
                Err(e) => {
                    tracing::error!("Reorg recovery failed: {}", e);
                }
            }
            break;
        }

        if block.header.height != height {
            tracing::error!(
                "Block claims height {} but we requested {}",
                block.header.height,
                height
            );
            break;
        }

        // A transition governing `height` is anchored to `height - 1`, which
        // is canonical locally after the linkage check. Import it before
        // selecting the authority used to verify this block.
        if let Some(transitions) = transition_history.as_deref() {
            import_transition_history_for_block(&state, transitions, &block).await?;
        }

        // Verify Publish evidence and the block-level PBFT certificate against
        // the validator set that was active at THIS block's height (ISSUE-016 /
        // ISSUE-050), rooted in the immutable deployment bootstrap when no
        // certified transition covers it.
        let (bootstrap_set, data_dir, hybrid_activation_height) = {
            let s = state.read().await;
            (
                s.validator_set_bootstrap.clone(),
                s.config.data_dir.clone(),
                s.config.vote_v4_activation_height,
            )
        };
        let effective_set = match crate::validator_set_history::verification_set_at(
            &data_dir,
            block.header.height,
            &bootstrap_set,
        ) {
            Ok(set) => set,
            Err(error) => {
                tracing::error!(
                    "Block {} lacks authenticated validator authority: {}",
                    height,
                    error
                );
                break;
            }
        };
        if let Err(e) =
            verify_block_consensus_certificate(&block, &effective_set, hybrid_activation_height)
        {
            tracing::error!(
                "Block {} failed PBFT certificate verification: {} — halting sync",
                height,
                e
            );
            break;
        }
        if let Err(e) = verify_block_signatures(&block, &effective_set) {
            tracing::error!(
                "Block {} failed signature verification: {} — halting sync",
                height,
                e
            );
            break;
        }

        prev_hash = block.hash();

        // Insert and index the block.
        {
            let mut s = state.write().await;
            s.chain.insert_block(&block)?;
            s.publisher_index.apply_block(&block);
            s.on_block_committed(&block);
            s.sync_max_peer_tip = peer_height;
            s.sync_lag_blocks = sync_lag_blocks(height, peer_height);
        }

        tracing::info!("Synced block {} ({})", height, &prev_hash[..12]);
    }

    let end_height = state.read().await.chain.tip_height()?;
    if end_height == our_height {
        record_sync_stall(our_height, &peer_heights);
    } else {
        let mut tracker = SYNC_STALL.lock().expect("sync stall mutex poisoned");
        tracker.last_height = end_height;
        tracker.stall_polls = 0;
    }

    Ok(())
}

/// Fetch a block at `height` from the first peer that serves one within the
/// block limits.
async fn fetch_block(
    client: &reqwest::Client,
    peer_urls: &[String],
    height: u64,
) -> Option<common::Block> {
    for url in peer_urls {
        let full_url = format!("{}/v1/blocks/{}", url.trim_end_matches('/'), height);
        let Ok(response) = client.get(&full_url).send().await else {
            continue;
        };
        if !response.status().is_success() {
            continue;
        }
        match read_block(response).await {
            Ok(block) => return Some(block),
            Err(error) => {
                tracing::warn!(peer = %url, height, %error, "Peer served an unusable block");
            }
        }
    }
    None
}

async fn read_block(mut response: reqwest::Response) -> anyhow::Result<common::Block> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            body.len() + chunk.len() <= MAX_BLOCK_RESPONSE_BYTES,
            "block response is larger than {MAX_BLOCK_RESPONSE_BYTES} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    let block: common::Block = serde_json::from_slice(&body)?;
    block.check_limits()?;
    Ok(block)
}

fn canonical_reorg_blocks(state: &NodeState) -> anyhow::Result<Vec<common::Block>> {
    let tip = state.chain.tip_height()?;
    let mut canonical_blocks = Vec::with_capacity((tip + 1) as usize);
    for height in 0..=tip {
        let block = state.chain.get_block_by_height(height)?.ok_or_else(|| {
            anyhow::anyhow!(
                "canonical block {} is missing while rebuilding reorg state",
                height
            )
        })?;
        canonical_blocks.push(block);
    }
    Ok(canonical_blocks)
}

fn rebuild_reorg_derived_state(state: &mut NodeState) -> anyhow::Result<()> {
    state.chain.rebuild_package_index()?;
    let canonical_blocks = canonical_reorg_blocks(state)?;
    state
        .publisher_index
        .rebuild_from_chain(canonical_blocks.iter());
    Ok(())
}

fn rebuild_reorg_derived_state_during_adoption(
    state: &mut NodeState,
    guard: &crate::chain_store::ReorgMutationGuard,
) -> anyhow::Result<()> {
    state.chain.rebuild_package_index_for_reorg(guard)?;
    let canonical_blocks = canonical_reorg_blocks(state)?;
    state
        .publisher_index
        .rebuild_from_chain(canonical_blocks.iter());
    Ok(())
}

fn reconciled_forced_inclusion_tracker(
    forced_inclusion_before: &crate::state::ForcedInclusionTracker,
    canonical_transaction_hashes: &HashSet<String>,
    durable_work: Vec<(Transaction, u64)>,
) -> crate::state::ForcedInclusionTracker {
    let mut tracker = forced_inclusion_before.clone();
    let canonical_hashes: Vec<String> = canonical_transaction_hashes.iter().cloned().collect();
    tracker.mark_included(&canonical_hashes);
    for (transaction, submitted_at_height) in durable_work {
        tracker.submit(transaction, submitted_at_height);
    }
    tracker
}

fn rebuild_reorg_operational_state(
    state: &mut NodeState,
    guard: &crate::chain_store::ReorgMutationGuard,
    abandoned_branch: &[common::Block],
    forced_inclusion_before: &crate::state::ForcedInclusionTracker,
) -> anyhow::Result<()> {
    let canonical_blocks = canonical_reorg_blocks(state)?;
    let canonical_transaction_hashes: HashSet<String> = canonical_blocks
        .iter()
        .flat_map(|block| block.transactions.iter())
        .map(common::transaction_hash)
        .collect();
    let durable_work = state
        .chain
        .reconcile_finalized_work_after_reorg(
            guard,
            abandoned_branch,
            &canonical_transaction_hashes,
        )
        .context("reconcile finalized work against adopted reorg branch")?;

    state.forced_inclusion_tracker = reconciled_forced_inclusion_tracker(
        forced_inclusion_before,
        &canonical_transaction_hashes,
        durable_work,
    );
    Ok(())
}

fn restore_reorg_branch(
    state: &mut NodeState,
    reorg_guard: &crate::chain_store::ReorgMutationGuard,
    forced_inclusion_before: &crate::state::ForcedInclusionTracker,
) -> anyhow::Result<()> {
    // The tracker is in-memory only. Restore it even if durable recovery below
    // fails so a declined reorg cannot silently reset censorship deadlines.
    state.forced_inclusion_tracker = forced_inclusion_before.clone();
    if !state
        .chain
        .recover_incomplete_reorg_with_guard(reorg_guard)?
    {
        anyhow::bail!("cannot restore reorg branch without an active journal");
    }
    // ChainStore restores the canonical mapping, package/namespace state, and
    // the pre-reorg durable work snapshot before clearing the journal. Rebuild
    // only the remaining in-memory publisher view here: calling the public
    // package rebuild would try to acquire an ordinary store mutation guard
    // while `reorg_guard` still exclusively owns that store.
    let canonical_blocks = canonical_reorg_blocks(state)?;
    state
        .publisher_index
        .rebuild_from_chain(canonical_blocks.iter());
    Ok(())
}

/// Attempt to recover from a fork between the local chain and the network.
///
/// `local_tip` is the highest local height that conflicts with the peers'
/// branch (the block whose hash the peers' next block does not link to).
///
/// Strategy (longest-valid-chain):
///   1. Walk back from `local_tip` (bounded by `MAX_REORG_DEPTH`) comparing
///      local block hashes with peer block hashes to find the common ancestor.
///   2. Fetch the peers' branch from `ancestor+1..=peer_height`, verifying
///      linkage and the PBFT signature quorum on every block *before*
///      mutating any local state.
///   3. Only adopt the new branch if it is strictly longer than ours.
///   4. Roll back to the ancestor, insert the new branch, rebuild the package
///      and publisher indexes, and record a `ReorgEvent` for /v1/reorgs.
///
/// Returns Ok(true) if the reorg was applied, Ok(false) if it was declined
/// (no ancestor found within depth limit, branch invalid, or not longer).
async fn attempt_reorg_recovery(
    state: &Arc<RwLock<NodeState>>,
    client: &reqwest::Client,
    peer_urls: &[String],
    local_tip: u64,
    peer_height: u64,
    transition_history: Option<&[AuthenticatedValidatorSetSnapshot]>,
) -> anyhow::Result<bool> {
    // ── 1. Find the common ancestor ───────────────────────────────────────
    let floor = local_tip.saturating_sub(MAX_REORG_DEPTH);
    let mut ancestor: Option<(u64, String)> = None;

    for k in (floor..=local_tip).rev() {
        let ours = {
            let s = state.read().await;
            s.chain.get_block_by_height(k)?
        };
        let Some(ours) = ours else { continue };
        let Some(theirs) = fetch_block(client, peer_urls, k).await else {
            tracing::warn!(
                "Reorg recovery: could not fetch peer block {} — aborting",
                k
            );
            return Ok(false);
        };
        if ours.hash() == theirs.hash() {
            ancestor = Some((k, ours.hash()));
            break;
        }
    }

    let Some((fork_height, ancestor_hash)) = ancestor else {
        tracing::error!(
            "Reorg recovery: no common ancestor within {} blocks of height {} — \
             this fork is too deep to auto-recover; operator intervention required",
            MAX_REORG_DEPTH,
            local_tip
        );
        return Ok(false);
    };

    // ── 2. Fetch and fully validate the peers' branch before adopting ────
    let (_validator_set, bootstrap_set, data_dir, hybrid_activation_height) = {
        let s = state.read().await;
        (
            s.validator_set.clone(),
            s.validator_set_bootstrap.clone(),
            s.config.data_dir.clone(),
            s.config.vote_v4_activation_height,
        )
    };

    if let Some(transitions) = transition_history {
        let checkpoint =
            crate::validator_set_history::checkpoint_from_env().map_err(anyhow::Error::msg)?;
        let candidate_history = PeerTransitionHistory {
            source: "candidate-reorg-branch".into(),
            advertised_tip: peer_height,
            transitions: transitions.to_vec(),
        };
        validate_peer_transition_certificate_chain(
            &candidate_history,
            &bootstrap_set,
            checkpoint.as_ref(),
            hybrid_activation_height,
        )
        .map_err(anyhow::Error::msg)?;

        let retained_local: Vec<_> = crate::validator_set_history::load_checked(&data_dir)?
            .into_iter()
            .filter(|entry| entry.effective_from_height <= fork_height.saturating_add(1))
            .filter_map(|entry| entry.certificate)
            .collect();
        if let Err(error) = ensure_histories_are_prefix_compatible(&retained_local, transitions) {
            tracing::error!(
                "Reorg recovery: peer validator authority conflicts at or before the common ancestor: {}",
                error
            );
            return Ok(false);
        }
        let retained_anchor_heights: HashSet<_> = transitions
            .iter()
            .map(|transition| transition.effective_from_height.saturating_sub(1))
            .filter(|height| *height <= fork_height)
            .collect();
        let retained_anchors = {
            let s = state.read().await;
            let mut anchors = HashMap::new();
            for height in retained_anchor_heights {
                let Some(block) = s.chain.get_block_by_height(height)? else {
                    tracing::error!(
                        "Reorg recovery: canonical validator anchor {} is unavailable",
                        height
                    );
                    return Ok(false);
                };
                anchors.insert(height, block.hash());
            }
            anchors
        };
        if let Err(error) =
            validate_peer_transition_anchors(&candidate_history, fork_height, &retained_anchors)
        {
            tracing::error!(
                "Reorg recovery: peer validator authority conflicts before the fork: {}",
                error
            );
            return Ok(false);
        }
    }

    let mut new_branch: Vec<common::Block> = Vec::new();
    let mut link_hash = ancestor_hash.clone();
    for h in (fork_height + 1)..=peer_height {
        let Some(b) = fetch_block(client, peer_urls, h).await else {
            tracing::warn!(
                "Reorg recovery: peer branch incomplete at height {} — aborting",
                h
            );
            return Ok(false);
        };
        if b.header.height != h {
            tracing::warn!(
                "Reorg recovery: block claims height {} at {} — aborting",
                b.header.height,
                h
            );
            return Ok(false);
        }
        if b.header.prev_hash != link_hash {
            tracing::warn!(
                "Reorg recovery: peer branch broke linkage at height {} — aborting",
                h
            );
            return Ok(false);
        }
        if let Some(transitions) = transition_history {
            if let Some(transition) = transitions
                .iter()
                .find(|transition| transition.effective_from_height == h)
            {
                if transition.previous_block_hash != link_hash {
                    tracing::error!(
                        "Reorg recovery: validator transition at height {} anchors a different fork",
                        h
                    );
                    return Ok(false);
                }
            }
        }
        let effective_set = if let Some(transitions) = transition_history {
            transition_history_set_at(transitions, &bootstrap_set, b.header.height)
        } else {
            match crate::validator_set_history::verification_set_at(
                &data_dir,
                b.header.height,
                &bootstrap_set,
            ) {
                Ok(set) => set,
                Err(error) => {
                    tracing::error!(
                        "Reorg branch height {} lacks authenticated validator authority: {}",
                        h,
                        error
                    );
                    return Ok(false);
                }
            }
        };
        if let Err(e) =
            verify_block_consensus_certificate(&b, &effective_set, hybrid_activation_height)
        {
            tracing::error!(
                "Reorg recovery: peer branch block {} failed PBFT certificate verification: {} — refusing to adopt fork",
                h,
                e
            );
            return Ok(false);
        }
        if let Err(e) = verify_block_signatures(&b, &effective_set) {
            tracing::error!(
                "Reorg recovery: peer branch block {} failed signature verification: {} — \
                 refusing to adopt fork",
                h,
                e
            );
            return Ok(false);
        }
        link_hash = b.hash();
        new_branch.push(b);
    }

    // ── 3. Longest-chain rule: only adopt a strictly longer branch ───────
    let new_tip_height = fork_height + new_branch.len() as u64;
    if new_tip_height <= local_tip {
        tracing::warn!(
            "Reorg recovery: peer branch tip {} is not longer than local tip {} — keeping ours",
            new_tip_height,
            local_tip
        );
        return Ok(false);
    }

    // Namespace ownership validation is stateful. Verify the complete branch
    // against common-ancestor-derived state in a physical RocksDB checkpoint
    // before changing any live canonical height mapping.
    {
        let s = state.read().await;
        if s.chain.tip_height()? != local_tip
            || s.chain
                .get_block_by_height(fork_height)?
                .is_none_or(|block| block.hash() != ancestor_hash)
        {
            tracing::warn!(
                "Reorg recovery: local canonical chain changed during branch download — retrying"
            );
            return Ok(false);
        }
        if let Err(error) = s.chain.preflight_reorg_branch(fork_height, &new_branch) {
            tracing::error!(
                "Reorg recovery: candidate branch failed isolated CR-07 preflight: {}",
                error
            );
            return Ok(false);
        }
    }

    // ── 4. Apply: rewind, rebuild the ancestor, adopt, then commit metadata ─
    {
        let mut s = state.write().await;
        if s.chain.tip_height()? != local_tip
            || s.chain
                .get_block_by_height(fork_height)?
                .is_none_or(|block| block.hash() != ancestor_hash)
        {
            tracing::warn!(
                "Reorg recovery: local canonical chain changed after preflight — retrying"
            );
            return Ok(false);
        }

        let mut old_branch = Vec::with_capacity((local_tip - fork_height) as usize);
        for height in (fork_height + 1)..=local_tip {
            old_branch.push(s.chain.get_block_by_height(height)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "canonical block {} disappeared before reorg adoption",
                    height
                )
            })?);
        }
        let forced_inclusion_before = s.forced_inclusion_tracker.clone();
        let reorg_guard = s
            .chain
            .begin_reorg_journal(fork_height, &old_branch)
            .context("persist old canonical branch before reorg adoption")?;

        let adoption = (|| -> anyhow::Result<Vec<String>> {
            let abandoned = s
                .chain
                .rollback_to_height_for_reorg(&reorg_guard, fork_height)?;
            // rollback_to_height only rewinds canonical height mappings. Clear
            // and replay all namespace/package/nonces from the common prefix
            // before the first candidate transition is validated.
            rebuild_reorg_derived_state_during_adoption(&mut s, &reorg_guard)?;
            for block in &new_branch {
                s.chain
                    .insert_block_for_reorg(&reorg_guard, block)
                    .with_context(|| {
                        format!(
                            "apply preflighted reorg block at height {}",
                            block.header.height
                        )
                    })?;
            }
            rebuild_reorg_derived_state_during_adoption(&mut s, &reorg_guard)?;
            Ok(abandoned)
        })();

        let abandoned = match adoption {
            Ok(abandoned) => abandoned,
            Err(error) => {
                let restore = restore_reorg_branch(&mut s, &reorg_guard, &forced_inclusion_before);
                return match restore {
                    Ok(()) => Err(error.context(
                        "preflighted reorg failed during live application; old branch restored",
                    )),
                    Err(restore_error) => Err(anyhow::anyhow!(
                        "preflighted reorg failed during live application ({error}); \
                         restoring the old branch also failed ({restore_error})"
                    )),
                };
            }
        };

        if let Err(error) = rebuild_reorg_operational_state(
            &mut s,
            &reorg_guard,
            &old_branch,
            &forced_inclusion_before,
        ) {
            let restore = restore_reorg_branch(&mut s, &reorg_guard, &forced_inclusion_before);
            return match restore {
                Ok(()) => Err(error
                    .context("reorg operational-state reconciliation failed; old branch restored")),
                Err(restore_error) => Err(anyhow::anyhow!(
                    "reorg operational-state reconciliation failed ({error}); \
                     restoring the old branch also failed ({restore_error})"
                )),
            };
        }

        // Validator history remains untouched until the complete candidate
        // chain and every live derived index have been rebuilt successfully.
        if let Err(error) =
            crate::validator_set_history::truncate_after_reorg(&data_dir, fork_height)
        {
            let restore = restore_reorg_branch(&mut s, &reorg_guard, &forced_inclusion_before);
            return match restore {
                Ok(()) => Err(error.context(
                    "validator history truncation failed after candidate adoption; old branch restored",
                )),
                Err(restore_error) => Err(anyhow::anyhow!(
                    "validator history truncation failed after candidate adoption ({error}); \
                     restoring the old branch also failed ({restore_error})"
                )),
            };
        }

        // Keep the NodeState write lock through synchronous history persistence
        // and journal commit. No API, producer, or gossip receiver can accept a
        // mutation that would otherwise be erased by crash recovery.
        if let Some(transitions) = transition_history {
            let imported = stage_transition_history_through(
                &s,
                transitions,
                new_tip_height.saturating_add(1),
                None,
            )
            .and_then(|staged| record_staged_transitions(&s, &staged).1);
            if let Err(error) = imported {
                let recovery = restore_reorg_branch(&mut s, &reorg_guard, &forced_inclusion_before);
                return match recovery {
                    Ok(()) => Err(error.context(
                        "validator history import failed after candidate adoption; old branch restored",
                    )),
                    Err(recovery_error) => Err(anyhow::anyhow!(
                        "validator history import failed after candidate adoption ({error}); \
                         recovering the old branch also failed ({recovery_error})"
                    )),
                };
            }
        }

        if let Err(error) = s.chain.complete_reorg_journal(&reorg_guard) {
            let recovery = restore_reorg_branch(&mut s, &reorg_guard, &forced_inclusion_before);
            return match recovery {
                Ok(()) => {
                    Err(error
                        .context("reorg commit marker could not be cleared; old branch restored"))
                }
                Err(recovery_error) => Err(anyhow::anyhow!(
                    "reorg commit marker could not be cleared ({error}); \
                     recovering the old branch also failed ({recovery_error})"
                )),
            };
        }
        s.record_reorg(local_tip - fork_height, abandoned, link_hash.clone());
    }

    tracing::info!(
        "Reorg applied: fork at height {}, new tip {} ({})",
        fork_height,
        new_tip_height,
        &link_hash[..link_hash.len().min(12)]
    );
    Ok(true)
}

fn require_header_matches_validator_set(
    block: &common::Block,
    validator_set: &ValidatorSet,
) -> anyhow::Result<()> {
    let expected_set_hash = common::canonical_validator_set_hash(validator_set);
    if block.header.validator_set_hash != expected_set_hash {
        anyhow::bail!("block validator-set hash does not match authenticated authority");
    }
    Ok(())
}

/// Verify the block-level PBFT COMMIT certificate and every header commitment
/// before any transaction-specific evidence is considered. This covers blocks
/// containing governance or validator lifecycle transactions as well as
/// package publications. Signatures follow ADR-017's height rule for the
/// signed `hybrid_activation_height`.
pub(crate) fn verify_block_consensus_certificate(
    block: &common::Block,
    validator_set: &ValidatorSet,
    hybrid_activation_height: Option<u64>,
) -> anyhow::Result<()> {
    if block.header.height == 0 {
        return Ok(());
    }
    if validator_set.validators.is_empty() {
        anyhow::bail!("cannot verify block: validator set is empty");
    }

    require_header_matches_validator_set(block, validator_set)?;
    let expected_merkle_root = common::merkle_root(&block.transactions);
    if block.header.merkle_root != expected_merkle_root {
        anyhow::bail!("block transaction Merkle root is invalid");
    }
    if block.header.vrf_output.is_some() != block.header.vrf_proof.is_some() {
        anyhow::bail!("block must carry both VRF output and proof or neither");
    }

    let mut round = consensus::pbft::PbftRound::with_config(
        block.clone(),
        validator_set.clone().into(),
        consensus::pbft::PbftConfig {
            hybrid_activation_height,
            ..consensus::pbft::PbftConfig::default()
        },
    );
    round
        .pre_prepare(&block.header.proposer_id)
        .map_err(|error| anyhow::anyhow!("invalid PBFT pre-prepare: {error}"))?;
    let require_hybrid = common::validator_signature::hybrid_signatures_required(
        hybrid_activation_height,
        block.header.height,
    );

    let allow_small_cluster_quorum = !cfg!(feature = "phase-c-real-fleet")
        && std::env::var("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM")
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    let validator_count = validator_set
        .validators
        .iter()
        .filter(|validator| common::validator_status_is_active(&validator.status))
        .count();
    if cfg!(feature = "phase-c-real-fleet") && validator_count < 4 {
        anyhow::bail!("Phase C block verification requires at least four active validators");
    }
    let quorum = if validator_count == 3 && allow_small_cluster_quorum {
        2
    } else {
        (2 * validator_count / 3) + 1
    };
    let mut seen = HashSet::new();
    let block_hash = block.hash();
    let mut valid_commits = 0usize;
    for signature in &block.pbft_signatures {
        if !seen.insert(signature.validator_id.clone()) {
            anyhow::bail!("PBFT certificate contains a duplicate validator identity");
        }
        let validator = validator_set
            .validators
            .iter()
            .find(|validator| validator.id == signature.validator_id)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "PBFT certificate names unknown validator {}",
                    signature.validator_id
                )
            })?;
        if !common::validator_status_is_active(&validator.status) {
            anyhow::bail!(
                "PBFT certificate names inactive validator {}",
                signature.validator_id
            );
        }
        if !validator.pubkey.eq_ignore_ascii_case(&signature.pubkey) {
            anyhow::bail!(
                "PBFT certificate pubkey mismatch for validator {}",
                signature.validator_id
            );
        }
        let message = consensus::pbft::pbft_signature_message("commit", &block_hash);
        common::validator_signature::verify_validator_signature(
            &validator.pubkey,
            validator.pq_pubkey.as_deref(),
            message.as_bytes(),
            &signature.signature,
            signature.pq_signature.as_deref(),
            require_hybrid,
        )
        .map_err(|error| {
            anyhow::anyhow!(
                "invalid PBFT COMMIT signature from {}: {error}",
                signature.validator_id
            )
        })?;
        valid_commits += 1;
    }
    if valid_commits < quorum {
        anyhow::bail!(
            "PBFT certificate has {} valid commits, requires {} of {} validators",
            valid_commits,
            quorum,
            validator_count
        );
    }
    Ok(())
}

/// Verify consensus-grade package evidence on every Publish transaction in a block.
///
/// Each `ChainRecord` in the block must carry at least `⌊2n/3⌋ + 1` valid
/// Ed25519 signatures from validators in the authenticated set for this
/// height, where each signature is over the domain-separated payload produced
/// by `crate::gossip::canonical_vote_message(...)`.
///
/// Non-Publish transactions are covered by the block-level PBFT certificate
/// above and remain subject to their state-transition validation rules.
///   * Single-validator deployments still require the one validator's signature.
pub(crate) fn verify_block_signatures(
    block: &common::Block,
    validator_set: &ValidatorSet,
) -> anyhow::Result<()> {
    // Genesis has no signatures by design.
    if block.header.height == 0 {
        return Ok(());
    }

    let n = validator_set
        .validators
        .iter()
        .filter(|validator| common::validator_status_is_active(&validator.status))
        .count();
    if n == 0 {
        anyhow::bail!("cannot verify block: local validator set is empty");
    }
    require_header_matches_validator_set(block, validator_set)?;

    for (tx_idx, tx) in block.transactions.iter().enumerate() {
        let (record, publisher_authorization_digest) = match tx {
            Transaction::Publish(record) => (record, None),
            Transaction::PublishAuthorizedV1 {
                record,
                authorization,
                ..
            } => (
                record,
                Some(authorization.authorization_digest(&record.id, &record.content_hash)),
            ),
            _ => continue,
        };
        let canonical = record.id.canonical();
        consensus::verify_package_committee_quorum(
            record,
            publisher_authorization_digest.as_deref(),
            validator_set,
        )
        .map_err(|error| anyhow::anyhow!("tx {} ({}): {}", tx_idx, canonical, error))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ensure_histories_are_prefix_compatible, first_import_index,
        reconciled_forced_inclusion_tracker, validate_peer_transition_anchors,
        validate_peer_transition_certificate_chain, validate_peer_transition_history,
        verify_block_consensus_certificate, verify_block_signatures, PeerTransitionHistory,
    };
    use chrono::Utc;
    use common::{
        merkle_root, validator_set_transition_message, AnalysisBundleRefs,
        AuthenticatedValidatorSetSnapshot, Block, BlockHeader, ChainRecord,
        DeterministicRiskSummary, PackageId, PackageStatus, Transaction, Validator, ValidatorSet,
        ValidatorSetTransitionSignature, ValidatorSignature, ValidatorVote,
        VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
    };
    use consensus::{aggregate_evidence_votes, EvidenceVoteOutcome};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::{HashMap, HashSet};

    #[derive(Clone, Copy)]
    enum VotePayloadFormat {
        Canonical,
        Legacy,
    }

    fn validator(id: &str, signing_key: &SigningKey) -> Validator {
        Validator {
            id: id.into(),
            alias: id.into(),
            pubkey: hex::encode(signing_key.verifying_key().as_bytes()),
            eth_address: String::new(),
            stake: 100,
            reputation: 100,
            status: "online".into(),
            performance_score: 500,
            contribution_count: 0,
            pq_pubkey: None,
        }
    }

    fn validator_set(keys: &[SigningKey]) -> ValidatorSet {
        ValidatorSet::new(
            keys.iter()
                .enumerate()
                .map(|(index, key)| validator(&format!("validator-{index}"), key))
                .collect(),
        )
    }

    fn signed_transition(
        effective_from_height: u64,
        previous_block_hash: &str,
        previous: &ValidatorSet,
        next: &ValidatorSet,
        previous_keys: &[SigningKey],
    ) -> AuthenticatedValidatorSetSnapshot {
        let mut transition = AuthenticatedValidatorSetSnapshot {
            schema_version: VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
            effective_from_height,
            previous_block_hash: previous_block_hash.into(),
            previous_validator_set_hash: common::canonical_validator_set_hash(previous),
            validators: next.clone(),
            validator_set_hash: common::canonical_validator_set_hash(next),
            transition_signatures: Vec::new(),
        };
        let message = validator_set_transition_message(&transition);
        let quorum = (2 * previous.validators.len()) / 3 + 1;
        transition.transition_signatures = previous
            .validators
            .iter()
            .zip(previous_keys)
            .take(quorum)
            .map(|(validator, key)| ValidatorSetTransitionSignature {
                validator_id: validator.id.clone(),
                validator_pubkey: validator.pubkey.clone(),
                signature: hex::encode(key.sign(message.as_bytes()).to_bytes()),
                pq_signature: None,
            })
            .collect();
        transition
    }

    fn signed_approval(
        validator_id: &str,
        signing_key: &SigningKey,
        canonical: &str,
        content_hash: &str,
        format: VotePayloadFormat,
    ) -> ValidatorSignature {
        let validator_pubkey = hex::encode(signing_key.verifying_key().as_bytes());
        let analysis_bundles = AnalysisBundleRefs {
            policy_bundle_id: "policy-v1".into(),
            feature_schema_id: "features-v1".into(),
            expert_bundle_id: "experts-v1".into(),
            embedding_model_id: "embeddings-v1".into(),
            index_epoch: "index-epoch-1".into(),
            threshold_profile_id: "thresholds-v1".into(),
            llm_prompt_profile_id: "llm-prompt-v1".into(),
            osv_snapshot_epoch: "osv-off".into(),
        };
        let evidence_digest =
            common::sha256_hex(format!("{canonical}:{content_hash}:sync-test-evidence").as_bytes());
        let ml_model_version = "creg-detect-v1.0.0".to_string();
        let message = match format {
            VotePayloadFormat::Canonical => crate::gossip::canonical_vote_message(
                canonical,
                content_hash,
                true,
                &validator_pubkey,
                &common::scanner_profile_digest(&ml_model_version, &analysis_bundles),
                &evidence_digest,
            ),
            VotePayloadFormat::Legacy => format!("{}-{}", canonical, content_hash),
        };

        ValidatorSignature {
            validator_id: validator_id.into(),
            validator_pubkey,
            signature: hex::encode(signing_key.sign(message.as_bytes()).to_bytes()),
            vote: ValidatorVote::Approve,
            signed_at: Utc::now(),
            ml_model_version,
            analysis_bundles,
            evidence_digest,
            deterministic_risk: DeterministicRiskSummary::default(),
            is_mandatory: true,
            ..Default::default()
        }
    }

    fn publish_block(
        record: ChainRecord,
        validator_set: &ValidatorSet,
        signing_keys: &[(&str, SigningKey)],
    ) -> Block {
        publish_block_at(1, record, validator_set, signing_keys)
    }

    fn publish_block_at(
        height: u64,
        record: ChainRecord,
        validator_set: &ValidatorSet,
        signing_keys: &[(&str, SigningKey)],
    ) -> Block {
        let tx = Transaction::Publish(record);
        let prev_hash = Block::genesis().hash();
        let active: Vec<_> = validator_set
            .validators
            .iter()
            .map(|validator| consensus::vrf::VrfValidator {
                id: validator.id.clone(),
                pubkey: validator.pubkey.clone(),
                vrf_output: None,
                vrf_proof: None,
            })
            .collect();
        let proposer_id = consensus::vrf::select_proposer_deterministic(&active, &prev_hash)
            .expect("test validator set selects a proposer");
        let mut block = Block {
            header: BlockHeader {
                height,
                prev_hash,
                merkle_root: merkle_root(std::slice::from_ref(&tx)),
                proposer_id,
                timestamp: Utc::now(),
                validator_set_hash: common::canonical_validator_set_hash(validator_set),
                vrf_output: None,
                vrf_proof: None,
                view_number: 0,
                view_change_certificate: vec![],
                status_root: None,
            },
            transactions: vec![tx],
            pbft_signatures: vec![],
        };
        let block_hash = block.hash();
        block.pbft_signatures = signing_keys
            .iter()
            .map(|(validator_id, key)| common::BlockSignature {
                validator_id: (*validator_id).to_string(),
                pubkey: hex::encode(key.verifying_key().as_bytes()),
                signature: hex::encode(
                    key.sign(
                        consensus::pbft::pbft_signature_message("commit", &block_hash).as_bytes(),
                    )
                    .to_bytes(),
                ),
                pq_signature: None,
            })
            .collect();
        block
    }

    fn authority_block_at(
        height: u64,
        validator_set: &ValidatorSet,
        signing_keys: &[(&str, SigningKey)],
    ) -> Block {
        let prev_hash = Block::genesis().hash();
        let active: Vec<_> = validator_set
            .validators
            .iter()
            .map(|validator| consensus::vrf::VrfValidator {
                id: validator.id.clone(),
                pubkey: validator.pubkey.clone(),
                vrf_output: None,
                vrf_proof: None,
            })
            .collect();
        let proposer_id = consensus::vrf::select_proposer_deterministic(&active, &prev_hash)
            .expect("test validator set selects a proposer");
        let mut block = Block {
            header: BlockHeader {
                height,
                prev_hash,
                merkle_root: merkle_root(&[]),
                proposer_id,
                timestamp: Utc::now(),
                validator_set_hash: common::canonical_validator_set_hash(validator_set),
                vrf_output: None,
                vrf_proof: None,
                view_number: 0,
                view_change_certificate: vec![],
                status_root: None,
            },
            transactions: vec![],
            pbft_signatures: vec![],
        };
        let block_hash = block.hash();
        block.pbft_signatures = signing_keys
            .iter()
            .map(|(validator_id, key)| common::BlockSignature {
                validator_id: (*validator_id).to_string(),
                pubkey: hex::encode(key.verifying_key().as_bytes()),
                signature: hex::encode(
                    key.sign(
                        consensus::pbft::pbft_signature_message("commit", &block_hash).as_bytes(),
                    )
                    .to_bytes(),
                ),
                pq_signature: None,
            })
            .collect();
        block
    }

    fn publish_record(
        package_id: &PackageId,
        content_hash: &str,
        validator_signatures: Vec<ValidatorSignature>,
    ) -> ChainRecord {
        ChainRecord {
            id: package_id.clone(),
            content_hash: content_hash.into(),
            ipfs_cid: "bafytestcid".into(),
            publisher_pubkey: "publisher-pubkey".into(),
            block_hash: String::new(),
            published_at: Utc::now(),
            validator_signatures,
            status: PackageStatus::Verified,
            shielded: false,
            key_bundle: None,
            pgp_fingerprint: None,
            pgp_signature_sha256: String::new(),
            pgp_public_key_sha256: String::new(),
            findings: vec![],
            analysis_bundles: AnalysisBundleRefs::default(),
            evidence_digest: String::new(),
            deterministic_risk: DeterministicRiskSummary::default(),
            access_count: 0,
            last_accessed: None,
            threshold: 0,
            publisher_pubkeys: vec![],
            manifest: None,
            analysis_committee_size: 0,
            analysis_selection_seed: String::new(),
            analysis_effective_size: 0,
            analysis_mandatory_contributed: 0,
            analysis_committee: None,
        }
    }

    #[test]
    fn sync_lag_blocks_saturates_at_zero_when_caught_up() {
        assert_eq!(super::sync_lag_blocks(10, 10), 0);
        assert_eq!(super::sync_lag_blocks(12, 10), 0);
        assert_eq!(super::sync_lag_blocks(3, 8), 5);
    }

    /// A peer that answers every request with `body`.
    async fn block_peer(body: Vec<u8>) -> String {
        let app = axum::Router::new().fallback(move || {
            let body = body.clone();
            async move { body }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{address}")
    }

    fn block_with(transactions: Vec<Transaction>) -> Block {
        Block {
            transactions,
            ..Block::genesis()
        }
    }

    fn revocation(reason_len: usize) -> Transaction {
        Transaction::Revoke {
            package_canonical: "npm:sync-limit@1.0.0".into(),
            reason: "r".repeat(reason_len),
            revoked_by: "validator-1".into(),
            evidence_hash: "ab".repeat(32),
        }
    }

    #[tokio::test]
    async fn sync_passes_over_a_peer_that_serves_an_oversized_block() {
        let client = reqwest::Client::new();
        let good = block_with(vec![revocation(1)]);
        let good_peer = block_peer(serde_json::to_vec(&good).unwrap()).await;
        // The last response is small once parsed, but too long to read.
        let mut padded = serde_json::to_vec(&good).unwrap();
        padded.resize(super::MAX_BLOCK_RESPONSE_BYTES + 1, b' ');
        for body in [
            serde_json::to_vec(&block_with(vec![
                revocation(1);
                common::MAX_TXS_PER_BLOCK + 1
            ]))
            .unwrap(),
            serde_json::to_vec(&block_with(vec![revocation(common::MAX_BLOCK_BYTES)])).unwrap(),
            padded,
        ] {
            let bad_peer = block_peer(body).await;
            assert!(
                super::fetch_block(&client, std::slice::from_ref(&bad_peer), 1)
                    .await
                    .is_none()
            );
            let block = super::fetch_block(&client, &[bad_peer, good_peer.clone()], 1)
                .await
                .expect("the next peer serves the block");
            assert_eq!(block.transactions.len(), 1);
        }
    }

    #[test]
    fn reorg_tracker_preserves_deadlines_and_removes_newly_canonical_work() {
        let revoke = |name: &str| Transaction::Revoke {
            package_canonical: format!("npm:{name}@1.0.0"),
            reason: "reorg-test".into(),
            revoked_by: "validator-1".into(),
            evidence_hash: common::sha256_hex(name.as_bytes()),
        };
        let preserved = revoke("preserved");
        let newly_canonical = revoke("newly-canonical");
        let abandoned = revoke("abandoned");
        let preserved_hash = common::transaction_hash(&preserved);
        let canonical_hash = common::transaction_hash(&newly_canonical);
        let abandoned_hash = common::transaction_hash(&abandoned);

        let mut before = crate::state::ForcedInclusionTracker::new();
        before.submit(preserved.clone(), 2);
        before.submit(newly_canonical, 3);

        let canonical = HashSet::from([canonical_hash.clone()]);
        let reconciled = reconciled_forced_inclusion_tracker(
            &before,
            &canonical,
            vec![
                // The durable queue may also contain an item already tracked;
                // idempotent submit must retain its original deadline anchor.
                (preserved, 99),
                (abandoned, 4),
            ],
        );

        assert_eq!(reconciled.pending_count(), 2);
        assert_eq!(reconciled.submitted_at_height(&preserved_hash), Some(2));
        assert_eq!(reconciled.submitted_at_height(&abandoned_hash), Some(4));
        assert_eq!(reconciled.submitted_at_height(&canonical_hash), None);

        // A failed reorg restores the untouched snapshot, including the
        // transaction the candidate branch would otherwise acknowledge.
        assert_eq!(before.pending_count(), 2);
        assert_eq!(before.submitted_at_height(&canonical_hash), Some(3));
    }

    #[test]
    fn rebuilt_node_history_requires_exact_checkpoint_and_canonical_anchors() {
        let keys: Vec<_> = (1..=4)
            .map(|byte| SigningKey::from_bytes(&[byte; 32]))
            .collect();
        let bootstrap = validator_set(&keys);
        let anchor_one = "a".repeat(64);
        let anchor_three = "b".repeat(64);
        let checkpoint = signed_transition(2, &anchor_one, &bootstrap, &bootstrap, &keys);
        let descendant = signed_transition(4, &anchor_three, &bootstrap, &bootstrap, &keys);
        let history = PeerTransitionHistory {
            source: "peer-a".into(),
            advertised_tip: 4,
            transitions: vec![checkpoint.clone(), descendant.clone()],
        };
        let anchors = HashMap::from([(1, anchor_one.clone()), (3, anchor_three.clone())]);

        validate_peer_transition_history(
            &history,
            &bootstrap,
            Some(&checkpoint),
            3,
            &anchors,
            None,
        )
        .expect("exact checkpoint-descended history should be accepted");

        let missing_checkpoint = PeerTransitionHistory {
            transitions: vec![descendant],
            ..history.clone()
        };
        let error = validate_peer_transition_history(
            &missing_checkpoint,
            &bootstrap,
            Some(&checkpoint),
            3,
            &anchors,
            None,
        )
        .expect_err("a rebuilt node must not trust history missing its checkpoint");
        assert!(
            error.contains("does not contain"),
            "unexpected error: {error}"
        );

        let fork_anchors = HashMap::from([(1, "c".repeat(64)), (3, anchor_three)]);
        let error = validate_peer_transition_history(
            &history,
            &bootstrap,
            Some(&checkpoint),
            3,
            &fork_anchors,
            None,
        )
        .expect_err("a transition anchored to another fork must be rejected");
        assert!(
            error.contains("conflicting fork"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn pinned_checkpoint_validates_a_pruned_precheckpoint_suffix() {
        let key_sets: Vec<Vec<SigningKey>> = [31u8, 41, 51]
            .into_iter()
            .map(|base| {
                (0..4)
                    .map(|offset| SigningKey::from_bytes(&[base + offset; 32]))
                    .collect()
            })
            .collect();
        let validator_sets: Vec<ValidatorSet> =
            key_sets.iter().map(|keys| validator_set(keys)).collect();
        let bootstrap = validator_sets[0].clone();
        let mut transitions = Vec::new();
        let mut current_index = 0usize;
        for height in 1u64..=514 {
            let next_index = (current_index + 1) % validator_sets.len();
            transitions.push(signed_transition(
                height,
                &format!("{:064x}", height.saturating_sub(1)),
                &validator_sets[current_index],
                &validator_sets[next_index],
                &key_sets[current_index],
            ));
            current_index = next_index;
        }
        let checkpoint = transitions[499].clone();
        let full_history = transitions.clone();
        let retained_suffix = transitions.split_off(transitions.len() - 512);
        assert_eq!(retained_suffix[0].effective_from_height, 3);
        let history = PeerTransitionHistory {
            source: "peerless-local-restart".into(),
            advertised_tip: 514,
            transitions: retained_suffix,
        };

        assert!(
            validate_peer_transition_certificate_chain(&history, &bootstrap, None, None).is_err(),
            "the pruned prefix no longer begins at bootstrap authority"
        );
        validate_peer_transition_certificate_chain(&history, &bootstrap, Some(&checkpoint), None)
            .expect("the exact pinned checkpoint is the trust root for its retained descendants");
        ensure_histories_are_prefix_compatible(&full_history, &history.transitions)
            .expect("a pruned pre-checkpoint prefix is compatible over its complete overlap");
    }

    #[test]
    fn candidate_fork_history_defers_only_post_fork_anchor_checks() {
        let keys: Vec<_> = (21..=24)
            .map(|byte| SigningKey::from_bytes(&[byte; 32]))
            .collect();
        let bootstrap = validator_set(&keys);
        let common_anchor = "a".repeat(64);
        let old_fork_anchor = "b".repeat(64);
        let candidate_anchor = "c".repeat(64);
        let checkpoint = signed_transition(2, &common_anchor, &bootstrap, &bootstrap, &keys);
        let candidate_descendant =
            signed_transition(4, &candidate_anchor, &bootstrap, &bootstrap, &keys);
        let history = PeerTransitionHistory {
            source: "candidate-peer".into(),
            advertised_tip: 4,
            transitions: vec![checkpoint.clone(), candidate_descendant],
        };

        validate_peer_transition_certificate_chain(&history, &bootstrap, Some(&checkpoint), None)
            .expect("quorum and exact checkpoint remain mandatory before fork selection");

        let old_fork_anchors = HashMap::from([(1, common_anchor.clone()), (3, old_fork_anchor)]);
        assert!(validate_peer_transition_history(
            &history,
            &bootstrap,
            Some(&checkpoint),
            3,
            &old_fork_anchors,
            None,
        )
        .is_err());

        // Before adoption, only the common prefix is authoritative locally.
        validate_peer_transition_anchors(&history, 1, &HashMap::from([(1, common_anchor)]))
            .expect("post-fork anchor must not be compared with the abandoned branch");
        validate_peer_transition_anchors(
            &history,
            3,
            &HashMap::from([(1, "a".repeat(64)), (3, candidate_anchor)]),
        )
        .expect("downloaded candidate blocks supply the deferred suffix anchors");
    }

    #[test]
    fn long_range_or_conflicting_transition_timelines_are_rejected() {
        let keys: Vec<_> = (11..=14)
            .map(|byte| SigningKey::from_bytes(&[byte; 32]))
            .collect();
        let bootstrap = validator_set(&keys);
        let checkpoint = signed_transition(2, &"a".repeat(64), &bootstrap, &bootstrap, &keys);
        let canonical = signed_transition(4, &"b".repeat(64), &bootstrap, &bootstrap, &keys);
        let long_range = signed_transition(4, &"c".repeat(64), &bootstrap, &bootstrap, &keys);

        let canonical_history = vec![checkpoint.clone(), canonical];
        let alternative_history = vec![checkpoint.clone(), long_range];
        let error =
            ensure_histories_are_prefix_compatible(&canonical_history, &alternative_history)
                .expect_err("two certified timelines at the same height must not be peer-voted");
        assert!(error.contains("conflicting"), "unexpected error: {error}");

        let mut alternate_checkpoint_witness = checkpoint.clone();
        alternate_checkpoint_witness.transition_signatures.clear();
        let checkpoint_message = validator_set_transition_message(&alternate_checkpoint_witness);
        for index in [1usize, 2, 3] {
            alternate_checkpoint_witness.transition_signatures.push(
                ValidatorSetTransitionSignature {
                    validator_id: bootstrap.validators[index].id.clone(),
                    validator_pubkey: bootstrap.validators[index].pubkey.clone(),
                    signature: hex::encode(
                        keys[index].sign(checkpoint_message.as_bytes()).to_bytes(),
                    ),
                    pq_signature: None,
                },
            );
        }
        alternate_checkpoint_witness
            .validate_against(&bootstrap, None)
            .expect("alternate peer quorum");
        ensure_histories_are_prefix_compatible(
            std::slice::from_ref(&checkpoint),
            &[alternate_checkpoint_witness],
        )
        .expect("independently valid peer witnesses identify one logical transition");

        let missing_intermediate = vec![
            checkpoint.clone(),
            signed_transition(5, &"d".repeat(64), &bootstrap, &bootstrap, &keys),
        ];
        let error =
            ensure_histories_are_prefix_compatible(&canonical_history, &missing_intermediate)
                .expect_err("a peer may not omit an intermediate authority transition");
        assert!(error.contains("conflicting"), "unexpected error: {error}");

        let conflicting_checkpoint =
            signed_transition(2, &"e".repeat(64), &bootstrap, &bootstrap, &keys);
        let alternative_checkpoint_history = PeerTransitionHistory {
            source: "long-range-peer".into(),
            advertised_tip: 4,
            transitions: vec![conflicting_checkpoint],
        };
        let anchors = HashMap::from([(1, "e".repeat(64))]);
        let error = validate_peer_transition_history(
            &alternative_checkpoint_history,
            &bootstrap,
            Some(&checkpoint),
            1,
            &anchors,
            None,
        )
        .expect_err("an internally valid long-range checkpoint replacement must be rejected");
        assert!(
            error.contains("does not contain"),
            "unexpected error: {error}"
        );
    }

    #[test]
    #[cfg_attr(
        feature = "phase-c-real-fleet",
        ignore = "Phase C requires at least four active validators; this fixture uses three. Needs a four-validator fixture (AUD-03)."
    )]
    fn aggregated_votes_pass_sync_only_with_canonical_payload() {
        let package_id = PackageId::new("npm", "pkg", "1.0.0");
        let canonical = package_id.canonical();
        let content_hash = common::sha256_hex(b"vote-sync-regression");

        let signing_keys = [
            ("node-1", SigningKey::from_bytes(&[7u8; 32])),
            ("node-2", SigningKey::from_bytes(&[8u8; 32])),
            ("node-3", SigningKey::from_bytes(&[9u8; 32])),
        ];
        let validator_set = ValidatorSet::new(
            signing_keys
                .iter()
                .map(|(id, key)| validator(id, key))
                .collect(),
        );

        let canonical_votes: Vec<_> = signing_keys
            .iter()
            .map(|(id, key)| {
                signed_approval(
                    id,
                    key,
                    &canonical,
                    &content_hash,
                    VotePayloadFormat::Canonical,
                )
            })
            .collect();
        let canonical_outcome = aggregate_evidence_votes(
            &canonical_votes,
            &common::AnalysisCommittee {
                size: validator_set.validators.len() as u32,
                members: validator_set
                    .validators
                    .iter()
                    .map(|v| v.id.clone())
                    .collect(),
                seed: String::new(),
                effective_size: validator_set.validators.len() as u32,
                performance_bias: true,
                ..Default::default()
            },
        )
        .expect("three canonical approvals should satisfy aggregation quorum");
        let EvidenceVoteOutcome::Verified(canonical_signatures) = canonical_outcome else {
            panic!("expected verified aggregation outcome for canonical votes");
        };

        let canonical_block = publish_block(
            publish_record(&package_id, &content_hash, canonical_signatures),
            &validator_set,
            &signing_keys,
        );
        verify_block_consensus_certificate(&canonical_block, &validator_set, None)
            .expect("follower sync should accept the PBFT commit certificate");
        assert!(
            verify_block_consensus_certificate(&canonical_block, &validator_set, Some(1)).is_err(),
            "classical COMMIT signatures are refused once hybrid signatures govern the height"
        );
        verify_block_signatures(&canonical_block, &validator_set)
            .expect("follower sync should accept canonical aggregated votes");

        let mut missing_commit = canonical_block.clone();
        missing_commit.pbft_signatures.truncate(1);
        assert!(verify_block_consensus_certificate(&missing_commit, &validator_set, None).is_err());

        let mut wrong_set_hash = canonical_block.clone();
        wrong_set_hash.header.validator_set_hash = "f".repeat(64);
        assert!(verify_block_consensus_certificate(&wrong_set_hash, &validator_set, None).is_err());
        assert!(
            verify_block_signatures(&wrong_set_hash, &validator_set).is_err(),
            "ISSUE-016: vote evidence must not accept a header that names a different set"
        );

        let mut duplicate_commit = canonical_block.clone();
        duplicate_commit
            .pbft_signatures
            .push(duplicate_commit.pbft_signatures[0].clone());
        assert!(
            verify_block_consensus_certificate(&duplicate_commit, &validator_set, None).is_err()
        );

        let legacy_votes: Vec<_> = signing_keys
            .iter()
            .map(|(id, key)| {
                signed_approval(
                    id,
                    key,
                    &canonical,
                    &content_hash,
                    VotePayloadFormat::Legacy,
                )
            })
            .collect();
        let legacy_outcome = aggregate_evidence_votes(
            &legacy_votes,
            &common::AnalysisCommittee {
                size: validator_set.validators.len() as u32,
                members: validator_set
                    .validators
                    .iter()
                    .map(|v| v.id.clone())
                    .collect(),
                seed: String::new(),
                effective_size: validator_set.validators.len() as u32,
                performance_bias: true,
                ..Default::default()
            },
        )
        .expect("three legacy approvals still satisfy vote aggregation quorum");
        let EvidenceVoteOutcome::Verified(legacy_signatures) = legacy_outcome else {
            panic!("expected verified aggregation outcome for legacy votes");
        };

        let legacy_block = publish_block(
            publish_record(&package_id, &content_hash, legacy_signatures),
            &validator_set,
            &signing_keys,
        );
        let error = verify_block_signatures(&legacy_block, &validator_set)
            .expect_err("follower sync must reject the legacy vote payload format");

        assert!(
            error
                .to_string()
                .contains("only 0 valid signatures, need 3"),
            "unexpected sync failure: {error}"
        );
    }

    /// The protocol specification (weak-subjectivity rebuild, path 1): when
    /// history before the checkpoint is available, it is validated from the
    /// bootstrap set and kept. Without it, a node rebuilt from genesis halted
    /// at the first block after the first transition.
    #[test]
    fn a_rebuild_keeps_the_history_before_its_checkpoint() {
        let keys: Vec<_> = (21..=25)
            .map(|byte| SigningKey::from_bytes(&[byte; 32]))
            .collect();
        let (bootstrap, admitted) = (validator_set(&keys[..4]), validator_set(&keys));
        let reduced = ValidatorSet::new(admitted.validators[1..].to_vec());
        let admission = signed_transition(2, &"a".repeat(64), &bootstrap, &admitted, &keys[..4]);
        let checkpoint = signed_transition(3, &"b".repeat(64), &admitted, &reduced, &keys);
        let full = [admission.clone(), checkpoint.clone()];

        assert_eq!(first_import_index(&full, &bootstrap, None, None), 0);
        assert_eq!(
            first_import_index(&full, &bootstrap, Some(&checkpoint), None),
            0,
            "the admission must be recorded as well"
        );

        // A pruned history starts at the checkpoint.
        assert_eq!(
            first_import_index(&full[1..], &bootstrap, Some(&checkpoint), None),
            0
        );
        // Earlier entries that do not lead from the bootstrap set to the
        // checkpoint are left out; the checkpoint alone stays the trust root.
        let forged = signed_transition(2, &"a".repeat(64), &bootstrap, &admitted, &keys[3..]);
        let foreign = signed_transition(2, &"a".repeat(64), &bootstrap, &reduced, &keys[..4]);
        for unrelated in [forged, foreign] {
            let history = [unrelated, checkpoint.clone()];
            assert_eq!(
                first_import_index(&history, &bootstrap, Some(&checkpoint), None),
                1
            );
        }

        // A node that still needs blocks from before the checkpoint is told
        // when no peer can provide the transitions that verify them.
        let lacks = |tip, history: &[AuthenticatedValidatorSetSnapshot]| {
            super::lacks_history_before_checkpoint(tip, history, &bootstrap, &checkpoint, None)
        };
        assert!(!lacks(0, &full));
        assert!(lacks(0, &full[1..]));
        assert!(!lacks(2, &full[1..]));
    }

    #[test]
    fn historical_sync_uses_set_at_height_not_current_tip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bootstrap_keys: Vec<_> = (11..=14)
            .map(|byte| SigningKey::from_bytes(&[byte; 32]))
            .collect();
        let joining_key = SigningKey::from_bytes(&[15u8; 32]);
        let bootstrap = validator_set(&bootstrap_keys);
        let rotated = ValidatorSet::new(vec![
            validator("validator-1", &bootstrap_keys[1]),
            validator("validator-2", &bootstrap_keys[2]),
            validator("validator-3", &bootstrap_keys[3]),
            validator("validator-4", &joining_key),
        ]);

        crate::validator_set_history::record(dir.path(), 0, &bootstrap).expect("bootstrap history");
        crate::validator_set_history::record_authenticated(
            dir.path(),
            signed_transition(5, &"a".repeat(64), &bootstrap, &rotated, &bootstrap_keys),
            &bootstrap,
            None,
        )
        .expect("certified rotation");

        let historical = crate::validator_set_history::verification_set_at_with_checkpoint(
            dir.path(),
            1,
            &bootstrap,
            None,
        )
        .expect("pre-rotation authority");
        let current = crate::validator_set_history::verification_set_at_with_checkpoint(
            dir.path(),
            5,
            &bootstrap,
            None,
        )
        .expect("post-rotation authority");
        assert_eq!(
            common::canonical_validator_set_hash(&historical),
            common::canonical_validator_set_hash(&bootstrap)
        );
        assert_eq!(
            common::canonical_validator_set_hash(&current),
            common::canonical_validator_set_hash(&rotated)
        );

        let historical_signers = [
            ("validator-0", bootstrap_keys[0].clone()),
            ("validator-1", bootstrap_keys[1].clone()),
            ("validator-2", bootstrap_keys[2].clone()),
            ("validator-3", bootstrap_keys[3].clone()),
        ];
        let current_signers = [
            ("validator-1", bootstrap_keys[1].clone()),
            ("validator-2", bootstrap_keys[2].clone()),
            ("validator-3", bootstrap_keys[3].clone()),
            ("validator-4", joining_key),
        ];

        let honest_historical = authority_block_at(1, &historical, &historical_signers);
        verify_block_consensus_certificate(&honest_historical, &historical, None)
            .expect("pre-rotation block verifies against the set at that height");
        verify_block_signatures(&honest_historical, &historical)
            .expect("pre-rotation evidence verifies against the set at that height");
        assert!(
            verify_block_consensus_certificate(&honest_historical, &current, None).is_err(),
            "a later tip set must not re-validate earlier blocks"
        );
        assert!(
            verify_block_signatures(&honest_historical, &current).is_err(),
            "ISSUE-016: current validators cannot stand in for a historical set"
        );

        let honest_current = authority_block_at(5, &current, &current_signers);
        verify_block_consensus_certificate(&honest_current, &current, None)
            .expect("post-rotation block verifies against the rotated set");
        assert!(
            verify_block_consensus_certificate(&honest_current, &historical, None).is_err(),
            "ejected validators must not certify post-rotation blocks"
        );

        let backdated = authority_block_at(1, &rotated, &current_signers);
        assert!(
            verify_block_consensus_certificate(&backdated, &historical, None).is_err(),
            "ISSUE-016: a backdated block signed by the current set must fail historical authority"
        );
        assert!(
            verify_block_signatures(&backdated, &historical).is_err(),
            "ISSUE-016: header validator_set_hash must match the set at the claimed height"
        );
    }
}
