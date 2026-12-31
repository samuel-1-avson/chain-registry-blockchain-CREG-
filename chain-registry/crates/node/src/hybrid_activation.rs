//! Adopting a scheduled hybrid signature activation (ADR-017 Increment 4b).
//!
//! The activation height `H` comes from the signed chain spec: the genesis
//! `consensus_params`, or a signed `consensus_upgrades` entry added to a
//! running chain (decision 6). This module covers what a node does with it
//! at startup:
//!
//! - it records the schedule it runs under in `hybrid-activation.json`, so a
//!   later spec cannot move or withdraw `H` under history this node already
//!   accepted or votes it already cast;
//! - it refuses an upgrade whose `H` is at or below its tip, because those
//!   blocks were accepted under classical rules;
//! - it checks its ML-DSA-44 seed against the key certified for it in the
//!   validator-set history, not against the bootstrap spec;
//! - it reports whether enough validators are enrolled for PBFT to stay live
//!   after `H` (`GET /v1/public/consensus/hybrid-activation`).

use anyhow::{bail, Context};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use common::validator_signature::HybridActivationReadinessV1;
use common::ActivationSource;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// File in the data directory that records the adopted schedule.
pub const ADOPTION_FILE: &str = "hybrid-activation.json";
/// Schema of [`HybridActivationAdoption`].
pub const ADOPTION_SCHEMA: &str = "creg-hybrid-activation-adoption-v1";

/// The hybrid activation schedule this node runs under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridActivationAdoption {
    pub schema: String,
    pub chain_id: String,
    /// 64 lowercase hex characters, no `0x`.
    pub genesis_hash: String,
    pub activation_height: u64,
    pub source: ActivationSource,
    /// The local tip when this schedule was adopted.
    pub adopted_at_tip: u64,
}

/// What [`reconcile`] did with the signed schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdoptionOutcome {
    /// No activation is scheduled and none was adopted.
    Unscheduled,
    /// The signed schedule matches the adopted one.
    Unchanged(HybridActivationAdoption),
    /// The node adopted a schedule for the first time.
    Adopted(HybridActivationAdoption),
    /// The schedule moved or was withdrawn before this node reached either
    /// height.
    Rescheduled {
        previous: HybridActivationAdoption,
        current: Option<HybridActivationAdoption>,
    },
}

pub fn adoption_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ADOPTION_FILE)
}

/// Load the adopted schedule, if any. A malformed record is an error: the
/// node does not guess which rules it voted under.
pub fn load(data_dir: &Path) -> anyhow::Result<Option<HybridActivationAdoption>> {
    let path = adoption_path(data_dir);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", path.display()));
        }
    };
    let adoption: HybridActivationAdoption = serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is not a valid adoption record", path.display()))?;
    if adoption.schema != ADOPTION_SCHEMA {
        bail!(
            "{} has schema {:?}, expected {ADOPTION_SCHEMA:?}",
            path.display(),
            adoption.schema
        );
    }
    Ok(Some(adoption))
}

fn store(data_dir: &Path, adoption: &HybridActivationAdoption) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(adoption)?;
    crate::validator_set_history::atomic_write_bytes(&adoption_path(data_dir), &bytes)
}

fn normalize_genesis(genesis_hash: &str) -> String {
    genesis_hash
        .trim()
        .trim_start_matches("0x")
        .to_ascii_lowercase()
}

/// Reconcile the signed schedule with the adopted one before the node joins
/// consensus.
///
/// `block_is_hybrid(h)` reports whether the canonical block at `h` carries
/// hybrid PBFT signatures (`None` when the block is absent). It lets a node
/// whose record was lost re-adopt an upgrade its history already follows.
pub fn reconcile(
    data_dir: &Path,
    chain_id: &str,
    genesis_hash: &str,
    activation: Option<(u64, ActivationSource)>,
    tip: u64,
    block_is_hybrid: impl Fn(u64) -> anyhow::Result<Option<bool>>,
) -> anyhow::Result<AdoptionOutcome> {
    let genesis_hash = normalize_genesis(genesis_hash);
    let previous = load(data_dir)?;
    if let Some(previous) = &previous {
        if previous.chain_id != chain_id || previous.genesis_hash != genesis_hash {
            bail!(
                "{} was adopted for chain {} (genesis {}), not this chain {} (genesis {}); refusing to start",
                adoption_path(data_dir).display(),
                previous.chain_id,
                previous.genesis_hash,
                chain_id,
                genesis_hash
            );
        }
    }
    let record = |(activation_height, source): (u64, ActivationSource)| HybridActivationAdoption {
        schema: ADOPTION_SCHEMA.to_string(),
        chain_id: chain_id.to_string(),
        genesis_hash: genesis_hash.clone(),
        activation_height,
        source,
        adopted_at_tip: tip,
    };
    match (previous, activation) {
        (None, None) => Ok(AdoptionOutcome::Unscheduled),
        (None, Some((height, source))) => {
            if source == ActivationSource::Upgrade
                && height <= tip
                && !history_follows_activation(height, &block_is_hybrid)?
            {
                bail!(
                    "the signed chain spec schedules hybrid signatures from height {height}, but this node already accepted classical blocks up to {tip}; an upgrade must activate above every node's tip (ADR-017 §10.6)"
                );
            }
            let adoption = record((height, source));
            store(data_dir, &adoption)?;
            Ok(AdoptionOutcome::Adopted(adoption))
        }
        (Some(previous), Some((height, source)))
            if previous.activation_height == height && previous.source == source =>
        {
            Ok(AdoptionOutcome::Unchanged(previous))
        }
        (Some(previous), current) => {
            // The rules at height h depend only on whether h >= H, so moving
            // H is safe while this node has neither accepted nor voted on a
            // height at or above either value. Its next vote is at tip + 1.
            let next = tip.saturating_add(1);
            let first_differing = current
                .map(|(height, _)| height)
                .unwrap_or(u64::MAX)
                .min(previous.activation_height);
            if next >= first_differing {
                let current_text = current
                    .map(|(height, _)| format!("height {height}"))
                    .unwrap_or_else(|| "no activation".to_string());
                bail!(
                    "this node adopted hybrid activation at height {} and its tip is {tip}; the signed chain spec now schedules {current_text}. A schedule can change only before every node reaches it, so refusing to start (ADR-017 §10.6)",
                    previous.activation_height
                );
            }
            let current = current.map(record);
            match &current {
                Some(adoption) => store(data_dir, adoption)?,
                None => std::fs::remove_file(adoption_path(data_dir))
                    .with_context(|| format!("remove {}", adoption_path(data_dir).display()))?,
            }
            Ok(AdoptionOutcome::Rescheduled { previous, current })
        }
    }
}

/// Whether canonical history already switches to hybrid exactly at `height`.
fn history_follows_activation(
    height: u64,
    block_is_hybrid: &impl Fn(u64) -> anyhow::Result<Option<bool>>,
) -> anyhow::Result<bool> {
    if block_is_hybrid(height)? != Some(true) {
        return Ok(false);
    }
    Ok(height <= 1 || block_is_hybrid(height - 1)? == Some(false))
}

/// Whether a stored block's PBFT certificate is hybrid: every signature
/// carries its ML-DSA-44 half.
pub fn block_has_hybrid_certificate(block: &common::Block) -> bool {
    !block.pbft_signatures.is_empty()
        && block.pbft_signatures.iter().all(|signature| {
            signature
                .pq_signature
                .as_deref()
                .is_some_and(|pq| !pq.is_empty())
        })
}

/// How this validator's ML-DSA-44 key stands in the certified authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalKeyStatus {
    /// This node's Ed25519 key is not in the authority.
    NotInAuthority,
    /// The certified ML-DSA-44 key matches this node's seed.
    Enrolled,
    /// The authority has no ML-DSA-44 key for this validator yet.
    NotEnrolled,
}

/// [`check_local_pq_key`] for the seeds in `config` and the validator set
/// certified for `next_height`. Startup and in-process activation both run it
/// before a node signs.
pub(crate) fn check_configured_pq_key(
    config: &crate::config::NodeConfig,
    next_height: u64,
    bootstrap: &common::ValidatorSet,
) -> anyhow::Result<LocalKeyStatus> {
    // During a rotation the certified set decides which seed signs. Select it
    // on a copy; the runtime set refresh does the same for the live config.
    let mut config = config.clone();
    let Some(ed25519) = config
        .validator_signing_keys()
        .map_err(anyhow::Error::msg)?
        .map(|keys| keys.ed25519.public_key().to_hex())
    else {
        return Ok(LocalKeyStatus::NotInAuthority);
    };
    let authority =
        crate::validator_set_history::verification_set_at(&config.data_dir, next_height, bootstrap)
            .map_err(anyhow::Error::msg)?;
    let certified = authority
        .validators
        .iter()
        .find(|validator| validator.pubkey.eq_ignore_ascii_case(&ed25519))
        .and_then(|validator| validator.pq_pubkey.as_deref());
    config
        .select_validator_pq_seed(certified)
        .map_err(anyhow::Error::msg)?;
    let derived = config
        .validator_signing_keys()
        .map_err(anyhow::Error::msg)?
        .and_then(|keys| keys.hybrid)
        .as_ref()
        .and_then(common::validator_signature::validator_mldsa44_pubkey_hex);
    check_local_pq_key(&authority, &ed25519, derived.as_deref())
        .map_err(anyhow::Error::msg)
        .context("ADR-017 ML-DSA-44 key check against certified validator-set history")
}

/// Compare this validator's ML-DSA-44 key with the one certified for it in
/// `authority` (the validator set at `tip + 1` from certified history).
pub fn check_local_pq_key(
    authority: &common::ValidatorSet,
    ed25519_pubkey: &str,
    derived_pq_pubkey: Option<&str>,
) -> Result<LocalKeyStatus, String> {
    let Some(entry) = authority
        .validators
        .iter()
        .find(|validator| validator.pubkey.eq_ignore_ascii_case(ed25519_pubkey))
    else {
        return Ok(LocalKeyStatus::NotInAuthority);
    };
    match (entry.pq_pubkey.as_deref(), derived_pq_pubkey) {
        (None, _) => Ok(LocalKeyStatus::NotEnrolled),
        (Some(certified), Some(derived)) if certified.eq_ignore_ascii_case(derived) => {
            Ok(LocalKeyStatus::Enrolled)
        }
        (Some(_), Some(_)) => Err(format!(
            "neither CREG_VALIDATOR_PQ_KEY nor CREG_VALIDATOR_PQ_KEY_NEXT derives the ML-DSA-44 public key certified for validator {} in the validator-set history",
            entry.id
        )),
        (Some(_), None) => Err(format!(
            "validator {} has a certified ML-DSA-44 key but CREG_VALIDATOR_PQ_KEY is not set",
            entry.id
        )),
    }
}

/// Readiness of this node's view of the chain for hybrid activation.
pub fn readiness(
    config: &crate::config::NodeConfig,
    tip: u64,
) -> Result<HybridActivationReadinessV1, String> {
    let authority = crate::validator_set_history::verification_set_at(
        &config.data_dir,
        tip.saturating_add(1),
        &config.validator_set,
    )?;
    Ok(HybridActivationReadinessV1::evaluate(
        &config.chain_id,
        &config.network_genesis_hash,
        tip,
        config.vote_v4_activation_height,
        config.hybrid_activation_source,
        &authority,
    ))
}

/// GET /v1/public/consensus/hybrid-activation
///
/// Whether enough active validators have an enrolled ML-DSA-44 key for PBFT
/// to stay live once hybrid signatures become mandatory. Operators check it
/// before scheduling an activation (`creg chain-spec
/// schedule-hybrid-activation`) and while waiting for `H`.
pub async fn readiness_handler(State(state): State<crate::SharedState>) -> Response {
    let report = {
        let s = state.read().await;
        s.chain
            .tip_height()
            .map_err(|error| error.to_string())
            .and_then(|tip| readiness(&s.config, tip))
    };
    match report {
        Ok(report) => Json(report).into_response(),
        Err(error) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": format!("hybrid activation readiness unavailable: {error}")
            })),
        )
            .into_response(),
    }
}

/// How far namespace controllers and delegates have moved to hybrid keys
/// (ADR-017 §10.11), counted from this node's chain state at its tip.
pub fn publisher_sunset_readiness(
    config: &crate::config::NodeConfig,
    chain: &crate::chain_store::ChainStore,
) -> anyhow::Result<common::publisher_signature::PublisherSunsetReadinessV1> {
    let tip = chain.tip_height()?;
    let tip_time = chain
        .get_block_by_height(tip)?
        .context("tip block is missing")?
        .header
        .timestamp
        .timestamp();
    let (controllers, delegations) = chain.namespace_signer_states()?;
    Ok(
        common::publisher_signature::PublisherSunsetReadinessV1::evaluate(
            &config.chain_id,
            &config.network_genesis_hash,
            tip,
            config.vote_v4_activation_height,
            config.publisher_ed25519_sunset_height,
            controllers
                .iter()
                .map(|state| (state.namespace.as_str(), state.root_pq_pubkey.is_some())),
            delegations
                .iter()
                .filter(|delegation| delegation.expires_at > tip_time)
                .map(|delegation| delegation.delegate_pq_pubkey.is_some()),
        ),
    )
}

/// GET /v1/public/consensus/publisher-sunset
///
/// Readiness for a `publisher_ed25519_sunset_height` (ADR-017 §10.11):
/// how many namespace controllers and live delegates already have a bound
/// ML-DSA-44 key. `creg chain-spec publisher-sunset-readiness` prints it.
pub async fn publisher_sunset_handler(State(state): State<crate::SharedState>) -> Response {
    let report = {
        let s = state.read().await;
        publisher_sunset_readiness(&s.config, &s.chain)
    };
    match report {
        Ok(report) => Json(report).into_response(),
        Err(error) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": format!("publisher sunset readiness unavailable: {error}")
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: &str = "ab";

    fn reconcile_at(
        dir: &Path,
        activation: Option<(u64, ActivationSource)>,
        tip: u64,
    ) -> anyhow::Result<AdoptionOutcome> {
        reconcile(dir, "creg-test", GENESIS, activation, tip, |_| {
            Ok(Some(false))
        })
    }

    #[test]
    fn an_upgrade_is_adopted_only_above_the_tip() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            reconcile_at(dir.path(), None, 10).unwrap(),
            AdoptionOutcome::Unscheduled
        );
        assert!(load(dir.path()).unwrap().is_none());

        let err = reconcile_at(dir.path(), Some((10, ActivationSource::Upgrade)), 10)
            .unwrap_err()
            .to_string();
        assert!(err.contains("already accepted classical blocks"), "{err}");
        assert!(load(dir.path()).unwrap().is_none());

        let record = match reconcile_at(dir.path(), Some((11, ActivationSource::Upgrade)), 10) {
            Ok(AdoptionOutcome::Adopted(record)) => record,
            other => panic!("expected adoption, got {other:?}"),
        };
        assert_eq!(record.activation_height, 11);
        assert_eq!(record.adopted_at_tip, 10);
        assert_eq!(load(dir.path()).unwrap(), Some(record.clone()));
        assert_eq!(
            reconcile_at(dir.path(), Some((11, ActivationSource::Upgrade)), 40).unwrap(),
            AdoptionOutcome::Unchanged(record)
        );
    }

    #[test]
    fn a_genesis_schedule_is_recorded_at_any_tip() {
        let dir = tempfile::tempdir().unwrap();
        let outcome = reconcile_at(dir.path(), Some((5, ActivationSource::Genesis)), 900).unwrap();
        assert!(matches!(outcome, AdoptionOutcome::Adopted(_)));
    }

    #[test]
    fn a_schedule_moves_only_before_the_node_reaches_either_height() {
        let dir = tempfile::tempdir().unwrap();
        reconcile_at(dir.path(), Some((100, ActivationSource::Upgrade)), 10).unwrap();

        // Moving later or earlier is fine while both heights are ahead.
        let moved = reconcile_at(dir.path(), Some((150, ActivationSource::Upgrade)), 20).unwrap();
        assert!(matches!(
            moved,
            AdoptionOutcome::Rescheduled { current: Some(ref c), .. } if c.activation_height == 150
        ));
        assert_eq!(load(dir.path()).unwrap().unwrap().activation_height, 150);

        // The next vote (tip + 1) would fall under different rules.
        assert!(reconcile_at(dir.path(), Some((200, ActivationSource::Upgrade)), 149).is_err());
        assert!(reconcile_at(dir.path(), Some((120, ActivationSource::Upgrade)), 119).is_err());
        assert!(reconcile_at(dir.path(), None, 149).is_err());
        assert_eq!(load(dir.path()).unwrap().unwrap().activation_height, 150);

        // Withdrawing before either height removes the record.
        let withdrawn = reconcile_at(dir.path(), None, 30).unwrap();
        assert!(matches!(
            withdrawn,
            AdoptionOutcome::Rescheduled { current: None, .. }
        ));
        assert!(load(dir.path()).unwrap().is_none());
    }

    #[test]
    fn a_record_for_another_chain_or_a_corrupt_record_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        reconcile_at(dir.path(), Some((100, ActivationSource::Upgrade)), 10).unwrap();
        let err = reconcile(
            dir.path(),
            "creg-other",
            GENESIS,
            Some((100, ActivationSource::Upgrade)),
            10,
            |_| Ok(None),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not this chain"));

        std::fs::write(adoption_path(dir.path()), b"{\"schema\":1}").unwrap();
        assert!(reconcile_at(dir.path(), Some((100, ActivationSource::Upgrade)), 10).is_err());
    }

    #[test]
    fn a_lost_record_is_rebuilt_from_hybrid_history() {
        let dir = tempfile::tempdir().unwrap();
        // Blocks from 50 are hybrid, 49 is classical: history follows H = 50.
        let history = |height: u64| -> anyhow::Result<Option<bool>> { Ok(Some(height >= 50)) };
        let outcome = reconcile(
            dir.path(),
            "creg-test",
            GENESIS,
            Some((50, ActivationSource::Upgrade)),
            80,
            history,
        )
        .unwrap();
        assert!(matches!(outcome, AdoptionOutcome::Adopted(_)));

        // History that switched at another height does not match.
        let other = tempfile::tempdir().unwrap();
        assert!(reconcile(
            other.path(),
            "creg-test",
            GENESIS,
            Some((60, ActivationSource::Upgrade)),
            80,
            history,
        )
        .is_err());
    }

    #[test]
    fn the_local_key_is_checked_against_the_certified_authority() {
        let pq = "ab".repeat(1312);
        let validator = |pq_pubkey: Option<String>| common::Validator {
            id: "v1".into(),
            pubkey: "11".repeat(32),
            status: "active".into(),
            pq_pubkey,
            ..common::Validator::default()
        };
        let authority = |pq_pubkey| common::ValidatorSet::new(vec![validator(pq_pubkey)]);
        let ed = "11".repeat(32);
        let other_pq = "cd".repeat(1312);
        assert_eq!(
            check_local_pq_key(&authority(None), &"22".repeat(32), Some(pq.as_str())),
            Ok(LocalKeyStatus::NotInAuthority)
        );
        assert_eq!(
            check_local_pq_key(&authority(None), &ed, Some(pq.as_str())),
            Ok(LocalKeyStatus::NotEnrolled)
        );
        assert_eq!(
            check_local_pq_key(&authority(Some(pq.clone())), &ed, Some(pq.as_str())),
            Ok(LocalKeyStatus::Enrolled)
        );
        assert!(
            check_local_pq_key(&authority(Some(pq.clone())), &ed, Some(other_pq.as_str())).is_err()
        );
        assert!(check_local_pq_key(&authority(Some(pq)), &ed, None).is_err());
    }
}
