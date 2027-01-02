//! ADR-017 ML-DSA-44 key updates for validators that are already certified
//! members: enrolment of a first key (Increment 3c) and rotation of a
//! certified key (Increment 4c).
//!
//! A member proves possession of its new key by registering again with a
//! `creg-pq-binding-v1` proof, and a rotation also carries a
//! `creg-pq-rotation-v1` statement signed by the Ed25519 key and the member's
//! CURRENT ML-DSA-44 key. `api::apply_validator_registration` verifies both
//! before storing the key. Every active validator then builds the same next
//! set (the certified set with each such member's `pq_pubkey` set or
//! replaced), signs it with the ordinary validator-set transition approval,
//! and installs it once `2f+1` approvals for that exact set arrive.
//! Receivers, including nodes on older builds, accept the result like any
//! other quorum-certified transition.
//!
//! A member without a key is enrolled; a member with one is rotated only
//! from exactly its certified key. One transition can update several
//! members, and a quiet period lets registrations settle so signers converge
//! on one set per height. Admission of a new validator takes precedence,
//! because only one transition can be certified per height.

use std::collections::{BTreeMap, HashMap, HashSet};

use alloy::primitives::Address;
use anyhow::Context;

use super::{
    fence_before_transition_approval, now_ms, transition_quorum_required, AttestationStore,
    TransitionGossipMessage, TransitionProposalKey, TransitionSigning, TRANSITION_TOPIC,
};
use crate::state::SharedState;

/// Seconds the pending enrollment set must stay unchanged before this node
/// signs it (default 60).
pub(crate) const PQ_ENROLLMENT_QUIET_SECS_ENV: &str = "CREG_PQ_ENROLLMENT_QUIET_SECS";
const DEFAULT_QUIET_SECS: u64 = 60;

fn quiet_period_ms() -> i64 {
    let secs = std::env::var(PQ_ENROLLMENT_QUIET_SECS_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_QUIET_SECS);
    i64::try_from(secs.saturating_mul(1_000)).unwrap_or(i64::MAX)
}

/// One member's ML-DSA-44 key change: an enrolment (`previous` is `None`) or
/// a rotation from the member's certified `previous` key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PqKeyChange {
    pub(crate) previous: Option<String>,
    pub(crate) pq_pubkey: String,
}

impl PqKeyChange {
    fn is_rotation(&self) -> bool {
        self.previous.is_some()
    }
}

/// Key changes this node verified for active members of `authority`, keyed
/// by validator id:
///
/// - a member without an ML-DSA-44 key whose registration carries a verified
///   binding (and no rotation) is enrolled;
/// - a member whose registration carries a verified rotation from exactly its
///   certified key to a different key is rotated.
///
/// The registration must be for exactly the member's certified identity. A
/// new key already held by any member, or claimed by two, is skipped.
pub(crate) fn pending_pq_key_updates(
    authority: &common::ValidatorSet,
    registrations: &HashMap<String, crate::ValidatorRegistrationStatus>,
) -> BTreeMap<String, PqKeyChange> {
    let mut candidates = BTreeMap::new();
    for validator in authority
        .validators
        .iter()
        .filter(|validator| common::validator_status_is_active(&validator.status))
    {
        let Some(registration) =
            registrations.get(&crate::normalized_validator_key(&validator.eth_address))
        else {
            continue;
        };
        let Some(pq_pubkey) = registration.pq_pubkey.as_ref() else {
            continue;
        };
        let identity = registration.identity.normalized();
        if !(registration.registered_with_node
            && identity.node_id == validator.id
            && identity
                .ed25519_pubkey
                .eq_ignore_ascii_case(&validator.pubkey)
            && identity
                .evm_address
                .eq_ignore_ascii_case(&validator.eth_address))
        {
            continue;
        }
        let previous = match (&validator.pq_pubkey, &registration.pq_rotation_from) {
            (None, None) => None,
            (Some(certified), Some(from)) if from == certified && pq_pubkey != certified => {
                Some(certified.clone())
            }
            _ => continue,
        };
        candidates.insert(
            validator.id.clone(),
            PqKeyChange {
                previous,
                pq_pubkey: pq_pubkey.clone(),
            },
        );
    }

    let mut uses: HashMap<&str, usize> = HashMap::new();
    for pq_pubkey in authority
        .validators
        .iter()
        .filter_map(|validator| validator.pq_pubkey.as_deref())
        .chain(candidates.values().map(|change| change.pq_pubkey.as_str()))
    {
        *uses.entry(pq_pubkey).or_default() += 1;
    }
    let shared: HashSet<String> = uses
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(pq_pubkey, _)| pq_pubkey.to_owned())
        .collect();
    candidates.retain(|_, change| !shared.contains(&change.pq_pubkey));
    candidates
}

/// The certified set with each pending member's ML-DSA-44 key set or
/// replaced.
pub(crate) fn key_update_next_set(
    authority: &common::ValidatorSet,
    changes: &BTreeMap<String, PqKeyChange>,
) -> common::ValidatorSet {
    let mut next = authority.clone();
    for validator in &mut next.validators {
        if let Some(change) = changes.get(&validator.id) {
            validator.pq_pubkey = Some(change.pq_pubkey.clone());
        }
    }
    next
}

/// A key-update transition keeps every member and field and changes only
/// `pq_pubkey`, each change one this node verified: a key for a member that
/// had none, or a rotation from exactly the member's certified key.
pub(crate) fn validate_pq_key_update(
    current: &common::ValidatorSet,
    next: &common::ValidatorSet,
    verified: &BTreeMap<String, PqKeyChange>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        current.validators.len() == next.validators.len(),
        "a key update must keep the validator set's membership"
    );
    let mut changed = 0usize;
    for (before, after) in current.validators.iter().zip(&next.validators) {
        let mut without_key_change = after.clone();
        without_key_change.pq_pubkey = before.pq_pubkey.clone();
        anyhow::ensure!(
            serde_json::to_value(&without_key_change)? == serde_json::to_value(before)?,
            "a key update may only change ML-DSA-44 keys"
        );
        if before.pq_pubkey == after.pq_pubkey {
            continue;
        }
        let Some(proposed) = &after.pq_pubkey else {
            anyhow::bail!(
                "a key update cannot remove validator {}'s ML-DSA-44 key",
                after.id
            );
        };
        let change = PqKeyChange {
            previous: before.pq_pubkey.clone(),
            pq_pubkey: proposed.clone(),
        };
        anyhow::ensure!(
            verified.get(&after.id) == Some(&change),
            "validator {} would get an ML-DSA-44 key change this node did not verify",
            after.id
        );
        changed += 1;
    }
    anyhow::ensure!(changed > 0, "a key update must change at least one key");
    Ok(())
}

/// The approval gossip and store are keyed by one EVM address. Use the lowest
/// address among the updated members so every signer derives the same key,
/// and receivers find the registration they require for it.
fn proposal_applicant(
    authority: &common::ValidatorSet,
    enrollments: &BTreeMap<String, PqKeyChange>,
) -> anyhow::Result<String> {
    authority
        .validators
        .iter()
        .filter(|validator| enrollments.contains_key(&validator.id))
        .map(|validator| {
            validator
                .eth_address
                .parse::<Address>()
                .map(|address| format!("0x{address:040x}"))
        })
        .collect::<Result<Vec<_>, _>>()
        .context("an enrolled validator has an invalid EVM address")?
        .into_iter()
        .min()
        .context("no validator to enrol")
}

impl AttestationStore {
    /// True once `candidate_hash` has been the pending enrollment set for at
    /// least `quiet_ms`; a different candidate restarts the wait.
    async fn pq_enrollment_settled(&self, candidate_hash: &str, now: i64, quiet_ms: i64) -> bool {
        let mut g = self.inner.lock().await;
        match &g.pq_enrollment_watch {
            Some((hash, since)) if hash == candidate_hash => now.saturating_sub(*since) >= quiet_ms,
            _ => {
                g.pq_enrollment_watch = Some((candidate_hash.to_owned(), now));
                quiet_ms <= 0
            }
        }
    }

    async fn clear_pq_enrollment_watch(&self) {
        self.inner.lock().await.pq_enrollment_watch = None;
    }

    /// An applicant that is Active on L1 but not yet in the certified set is
    /// waiting for its admission transition.
    async fn admission_awaiting_transition(&self, authority: &common::ValidatorSet) -> bool {
        let g = self.inner.lock().await;
        g.cached_l1.applicants.iter().any(|(address, applicant)| {
            applicant.staking_state_code == 2
                && !authority
                    .validators
                    .iter()
                    .any(|validator| validator.eth_address.eq_ignore_ascii_case(address))
        })
    }
}

pub(super) async fn tick(
    state: &SharedState,
    store: &AttestationStore,
    p2p: &crate::p2p::P2PHandle,
) -> anyhow::Result<()> {
    tick_with_quiet_period(state, store, p2p, quiet_period_ms()).await
}

async fn tick_with_quiet_period(
    state: &SharedState,
    store: &AttestationStore,
    p2p: &crate::p2p::P2PHandle,
    quiet_ms: i64,
) -> anyhow::Result<()> {
    let (
        node_id,
        signing_keys,
        hybrid_activation_height,
        data_dir,
        bootstrap,
        registrations,
        tip_height,
        tip_hash,
    ) = {
        let s = state.read().await;
        if !s.config.is_validator {
            return Ok(());
        }
        let Some(signing_keys) = s
            .config
            .validator_signing_keys()
            .map_err(anyhow::Error::msg)?
        else {
            return Ok(());
        };
        (
            s.config.node_id.clone(),
            signing_keys,
            s.config.vote_v4_activation_height,
            s.config.data_dir.clone(),
            s.validator_set_bootstrap.clone(),
            s.validator_registrations.clone(),
            s.chain.tip_height()?,
            s.chain.tip_hash()?,
        )
    };
    let effective_from_height = tip_height
        .checked_add(1)
        .context("invalid chain tip height")?;
    let authority = crate::validator_set_history::verification_set_at(
        &data_dir,
        effective_from_height,
        &bootstrap,
    )
    .map_err(anyhow::Error::msg)?;

    let signer_pubkey = signing_keys.pubkey_hex();
    if !authority.validators.iter().any(|validator| {
        validator.id == node_id
            && validator.pubkey.eq_ignore_ascii_case(&signer_pubkey)
            && common::validator_status_is_active(&validator.status)
    }) {
        return Ok(());
    }

    let enrollments = pending_pq_key_updates(&authority, &registrations);
    if enrollments.is_empty() {
        store.clear_pq_enrollment_watch().await;
        return Ok(());
    }
    if store.admission_awaiting_transition(&authority).await {
        return Ok(());
    }
    let ids = |rotation: bool| -> Vec<String> {
        enrollments
            .iter()
            .filter(|(_, change)| change.is_rotation() == rotation)
            .map(|(id, _)| id.clone())
            .collect()
    };
    let (enrolled, rotated) = (ids(false), ids(true));
    let next_set = key_update_next_set(&authority, &enrollments);
    validate_pq_key_update(&authority, &next_set, &enrollments)?;
    common::validate_validator_identities(&next_set).map_err(anyhow::Error::msg)?;
    let next_set_hash = common::canonical_validator_set_hash(&next_set);
    if !store
        .pq_enrollment_settled(&next_set_hash, now_ms(), quiet_ms)
        .await
    {
        return Ok(());
    }

    // Never sign two distinct validator sets for the same height, and never
    // approve a key update for a height this validator already votes at
    // under the current set (ADR-017 transition fence).
    match fence_before_transition_approval(
        state,
        store,
        effective_from_height,
        &tip_hash,
        &next_set_hash,
        None,
    )
    .await?
    {
        TransitionSigning::Fenced => {}
        TransitionSigning::OtherSetSigned => {
            tracing::debug!(
                effective_from_height,
                "Another validator-set transition was signed at this height; the ML-DSA-44 key update waits for the next block"
            );
            return Ok(());
        }
        TransitionSigning::Wait(reason) => {
            tracing::debug!(
                effective_from_height,
                reason,
                "The ML-DSA-44 key update approval waits"
            );
            return Ok(());
        }
    }

    let previous_set_hash = common::canonical_validator_set_hash(&authority);
    let unsigned = common::AuthenticatedValidatorSetSnapshot {
        schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
        effective_from_height,
        previous_block_hash: tip_hash.clone(),
        previous_validator_set_hash: previous_set_hash.clone(),
        validators: next_set,
        validator_set_hash: next_set_hash.clone(),
        transition_signatures: Vec::new(),
    };
    let message = common::validator_set_transition_message(&unsigned);
    let (signature_hex, pq_signature) = signing_keys.sign_at(
        hybrid_activation_height,
        effective_from_height,
        message.as_bytes(),
    )?;
    let signature = common::ValidatorSetTransitionSignature {
        validator_id: node_id.clone(),
        validator_pubkey: signer_pubkey,
        signature: signature_hex,
        pq_signature,
    };
    let applicant = proposal_applicant(&authority, &enrollments)?;
    let proposal_key = TransitionProposalKey {
        applicant: applicant.clone(),
        effective_from_height,
        previous_block_hash: tip_hash.clone(),
        validator_set_hash: next_set_hash.clone(),
    };
    if store
        .insert_transition_approval(proposal_key.clone(), signature.clone())
        .await
    {
        tracing::info!(
            effective_from_height,
            ?enrolled,
            ?rotated,
            "Signed ML-DSA-44 key update"
        );
    }
    let approval = TransitionGossipMessage::TransitionApproval {
        applicant,
        effective_from_height,
        previous_block_hash: tip_hash.clone(),
        previous_validator_set_hash: previous_set_hash,
        validator_set_hash: next_set_hash,
        signature,
        delivery_id: uuid::Uuid::new_v4(),
    };
    p2p.sender
        .send(crate::p2p::P2PCommand::Broadcast {
            topic: TRANSITION_TOPIC.to_owned(),
            data: serde_json::to_vec(&approval)?,
        })
        .await
        .context("transition approval gossip channel is unavailable")?;

    let mut collected = store.snapshot_transition_approvals(&proposal_key).await;
    collected.sort_by(|a, b| a.validator_id.cmp(&b.validator_id));
    collected.dedup_by(|a, b| a.validator_id == b.validator_id);
    if collected.len() < transition_quorum_required(authority.validators.len()) {
        return Ok(());
    }

    let mut snapshot = unsigned;
    snapshot.transition_signatures = collected;
    validate_pq_key_update(&authority, &snapshot.validators, &enrollments)?;
    {
        let mut s = state.write().await;
        crate::validator_set_history::validate_transition_at_tip(
            &snapshot,
            s.chain.tip_height()?,
            &s.chain.tip_hash()?,
        )?;
        crate::validator_set_history::record_authenticated(
            &s.config.data_dir,
            snapshot.clone(),
            &authority,
            hybrid_activation_height,
        )?;
        s.refresh_runtime_validator_set_from_certified_history()?;
    }
    store.clear_pq_enrollment_watch().await;

    let transition =
        serde_json::to_vec(&common::GossipMessage::ValidatorSetTransition { snapshot })?;
    if let Err(error) = p2p
        .sender
        .send(crate::p2p::P2PCommand::Broadcast {
            topic: crate::validator_registry_gossip::VALIDATOR_SET_TRANSITIONS_TOPIC.to_owned(),
            data: transition,
        })
        .await
    {
        tracing::warn!(%error, "Failed to broadcast the certified ML-DSA-44 key update");
    }
    tracing::info!(
        effective_from_height,
        ?enrolled,
        ?rotated,
        "Certified ML-DSA-44 key update installed and broadcast"
    );
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use common::crypto::SigningKey;
    use std::sync::Arc;

    fn pq(byte: u8) -> String {
        format!("{byte:02x}").repeat(common::crypto::MLDSA44_PUBLIC_KEY_LEN)
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_ed25519_seed(&[seed; 32])
    }

    pub(crate) fn member(index: u8) -> common::Validator {
        common::Validator {
            id: format!("validator-{index}"),
            alias: format!("validator-{index}"),
            pubkey: key(index).public_key().to_hex(),
            eth_address: format!("0x{:040x}", Address::repeat_byte(index)),
            stake: 100,
            reputation: 100,
            status: "active".into(),
            ..Default::default()
        }
    }

    pub(crate) fn registration(
        validator: &common::Validator,
        pq_pubkey: Option<String>,
    ) -> crate::ValidatorRegistrationStatus {
        crate::ValidatorRegistrationStatus {
            identity: common::ValidatorIdentity {
                evm_address: validator.eth_address.clone(),
                node_id: validator.id.clone(),
                ed25519_pubkey: validator.pubkey.clone(),
            },
            pq_pubkey,
            registered_with_node: true,
            ..Default::default()
        }
    }

    pub(crate) fn registrations(
        entries: impl IntoIterator<Item = crate::ValidatorRegistrationStatus>,
    ) -> HashMap<String, crate::ValidatorRegistrationStatus> {
        entries
            .into_iter()
            .map(|entry| (entry.identity.evm_address.to_ascii_lowercase(), entry))
            .collect()
    }

    fn rotating(
        validator: &common::Validator,
        from: String,
        to: String,
    ) -> crate::ValidatorRegistrationStatus {
        crate::ValidatorRegistrationStatus {
            pq_rotation_from: Some(from),
            ..registration(validator, Some(to))
        }
    }

    fn enrol(pq_pubkey: String) -> PqKeyChange {
        PqKeyChange {
            previous: None,
            pq_pubkey,
        }
    }

    fn rotate(previous: String, pq_pubkey: String) -> PqKeyChange {
        PqKeyChange {
            previous: Some(previous),
            pq_pubkey,
        }
    }

    #[test]
    fn only_members_with_a_verified_key_for_their_exact_identity_are_enrolled() {
        let mut set = common::ValidatorSet::new((1..=5).map(member).collect());
        set.validators[4].pq_pubkey = Some(pq(0x55));
        let mut stale = registration(&set.validators[2], Some(pq(0x33)));
        stale.identity.node_id = "another-node".into();
        let mut unregistered = registration(&set.validators[3], Some(pq(0x44)));
        unregistered.registered_with_node = false;
        let found = pending_pq_key_updates(
            &set,
            &registrations([
                registration(&set.validators[0], Some(pq(0x11))),
                registration(&set.validators[1], None),
                stale,
                unregistered,
                // Already enrolled, and no verified rotation.
                registration(&set.validators[4], Some(pq(0x66))),
            ]),
        );
        assert_eq!(
            found,
            BTreeMap::from([("validator-1".to_owned(), enrol(pq(0x11)))])
        );

        // A key claimed by two members, or already held by another member,
        // is never enrolled.
        let found = pending_pq_key_updates(
            &set,
            &registrations([
                registration(&set.validators[0], Some(pq(0x77))),
                registration(&set.validators[1], Some(pq(0x77))),
                registration(&set.validators[2], Some(pq(0x55))),
                registration(&set.validators[3], Some(pq(0x44))),
            ]),
        );
        assert_eq!(
            found,
            BTreeMap::from([("validator-4".to_owned(), enrol(pq(0x44)))])
        );
    }

    #[test]
    fn a_member_is_rotated_only_from_exactly_its_certified_key() {
        let mut set = common::ValidatorSet::new((1..=4).map(member).collect());
        for (index, byte) in [(0, 0x11), (1, 0x22), (2, 0x33)] {
            set.validators[index].pq_pubkey = Some(pq(byte));
        }
        let found = pending_pq_key_updates(
            &set,
            &registrations([
                rotating(&set.validators[0], pq(0x11), pq(0x1a)),
                // From a key it does not hold: skipped.
                rotating(&set.validators[1], pq(0x99), pq(0x2a)),
                // To another member's key: skipped.
                rotating(&set.validators[2], pq(0x33), pq(0x11)),
                // A rotation for a member without a key is not an enrolment.
                rotating(&set.validators[3], pq(0x44), pq(0x4a)),
            ]),
        );
        assert_eq!(
            found,
            BTreeMap::from([("validator-1".to_owned(), rotate(pq(0x11), pq(0x1a)))])
        );

        // Once certified, the same registration is no longer pending.
        set.validators[0].pq_pubkey = Some(pq(0x1a));
        assert!(pending_pq_key_updates(
            &set,
            &registrations([rotating(&set.validators[0], pq(0x11), pq(0x1a))])
        )
        .is_empty());

        // Enrolment and rotation can share one transition.
        let mut current = common::ValidatorSet::new((1..=4).map(member).collect());
        current.validators[0].pq_pubkey = Some(pq(0x11));
        let verified = BTreeMap::from([
            ("validator-1".to_owned(), rotate(pq(0x11), pq(0x1a))),
            ("validator-2".to_owned(), enrol(pq(0x22))),
        ]);
        let next = key_update_next_set(&current, &verified);
        validate_pq_key_update(&current, &next, &verified).unwrap();
        // A rotation this node did not verify, or one from another key, is
        // refused.
        let mut unverified = next.clone();
        unverified.validators[0].pq_pubkey = Some(pq(0x1b));
        assert!(validate_pq_key_update(&current, &unverified, &verified).is_err());
        let mut from_other = current.clone();
        from_other.validators[0].pq_pubkey = Some(pq(0x12));
        assert!(validate_pq_key_update(&from_other, &next, &verified).is_err());
    }

    #[test]
    fn an_enrollment_transition_only_adds_verified_keys() {
        let mut current = common::ValidatorSet::new((1..=4).map(member).collect());
        current.validators[3].pq_pubkey = Some(pq(0x44));
        let verified = BTreeMap::from([
            ("validator-1".to_owned(), enrol(pq(0x11))),
            ("validator-2".to_owned(), enrol(pq(0x22))),
        ]);
        let next = key_update_next_set(&current, &verified);
        validate_pq_key_update(&current, &next, &verified).unwrap();
        assert_ne!(
            common::canonical_validator_set_hash(&next),
            common::canonical_validator_set_hash(&current)
        );

        let rejects = |next: &common::ValidatorSet| {
            validate_pq_key_update(&current, next, &verified).is_err()
        };
        assert!(rejects(&current), "nothing enrolled");
        let mut unverified = next.clone();
        unverified.validators[2].pq_pubkey = Some(pq(0x33));
        assert!(rejects(&unverified));
        let mut wrong_key = next.clone();
        wrong_key.validators[0].pq_pubkey = Some(pq(0x99));
        assert!(rejects(&wrong_key));
        // Replacing a key needs a verified rotation.
        let mut replaced = next.clone();
        replaced.validators[3].pq_pubkey = Some(pq(0x45));
        assert!(rejects(&replaced));
        let mut removed = next.clone();
        removed.validators[3].pq_pubkey = None;
        assert!(rejects(&removed));
        let mut restaked = next.clone();
        restaked.validators[1].stake += 1;
        assert!(rejects(&restaked));
        let mut shrunk = next.clone();
        shrunk.validators.pop();
        assert!(rejects(&shrunk));
    }

    pub(crate) struct Fixture {
        _dir: tempfile::TempDir,
        pub(crate) state: SharedState,
        pub(crate) store: Arc<AttestationStore>,
        pub(crate) p2p: crate::p2p::P2PHandle,
        pub(crate) rx: tokio::sync::mpsc::Receiver<crate::p2p::P2PCommand>,
        bootstrap: common::ValidatorSet,
        tip_hash: String,
    }

    fn fixture(registrations: HashMap<String, crate::ValidatorRegistrationStatus>) -> Fixture {
        fixture_with_members((1..=4).map(member).collect(), registrations)
    }

    /// Validator-1 at block #1 of a chain whose certified set is `members`.
    pub(crate) fn fixture_with_members(
        members: Vec<common::Validator>,
        registrations: HashMap<String, crate::ValidatorRegistrationStatus>,
    ) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let bootstrap = common::ValidatorSet::new(members);
        let chain = crate::chain_store::ChainStore::open(dir.path()).unwrap();
        let genesis_hash = chain.tip_hash().unwrap();
        let genesis_ts = chain
            .get_block_by_height(0)
            .unwrap()
            .unwrap()
            .header
            .timestamp;
        let block1 = common::Block {
            header: common::BlockHeader {
                height: 1,
                prev_hash: genesis_hash,
                merkle_root: common::merkle_root(&[]),
                proposer_id: "validator-1".into(),
                timestamp: genesis_ts + chrono::Duration::seconds(5),
                validator_set_hash: common::canonical_validator_set_hash(&bootstrap),
                vrf_output: None,
                vrf_proof: None,
                view_number: 0,
                view_change_certificate: Vec::new(),
                status_root: None,
            },
            transactions: Vec::new(),
            pbft_signatures: Vec::new(),
        };
        chain.insert_block(&block1).unwrap();
        crate::validator_set_history::record(dir.path(), 0, &bootstrap).unwrap();
        let state: SharedState = Arc::new(tokio::sync::RwLock::new(crate::NodeState {
            chain,
            pending_pool: crate::pending_pool::PendingPool::new(),
            publisher_index: crate::publisher_index::PublisherIndex::new(),
            validator_set_bootstrap: bootstrap.clone(),
            validator_set_snapshot: Arc::new(crate::state::ArcSwap::from_pointee(
                bootstrap.clone(),
            )),
            validator_set: bootstrap.clone(),
            package_rounds: HashMap::new(),
            package_committees: HashMap::new(),
            config: crate::config::NodeConfig {
                node_id: "validator-1".into(),
                data_dir: dir.path().to_path_buf(),
                is_validator: true,
                validator_privkey: Some(hex::encode([1u8; 32]).into()),
                ..Default::default()
            },
            p2p_status: crate::P2PStatus::default(),
            bridge_status: crate::BridgeStatus::default(),
            vrf_proofs: HashMap::new(),
            decryption_shares: HashMap::new(),
            validator_registrations: registrations,
            validator_set_sync: crate::state::ValidatorSetSyncStatus::default(),
            view_change_certs: HashMap::new(),
            reorgs: Vec::new(),
            pbft_engine: crate::state::PbftEngine::new(),
            forced_inclusion_tracker: crate::state::ForcedInclusionTracker::new(),
            sync_lag_blocks: 0,
            sync_max_peer_tip: 0,
            reward_emissions_succeeded: 0,
            reward_emissions_failed: 0,
            reward_emissions_skipped: 0,
            treasury_balance: 0,
            pending_rewards_estimate: 0,
            total_rewards_distributed: 0,
            rewards_pool_balance: 0,
            last_incentives_refresh: None,
            publisher_stake_cache: HashMap::new(),
            equivocation: crate::equivocation_monitor::EquivocationMonitor::disabled(),
        }));
        let (sender, rx) = tokio::sync::mpsc::channel(32);
        Fixture {
            _dir: dir,
            state,
            store: AttestationStore::new(),
            p2p: crate::p2p::P2PHandle { sender },
            rx,
            bootstrap,
            tip_hash: block1.hash(),
        }
    }

    fn approval(
        next: &common::ValidatorSet,
        previous: &common::ValidatorSet,
        tip_hash: &str,
        signer: u8,
    ) -> common::ValidatorSetTransitionSignature {
        let unsigned = common::AuthenticatedValidatorSetSnapshot {
            schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
            effective_from_height: 2,
            previous_block_hash: tip_hash.to_owned(),
            previous_validator_set_hash: common::canonical_validator_set_hash(previous),
            validators: next.clone(),
            validator_set_hash: common::canonical_validator_set_hash(next),
            transition_signatures: Vec::new(),
        };
        let message = common::validator_set_transition_message(&unsigned);
        common::ValidatorSetTransitionSignature {
            validator_id: format!("validator-{signer}"),
            validator_pubkey: key(signer).public_key().to_hex(),
            signature: key(signer).sign(message.as_bytes()).to_hex(),
            pq_signature: None,
        }
    }

    pub(crate) fn broadcast_topics(
        rx: &mut tokio::sync::mpsc::Receiver<crate::p2p::P2PCommand>,
    ) -> Vec<String> {
        let mut topics = Vec::new();
        while let Ok(command) = rx.try_recv() {
            if let crate::p2p::P2PCommand::Broadcast { topic, .. } = command {
                topics.push(topic);
            }
        }
        topics
    }

    #[tokio::test]
    async fn quorum_of_approvals_installs_the_key_enrollment() {
        let members: Vec<_> = (1..=4).map(member).collect();
        let mut f = fixture(registrations([
            registration(&members[1], Some(pq(0x22))),
            registration(&members[2], Some(pq(0x33))),
        ]));
        let expected = BTreeMap::from([
            ("validator-2".to_owned(), pq(0x22)),
            ("validator-3".to_owned(), pq(0x33)),
        ]);
        let changes = expected
            .iter()
            .map(|(id, pq_pubkey)| (id.clone(), enrol(pq_pubkey.clone())))
            .collect();
        let next = key_update_next_set(&f.bootstrap, &changes);

        // A quiet period that has not elapsed signs nothing.
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 60_000)
            .await
            .unwrap();
        assert!(broadcast_topics(&mut f.rx).is_empty());

        // This node signs and gossips its approval; one of three is not quorum.
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert_eq!(
            broadcast_topics(&mut f.rx),
            vec![TRANSITION_TOPIC.to_owned()]
        );
        let key = TransitionProposalKey {
            applicant: format!("0x{:040x}", Address::repeat_byte(2)),
            effective_from_height: 2,
            previous_block_hash: f.tip_hash.clone(),
            validator_set_hash: common::canonical_validator_set_hash(&next),
        };
        assert_eq!(f.store.snapshot_transition_approvals(&key).await.len(), 1);

        // Approvals from two more members complete the 3-of-4 quorum.
        for signer in [2, 3] {
            f.store
                .insert_transition_approval(
                    key.clone(),
                    approval(&next, &f.bootstrap, &f.tip_hash, signer),
                )
                .await;
        }
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert_eq!(
            broadcast_topics(&mut f.rx),
            vec![
                TRANSITION_TOPIC.to_owned(),
                crate::validator_registry_gossip::VALIDATOR_SET_TRANSITIONS_TOPIC.to_owned()
            ]
        );

        let data_dir = f.state.read().await.config.data_dir.clone();
        let certified =
            crate::validator_set_history::verification_set_at(&data_dir, 2, &f.bootstrap).unwrap();
        assert_eq!(
            common::canonical_validator_set_hash(&certified),
            common::canonical_validator_set_hash(&next)
        );
        let runtime = f.state.read().await.validator_set.clone();
        let runtime_keys: BTreeMap<_, _> = runtime
            .validators
            .iter()
            .filter_map(|v| v.pq_pubkey.clone().map(|pq| (v.id.clone(), pq)))
            .collect();
        assert_eq!(runtime_keys, expected);

        // Nothing is left to enrol afterwards.
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert!(broadcast_topics(&mut f.rx).is_empty());
    }

    #[tokio::test]
    async fn a_pending_admission_takes_precedence_over_key_enrollment() {
        let members: Vec<_> = (1..=4).map(member).collect();
        let mut f = fixture(registrations([registration(&members[1], Some(pq(0x22)))]));
        f.store.inner.lock().await.cached_l1.applicants.insert(
            format!("0x{:040x}", Address::repeat_byte(9)),
            super::super::CachedL1Applicant {
                staking_state_code: 2,
                ..Default::default()
            },
        );
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert!(broadcast_topics(&mut f.rx).is_empty());
    }

    #[tokio::test]
    async fn an_observer_or_non_member_signs_nothing() {
        let members: Vec<_> = (1..=4).map(member).collect();
        let mut f = fixture(registrations([registration(&members[1], Some(pq(0x22)))]));
        f.state.write().await.config.is_validator = false;
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert!(broadcast_topics(&mut f.rx).is_empty());

        let mut f = fixture(registrations([registration(&members[1], Some(pq(0x22)))]));
        f.state.write().await.config.validator_privkey = Some(hex::encode([9u8; 32]).into());
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert!(broadcast_topics(&mut f.rx).is_empty());
    }

    // ── ADR-017 transition fence ─────────────────────────────────────────────
    //
    // The race found while testing Increment 5a: a key update certified for
    // `tip + 1` while the PBFT round for that height already runs under the
    // current set. These tests drive each side of it deterministically.

    /// Validator 2's enrolment of `pq(0x22)`, the key update these tests
    /// certify for height 2.
    fn enrolment(f: &Fixture) -> common::ValidatorSet {
        key_update_next_set(
            &f.bootstrap,
            &BTreeMap::from([("validator-2".to_owned(), enrol(pq(0x22)))]),
        )
    }

    /// The selected view-0 PBFT proposal for height 2 on the fixture's tip,
    /// committing to `validators`, and the authority its round runs under.
    fn proposal(
        f: &Fixture,
        validators: &common::ValidatorSet,
    ) -> (common::Block, consensus::ValidatorSet) {
        let active: Vec<_> = validators
            .validators
            .iter()
            .filter(|validator| common::validator_status_is_active(&validator.status))
            .map(|validator| consensus::vrf::VrfValidator {
                id: validator.id.clone(),
                pubkey: validator.pubkey.clone(),
                vrf_output: None,
                vrf_proof: None,
            })
            .collect();
        let block = common::Block {
            header: common::BlockHeader {
                height: 2,
                prev_hash: f.tip_hash.clone(),
                merkle_root: common::merkle_root(&[]),
                proposer_id: consensus::vrf::rank_proposers(&active, &f.tip_hash)[0].clone(),
                timestamp: chrono::Utc::now(),
                validator_set_hash: common::canonical_validator_set_hash(validators),
                vrf_output: None,
                vrf_proof: None,
                view_number: 0,
                view_change_certificate: Vec::new(),
                status_root: None,
            },
            transactions: Vec::new(),
            pbft_signatures: Vec::new(),
        };
        (block, validators.clone().into())
    }

    #[tokio::test]
    async fn a_validator_voting_at_the_next_height_does_not_approve_a_key_update() {
        let members: Vec<_> = (1..=4).map(member).collect();
        let mut f = fixture(registrations([registration(&members[1], Some(pq(0x22)))]));
        let next_hash = common::canonical_validator_set_hash(&enrolment(&f));
        // The round for height 2 already runs here under the current set.
        let (block, authority) = proposal(&f, &f.bootstrap);
        f.state
            .write()
            .await
            .pbft_engine
            .start_round(block, authority.clone())
            .unwrap();

        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert!(
            broadcast_topics(&mut f.rx).is_empty(),
            "no approval for a height whose round runs under the current set"
        );
        assert_eq!(f.state.read().await.pbft_engine.transition_fence(2), None);

        // A certified view change ends view 0 with nothing prepared. This
        // validator then approves the key update and fences the height.
        {
            let mut s = f.state.write().await;
            for signer in 1..=3u8 {
                let mut vote = common::ViewChangeVote {
                    height: 2,
                    prev_hash: f.tip_hash.clone(),
                    new_view: 1,
                    validator_id: format!("validator-{signer}"),
                    prepared: None,
                    signature: String::new(),
                };
                vote.signature = key(signer).sign(vote.signing_message().as_bytes()).to_hex();
                s.pbft_engine.receive_view_change(vote, &authority).unwrap();
            }
        }
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert_eq!(
            broadcast_topics(&mut f.rx),
            vec![TRANSITION_TOPIC.to_owned()]
        );
        assert_eq!(
            f.state.read().await.pbft_engine.transition_fence(2),
            Some(next_hash.as_str())
        );
    }

    #[tokio::test]
    async fn an_approving_validator_votes_at_the_height_only_under_the_certified_set() {
        let members: Vec<_> = (1..=4).map(member).collect();
        let mut f = fixture(registrations([registration(&members[1], Some(pq(0x22)))]));
        let next = enrolment(&f);
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert_eq!(
            broadcast_topics(&mut f.rx),
            vec![TRANSITION_TOPIC.to_owned()]
        );

        // Until the key update is certified, no round runs at height 2: not
        // under the current set, which this validator no longer votes for.
        {
            let mut s = f.state.write().await;
            let (block, authority) = proposal(&f, &f.bootstrap);
            let error = s.pbft_engine.start_round(block, authority).unwrap_err();
            assert!(error.to_string().contains("fenced"), "{error:#}");
            assert!(s.pbft_engine.non_terminal_round_at_height(2).is_none());
        }

        // Two more approvals certify it; the round then runs under it.
        let key = TransitionProposalKey {
            applicant: format!("0x{:040x}", Address::repeat_byte(2)),
            effective_from_height: 2,
            previous_block_hash: f.tip_hash.clone(),
            validator_set_hash: common::canonical_validator_set_hash(&next),
        };
        for signer in [2, 3] {
            f.store
                .insert_transition_approval(
                    key.clone(),
                    approval(&next, &f.bootstrap, &f.tip_hash, signer),
                )
                .await;
        }
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        let mut s = f.state.write().await;
        let certified =
            crate::validator_set_history::verification_set_at(&s.config.data_dir, 2, &f.bootstrap)
                .unwrap();
        assert_eq!(
            common::canonical_validator_set_hash(&certified),
            common::canonical_validator_set_hash(&next)
        );
        let (block, authority) = proposal(&f, &next);
        s.pbft_engine.start_round(block, authority).unwrap();
    }

    #[tokio::test]
    async fn installing_a_certified_key_update_ends_a_round_under_the_superseded_set() {
        let members: Vec<_> = (1..=4).map(member).collect();
        let mut f = fixture(registrations([registration(&members[1], Some(pq(0x22)))]));
        let next = enrolment(&f);
        // This validator already votes at height 2 under the current set, so
        // it does not approve...
        let (block, authority) = proposal(&f, &f.bootstrap);
        f.state
            .write()
            .await
            .pbft_engine
            .start_round(block, authority)
            .unwrap();
        tick_with_quiet_period(&f.state, &f.store, &f.p2p, 0)
            .await
            .unwrap();
        assert!(broadcast_topics(&mut f.rx).is_empty());

        // ...but validators 2, 3 and 4 certify the key update, and this node
        // installs it, as from gossip or the transition API.
        let snapshot = common::AuthenticatedValidatorSetSnapshot {
            schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
            effective_from_height: 2,
            previous_block_hash: f.tip_hash.clone(),
            previous_validator_set_hash: common::canonical_validator_set_hash(&f.bootstrap),
            validators: next.clone(),
            validator_set_hash: common::canonical_validator_set_hash(&next),
            transition_signatures: [2, 3, 4]
                .into_iter()
                .map(|signer| approval(&next, &f.bootstrap, &f.tip_hash, signer))
                .collect(),
        };
        let mut s = f.state.write().await;
        crate::validator_set_history::validate_transition_at_tip(&snapshot, 1, &f.tip_hash)
            .unwrap();
        crate::validator_set_history::record_authenticated(
            &s.config.data_dir,
            snapshot,
            &f.bootstrap,
            None,
        )
        .unwrap();
        s.refresh_runtime_validator_set_from_certified_history()
            .unwrap();

        // The round under the superseded set ended, so block 2 can only be
        // finalized under the certified set. This validator joins from the
        // next view: it casts no second vote in view 0.
        assert!(s.pbft_engine.non_terminal_round_at_height(2).is_none());
        let (block, authority) = proposal(&f, &next);
        let error = s.pbft_engine.start_round(block, authority).unwrap_err();
        assert!(error.to_string().contains("this view"), "{error:#}");
    }

    // ── Transitions and a height this node already decided ───────────────────
    //
    // Approvals signed with `creg validator transition sign` are made outside
    // the node, so they take no fence. The R9.1 binary rehearsal certified
    // such a transition for a height whose block was being committed: the node
    // it was submitted to installed it after signing COMMIT for that block,
    // and the others recorded it after committing the block.

    /// The transition to `next` at height 2, signed by validators 1, 2 and 3
    /// as the CLI signs it: outside the node.
    fn offline_transition(
        f: &Fixture,
        next: &common::ValidatorSet,
    ) -> common::AuthenticatedValidatorSetSnapshot {
        common::AuthenticatedValidatorSetSnapshot {
            schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
            effective_from_height: 2,
            previous_block_hash: f.tip_hash.clone(),
            previous_validator_set_hash: common::canonical_validator_set_hash(&f.bootstrap),
            validators: next.clone(),
            validator_set_hash: common::canonical_validator_set_hash(next),
            transition_signatures: [1, 2, 3]
                .into_iter()
                .map(|signer| approval(next, &f.bootstrap, &f.tip_hash, signer))
                .collect(),
        }
    }

    /// Open this validator's signing journal, as the start of a validator does.
    async fn open_journal(f: &Fixture) {
        let s = f.state.read().await;
        let genesis = s.chain.get_block_by_height(0).unwrap().unwrap().hash();
        s.chain
            .initialize_pbft_safety_journal_at_height(
                &genesis,
                "validator-1",
                &key(1).public_key().to_hex(),
                Some(1),
            )
            .unwrap();
    }

    /// Collect a quorum of PREPARE votes for `block` at height 2. Returns its
    /// hash.
    async fn prepare_at_height_two(
        f: &Fixture,
        (block, authority): (common::Block, consensus::ValidatorSet),
    ) -> String {
        open_journal(f).await;
        let mut s = f.state.write().await;
        let hash = s.pbft_engine.start_round(block, authority).unwrap();
        let prepare = consensus::pbft::pbft_signature_message("prepare", &hash);
        for signer in 1..=3u8 {
            let id = format!("validator-{signer}");
            let vote = common::BlockSignature {
                validator_id: id.clone(),
                pubkey: key(signer).public_key().to_hex(),
                signature: key(signer).sign(prepare.as_bytes()).to_hex(),
                pq_signature: None,
            };
            s.pbft_engine.prepare(&hash, &id, vote).unwrap();
        }
        hash
    }

    /// Prepare `block` for height 2 and sign this validator's COMMIT for it in
    /// the durable journal, as the PBFT vote path does.
    async fn sign_commit_at_height_two(
        f: &Fixture,
        (block, authority): (common::Block, consensus::ValidatorSet),
    ) {
        let hash = prepare_at_height_two(f, (block, authority.clone())).await;
        let s = f.state.read().await;
        let (prepared, certificate) = s.pbft_engine.prepared_certificate(&hash).unwrap();
        let journal = s.chain.pbft_safety_journal().unwrap();
        journal
            .record_prepared(&prepared, &certificate, &authority, s.pbft_engine.rules())
            .unwrap();
        let commit = consensus::pbft::pbft_signature_message("commit", &hash);
        journal
            .record_decision(
                crate::pbft_safety::PbftVotePhase::Commit,
                2,
                &f.tip_hash,
                0,
                &hash,
                &commit,
                &key(1).sign(commit.as_bytes()).to_hex(),
                None,
            )
            .unwrap();
    }

    /// The hash of the set this node verifies block 2 with.
    async fn set_hash_at_height_two(f: &Fixture) -> String {
        let data_dir = f.state.read().await.config.data_dir.clone();
        common::canonical_validator_set_hash(
            &crate::validator_set_history::verification_set_at(&data_dir, 2, &f.bootstrap).unwrap(),
        )
    }

    async fn submit(
        f: &Fixture,
        transition: &common::AuthenticatedValidatorSetSnapshot,
    ) -> axum::http::StatusCode {
        crate::api::submit_validator_set_transition(
            axum::extract::State(f.state.clone()),
            axum::Json(transition.clone()),
        )
        .await
        .status()
    }

    #[tokio::test]
    async fn no_path_installs_a_transition_over_a_signed_commit() {
        let f = fixture(HashMap::new());
        let next = enrolment(&f);
        let transition = offline_transition(&f, &next);
        sign_commit_at_height_two(&f, proposal(&f, &f.bootstrap)).await;
        let current = common::canonical_validator_set_hash(&f.bootstrap);

        // This validator can only accept the block it signed at height 2, and
        // that block names the current set.
        assert_eq!(
            submit(&f, &transition).await,
            axum::http::StatusCode::CONFLICT
        );
        assert_eq!(set_hash_at_height_two(&f).await, current);

        // The peer relaying it did nothing wrong, so it is not penalized.
        assert!(matches!(
            crate::p2p::install_gossiped_transition(
                &mut *f.state.write().await,
                transition.clone(),
                None
            ),
            Ok(libp2p::gossipsub::MessageAcceptance::Ignore)
        ));
        assert_eq!(set_hash_at_height_two(&f).await, current);

        assert_eq!(
            crate::sync::import_transition_history_through(&f.state, &[transition], 2)
                .await
                .unwrap(),
            0
        );
        assert_eq!(set_hash_at_height_two(&f).await, current);
        // The round this validator signed for is still open.
        assert!(f
            .state
            .read()
            .await
            .pbft_engine
            .non_terminal_round_at_height(2)
            .is_some());
    }

    /// `block` with a commit quorum, as a peer serves it.
    fn committed(mut block: common::Block) -> common::Block {
        let commit = consensus::pbft::pbft_signature_message("commit", &block.hash());
        block.pbft_signatures = (1..=3u8)
            .map(|signer| common::BlockSignature {
                validator_id: format!("validator-{signer}"),
                pubkey: key(signer).public_key().to_hex(),
                signature: key(signer).sign(commit.as_bytes()).to_hex(),
                pq_signature: None,
            })
            .collect();
        block
    }

    async fn gossip(
        f: &Fixture,
        transition: &common::AuthenticatedValidatorSetSnapshot,
    ) -> anyhow::Result<libp2p::gossipsub::MessageAcceptance> {
        crate::p2p::install_gossiped_transition(
            &mut *f.state.write().await,
            transition.clone(),
            None,
        )
    }

    /// A quorum prepared block 2 under the current set, so other validators may
    /// already have committed it, although this one signed no COMMIT.
    #[tokio::test]
    async fn a_prepared_block_holds_back_a_transition_until_the_height_is_settled() {
        let f = fixture(HashMap::new());
        let next = enrolment(&f);
        let transition = offline_transition(&f, &next);
        prepare_at_height_two(&f, proposal(&f, &f.bootstrap)).await;
        let current = common::canonical_validator_set_hash(&f.bootstrap);
        let history = std::slice::from_ref(&transition);

        assert_eq!(
            submit(&f, &transition).await,
            axum::http::StatusCode::CONFLICT
        );
        assert!(matches!(
            gossip(&f, &transition).await,
            Ok(libp2p::gossipsub::MessageAcceptance::Ignore)
        ));
        assert_eq!(
            crate::sync::import_transition_history_through(&f.state, history, 2)
                .await
                .unwrap(),
            0
        );
        // A block that merely claims the new set settles nothing.
        let (block, _) = proposal(&f, &next);
        assert_eq!(
            crate::sync::import_transition_history_for_block(&f.state, history, &block)
                .await
                .unwrap(),
            0
        );
        assert_eq!(set_hash_at_height_two(&f).await, current);

        // The others committed block 2 under the new set: this validator
        // catches up with them.
        assert_eq!(
            crate::sync::import_transition_history_for_block(&f.state, history, &committed(block))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            set_hash_at_height_two(&f).await,
            common::canonical_validator_set_hash(&next)
        );
    }

    /// What a restarted node makes of its signing journal.
    async fn restart(f: &Fixture) -> anyhow::Result<consensus::pbft::PbftEngine> {
        let s = f.state.read().await;
        let mut engine =
            consensus::pbft::PbftEngine::with_config(consensus::pbft::PbftConfig::default());
        let config = crate::config::NodeConfig {
            validator_set: f.bootstrap.clone(),
            ..s.config.clone()
        };
        crate::pbft_recovery::restore_recorded_votes(&mut engine, &s.chain, &config)?;
        Ok(engine)
    }

    /// The node stopped after it recorded the transition that settled height 2
    /// and before it stored block 2. Its journal still holds the votes that
    /// were given there under the replaced set.
    #[tokio::test]
    async fn a_node_restarts_between_a_transition_and_its_first_block() {
        let f = fixture(HashMap::new());
        // Validator 5 takes the place of validator 4, so the new set cannot
        // verify the vote of validator 4.
        let next = common::ValidatorSet::new([1, 2, 3, 5].into_iter().map(member).collect());
        let transition = offline_transition(&f, &next);
        let (old_block, authority) = proposal(&f, &f.bootstrap);
        let old_hash = prepare_at_height_two(&f, (old_block, authority.clone())).await;
        {
            let s = f.state.read().await;
            let journal = s.chain.pbft_safety_journal().unwrap();
            let (block, certificate) = s.pbft_engine.prepared_certificate(&old_hash).unwrap();
            journal
                .record_prepared(&block, &certificate, &authority, s.pbft_engine.rules())
                .unwrap();
            let mut vote = common::ViewChangeVote {
                height: 2,
                prev_hash: f.tip_hash.clone(),
                new_view: 1,
                validator_id: "validator-4".into(),
                prepared: None,
                signature: String::new(),
            };
            vote.signature = key(4).sign(vote.signing_message().as_bytes()).to_hex();
            journal
                .record_received_view_change(&vote, &authority, s.pbft_engine.rules())
                .unwrap();
        }
        // Until the set changes, the prepared round survives a restart.
        assert!(restart(&f)
            .await
            .unwrap()
            .prepared_certificate(&old_hash)
            .is_some());

        let (block, _) = proposal(&f, &next);
        let history = std::slice::from_ref(&transition);
        assert_eq!(
            crate::sync::import_transition_history_for_block(&f.state, history, &committed(block))
                .await
                .unwrap(),
            1
        );
        let engine = restart(&f).await.unwrap();
        assert!(engine.prepared_certificate(&old_hash).is_none());
    }

    /// Peers may hold the configured checkpoint with other signatures. This
    /// node does not pass their copy on, but it records its own.
    #[tokio::test]
    async fn a_checkpoint_from_a_peer_with_other_signatures_is_followed() {
        let f = fixture(HashMap::new());
        open_journal(&f).await;
        let next = enrolment(&f);
        let checkpoint = offline_transition(&f, &next);
        let mut received = checkpoint.clone();
        received.transition_signatures.reverse();
        received.transition_signatures.pop();
        let configured = Some(serde_json::to_string(&checkpoint).unwrap());
        let acceptance =
            crate::validator_set_history::with_checkpoint_env_override(configured, async {
                crate::p2p::install_gossiped_transition(
                    &mut *f.state.write().await,
                    received,
                    Some(&checkpoint),
                )
            })
            .await;
        assert!(matches!(
            acceptance,
            Ok(libp2p::gossipsub::MessageAcceptance::Ignore)
        ));
        assert_eq!(
            common::canonical_validator_set_hash(&f.state.read().await.validator_set),
            common::canonical_validator_set_hash(&next)
        );
    }

    /// Enough validators that approved a transition never commit another block
    /// at its height, so they do not wait for the prepared one.
    #[tokio::test]
    async fn a_prepared_block_does_not_hold_back_a_transition_approved_here() {
        let f = fixture(HashMap::new());
        let next = enrolment(&f);
        prepare_at_height_two(&f, proposal(&f, &f.bootstrap)).await;
        f.state
            .write()
            .await
            .pbft_engine
            .restore_transition_fence(2, &common::canonical_validator_set_hash(&next));
        assert!(matches!(
            gossip(&f, &offline_transition(&f, &next)).await,
            Ok(libp2p::gossipsub::MessageAcceptance::Accept)
        ));
    }

    #[tokio::test]
    async fn a_validator_without_its_journal_installs_no_transition() {
        let f = fixture(HashMap::new());
        let transition = offline_transition(&f, &enrolment(&f));
        let current = common::canonical_validator_set_hash(&f.bootstrap);
        assert_eq!(
            submit(&f, &transition).await,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(gossip(&f, &transition).await.is_err());
        let history = std::slice::from_ref(&transition);
        assert!(
            crate::sync::import_transition_history_through(&f.state, history, 2)
                .await
                .is_err()
        );
        assert_eq!(set_hash_at_height_two(&f).await, current);

        // An observer signs nothing, so it needs no journal.
        f.state.write().await.config.is_validator = false;
        assert!(matches!(
            gossip(&f, &transition).await,
            Ok(libp2p::gossipsub::MessageAcceptance::Accept)
        ));
    }

    /// The certificate is checked before this node looks at its own votes, so a
    /// peer is still penalized for a worthless one.
    #[tokio::test]
    async fn an_invalid_transition_is_rejected_at_a_height_decided_here() {
        let f = fixture(HashMap::new());
        let mut transition = offline_transition(&f, &enrolment(&f));
        sign_commit_at_height_two(&f, proposal(&f, &f.bootstrap)).await;
        transition.transition_signatures.truncate(1);
        let error = gossip(&f, &transition).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref::<crate::validator_set_history::RecordAuthenticatedError>(),
            Some(crate::validator_set_history::RecordAuthenticatedError::InvalidCertificate(_))
        ));
    }

    /// The transition is on disk, but the running node could not switch to its
    /// set. It must not report success or vote under the old set.
    #[tokio::test]
    async fn a_node_that_cannot_follow_a_transition_does_not_vote_or_report_success() {
        use crate::validator_set_history::failpoint;
        enum Path {
            Api,
            Gossip,
            Sync,
        }
        for path in [Path::Api, Path::Gossip, Path::Sync] {
            let f = fixture(HashMap::new());
            open_journal(&f).await;
            let next = enrolment(&f);
            let next_hash = common::canonical_validator_set_hash(&next);
            let transition = offline_transition(&f, &next);
            let history = std::slice::from_ref(&transition);

            failpoint::fail_refresh(true);
            match path {
                Path::Api => assert_eq!(
                    submit(&f, &transition).await,
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR
                ),
                Path::Gossip => assert!(gossip(&f, &transition).await.is_err()),
                Path::Sync => assert!(crate::sync::import_transition_history_through(
                    &f.state, history, 2
                )
                .await
                .is_err()),
            }
            failpoint::fail_refresh(false);

            {
                let mut s = f.state.write().await;
                let (block, authority) = proposal(&f, &f.bootstrap);
                let error = s.pbft_engine.start_round(block, authority).unwrap_err();
                assert!(error.to_string().contains("fenced"), "{error:#}");
            }
            // The next attempt completes the switch, and the height is open
            // for the certified set.
            assert_eq!(
                submit(&f, &transition).await,
                axum::http::StatusCode::ACCEPTED
            );
            let mut s = f.state.write().await;
            assert_eq!(
                common::canonical_validator_set_hash(&s.validator_set),
                next_hash
            );
            let (block, authority) = proposal(&f, &next);
            s.pbft_engine.start_round(block, authority).unwrap();
        }
    }

    /// Two transitions are due and the second cannot be written. The first one
    /// is recorded, so the node has to follow it.
    #[tokio::test]
    async fn a_failed_history_write_still_follows_the_transitions_before_it() {
        use crate::validator_set_history::failpoint;
        let f = fixture(HashMap::new());
        let next = enrolment(&f);
        let first = offline_transition(&f, &next);
        let (block, _) = proposal(&f, &next);
        f.state.read().await.chain.insert_block(&block).unwrap();
        open_journal(&f).await;

        let after = key_update_next_set(
            &next,
            &BTreeMap::from([("validator-3".to_owned(), enrol(pq(0x33)))]),
        );
        let mut second = common::AuthenticatedValidatorSetSnapshot {
            effective_from_height: 3,
            previous_block_hash: block.hash(),
            previous_validator_set_hash: common::canonical_validator_set_hash(&next),
            validators: after.clone(),
            validator_set_hash: common::canonical_validator_set_hash(&after),
            transition_signatures: Vec::new(),
            ..first.clone()
        };
        let message = common::validator_set_transition_message(&second);
        second.transition_signatures = (1..=3u8)
            .map(|signer| common::ValidatorSetTransitionSignature {
                validator_id: format!("validator-{signer}"),
                validator_pubkey: key(signer).public_key().to_hex(),
                signature: key(signer).sign(message.as_bytes()).to_hex(),
                pq_signature: None,
            })
            .collect();
        let history = [first, second];
        let running_set =
            || async { common::canonical_validator_set_hash(&f.state.read().await.validator_set) };

        failpoint::fail_record_at(Some(3));
        let result = crate::sync::import_transition_history_through(&f.state, &history, 3).await;
        failpoint::fail_record_at(None);
        assert!(result.is_err());
        assert_eq!(
            running_set().await,
            common::canonical_validator_set_hash(&next)
        );

        assert_eq!(
            crate::sync::import_transition_history_through(&f.state, &history, 3)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            running_set().await,
            common::canonical_validator_set_hash(&after)
        );
    }

    #[tokio::test]
    async fn a_commit_under_the_new_set_does_not_block_its_transition() {
        let f = fixture(HashMap::new());
        let next = enrolment(&f);
        sign_commit_at_height_two(&f, proposal(&f, &next)).await;
        assert_eq!(
            submit(&f, &offline_transition(&f, &next)).await,
            axum::http::StatusCode::ACCEPTED
        );
        assert_eq!(
            set_hash_at_height_two(&f).await,
            common::canonical_validator_set_hash(&next)
        );
    }

    #[tokio::test]
    async fn sync_records_no_transition_that_contradicts_a_committed_block() {
        // Block 2 was committed under the current set. Recording the
        // transition would leave it without the set that verifies it.
        let f = fixture(HashMap::new());
        let next = enrolment(&f);
        let transition = offline_transition(&f, &next);
        let (block, _) = proposal(&f, &f.bootstrap);
        f.state.read().await.chain.insert_block(&block).unwrap();
        assert_eq!(
            crate::sync::import_transition_history_through(&f.state, &[transition], 3)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            set_hash_at_height_two(&f).await,
            common::canonical_validator_set_hash(&f.bootstrap)
        );

        // With block 2 committed under the new set, the same call restores a
        // missing history.
        let f = fixture(HashMap::new());
        let transition = offline_transition(&f, &next);
        let (block, _) = proposal(&f, &next);
        f.state.read().await.chain.insert_block(&block).unwrap();
        assert_eq!(
            crate::sync::import_transition_history_through(&f.state, &[transition], 3)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            set_hash_at_height_two(&f).await,
            common::canonical_validator_set_hash(&next)
        );
    }

    #[tokio::test]
    async fn a_transition_fence_survives_a_restart() {
        let f = fixture(HashMap::new());
        let dir = tempfile::tempdir().unwrap();
        let (approved, other) = ("ab".repeat(32), "cd".repeat(32));
        let store = AttestationStore::for_chain_in_dir(None, Some(dir.path().to_path_buf()));
        assert_eq!(
            fence_before_transition_approval(&f.state, &store, 2, &f.tip_hash, &approved, None)
                .await
                .unwrap(),
            TransitionSigning::Fenced
        );
        // Only the anchor tip can sign for the next height.
        assert!(matches!(
            fence_before_transition_approval(&f.state, &store, 3, &f.tip_hash, &approved, None)
                .await
                .unwrap(),
            TransitionSigning::Wait(_)
        ));

        // A restarted node has a fresh PBFT engine and reloads the store.
        f.state.write().await.pbft_engine = crate::state::PbftEngine::new();
        let reloaded = AttestationStore::for_chain_in_dir(None, Some(dir.path().to_path_buf()));
        assert_eq!(
            super::super::restore_transition_fences(&f.state, &reloaded)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            f.state.read().await.pbft_engine.transition_fence(2),
            Some(approved.as_str())
        );
        assert!(matches!(
            fence_before_transition_approval(&f.state, &reloaded, 2, &f.tip_hash, &other, None)
                .await
                .unwrap(),
            TransitionSigning::Wait(_)
        ));
        let (block, authority) = proposal(&f, &f.bootstrap);
        assert!(f
            .state
            .write()
            .await
            .pbft_engine
            .start_round(block, authority)
            .is_err());
    }
}
