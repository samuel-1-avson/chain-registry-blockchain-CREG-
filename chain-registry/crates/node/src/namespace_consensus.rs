//! Deterministic CR-07 namespace-ownership state transitions.
//!
//! Upstream npm/PyPI traffic is deliberately absent from this module. Adapter
//! workers verify it before forming a certificate; proposal, sync, insertion,
//! reorg, and rebuild paths verify only chain-pinned data and signatures.

use anyhow::{Context, Result};
use common::publisher_signature::{
    check_publisher_signature_policy, verify_publisher_signature, PublisherSignature,
    PublisherSignaturePolicy,
};
use common::{
    CertifiedNamespaceAuthority, NamespaceAuthorityPolicySpec, NamespaceAuthorityPurpose,
    NamespaceLifecycleAction, PublisherAuthorizationV1, Transaction,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::chain_store::ChainStore;

#[derive(Debug, Clone, Default)]
pub struct NamespaceConsensusConfig {
    pub chain_id: String,
    pub genesis_hash: String,
    pub staking_contract: String,
    pub activation_height: Option<u64>,
    pub authority_policies: Vec<NamespaceAuthorityPolicySpec>,
    pub policy_source_verified: bool,
    pub validator_set_bootstrap: Option<common::ValidatorSet>,
    /// `hybrid_signature_activation_height` from the signed spec.
    pub vote_v4_activation_height: Option<u64>,
    /// ADR-017 §10.11 `publisher_ed25519_sunset_height` from the signed spec.
    pub publisher_ed25519_sunset_height: Option<u64>,
}

impl NamespaceConsensusConfig {
    pub fn from_node_config(config: &crate::config::NodeConfig) -> Self {
        Self {
            chain_id: config.chain_id.clone(),
            genesis_hash: config.network_genesis_hash.clone(),
            staking_contract: common::canonical_publisher_address(&config.staking_addr),
            activation_height: config.namespace_authority_activation_height,
            authority_policies: config.namespace_authority_policies.clone(),
            policy_source_verified: config.namespace_authority_policy_source_verified,
            validator_set_bootstrap: Some(config.validator_set.clone()),
            vote_v4_activation_height: config.vote_v4_activation_height,
            publisher_ed25519_sunset_height: config.publisher_ed25519_sunset_height,
        }
    }

    pub fn vote_v4_active_at(&self, height: u64) -> bool {
        self.vote_v4_activation_height
            .is_some_and(|activation| height >= activation)
    }

    /// ADR-017 §10.11: which publisher, controller and revocation signatures
    /// a block at `height` accepts.
    pub fn publisher_signature_policy_at(&self, height: u64) -> PublisherSignaturePolicy {
        PublisherSignaturePolicy::at(
            self.vote_v4_activation_height,
            self.publisher_ed25519_sunset_height,
            height,
        )
    }

    pub fn is_active_at(&self, height: u64) -> bool {
        self.activation_height
            .is_some_and(|activation| height >= activation)
    }

    pub fn validate(&self) -> Result<()> {
        if self.activation_height.is_none() {
            return Ok(());
        }
        if !common::is_canonical_single_line(&self.chain_id)
            || self.genesis_hash.len() != 64
            || self.genesis_hash != self.genesis_hash.to_ascii_lowercase()
            || !self
                .genesis_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.staking_contract.len() != 42
            || self.authority_policies.is_empty()
            || !self.policy_source_verified
        {
            anyhow::bail!("authoritative namespace consensus configuration is incomplete");
        }
        for policy in &self.authority_policies {
            if !common::is_canonical_single_line(&policy.adapter_id)
                || !common::is_canonical_single_line(&policy.adapter_version)
                || !is_lower_sha256(&policy.verifier_sha256)
                || !is_lower_sha256(&policy.policy_sha256)
                || !is_lower_sha256(&policy.trust_root_sha256)
            {
                anyhow::bail!("namespace authority policy pin is not canonical");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NamespaceControllerState {
    pub schema_version: u16,
    pub namespace: String,
    pub root_ed25519_pubkey: String,
    #[serde(default)]
    pub root_evm_address: String,
    pub authoritative: bool,
    pub sequence: u64,
    pub last_lifecycle_nonce: u64,
    #[serde(default)]
    pub previous_event_hash: String,
    #[serde(default)]
    pub authority_certificate_digest: String,
    pub updated_at_height: u64,
    /// ADR-017 §10.11: the ML-DSA-44 key bound to `root_ed25519_pubkey`.
    /// Set by the controller's first accepted hybrid signature (or the key
    /// its authority certificate names); once set, the controller must sign
    /// hybrid with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_pq_pubkey: Option<String>,
}

impl NamespaceControllerState {
    pub fn legacy(namespace: &str, controller: &str) -> Self {
        Self {
            schema_version: 1,
            namespace: namespace.to_string(),
            root_ed25519_pubkey: controller.trim().to_ascii_lowercase(),
            root_evm_address: String::new(),
            authoritative: false,
            sequence: 0,
            last_lifecycle_nonce: 0,
            previous_event_hash: String::new(),
            authority_certificate_digest: String::new(),
            updated_at_height: 0,
            root_pq_pubkey: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NamespaceDelegationState {
    pub schema_version: u16,
    pub namespace: String,
    pub root_ed25519_pubkey: String,
    pub delegate_ed25519_pubkey: String,
    pub delegate_evm_address: String,
    pub scopes: Vec<String>,
    pub expires_at: i64,
    pub lifecycle_event_hash: String,
    pub updated_at_height: u64,
    /// ADR-017 §10.11: the ML-DSA-44 key bound to the delegate, from the
    /// delegation event or the delegate's first accepted hybrid publish.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate_pq_pubkey: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NamespaceBlockEffects {
    pub controllers: BTreeMap<String, NamespaceControllerState>,
    pub delegations: BTreeMap<String, NamespaceDelegationState>,
    pub publisher_nonce_keys: BTreeSet<String>,
    pub lifecycle_nonce_keys: BTreeSet<String>,
    /// ADR-019 package-status transitions and `status_root` (part 2).
    pub status: crate::package_status::StatusBlockEffects,
}

pub fn publisher_authorization_nonce_key(address: &str, nonce: &str) -> String {
    format!(
        "{}\0{}",
        common::canonical_publisher_address(address),
        nonce.trim()
    )
}

pub fn lifecycle_nonce_key(namespace: &str, current_controller: &str, nonce: u64) -> String {
    format!(
        "{}\0{}\0{:020}",
        namespace,
        current_controller.trim().to_ascii_lowercase(),
        nonce
    )
}

pub fn delegation_key(namespace: &str, delegate: &str) -> String {
    format!("{}\0{}", namespace, delegate.trim().to_ascii_lowercase())
}

/// ADR-019 Increment 2 wire data (`status_root`, committee QCs, quarantine
/// transactions) is invalid before `hybrid_signature_activation_height`.
/// From activation on it is validated by [`crate::package_status`].
pub fn reject_pre_activation_vote_v4_data(
    block: &common::Block,
    config: &NamespaceConsensusConfig,
) -> Result<()> {
    if config.vote_v4_active_at(block.header.height) {
        return Ok(());
    }
    const REASON: &str = "is invalid before hybrid_signature_activation_height";
    if block.header.status_root.is_some() {
        anyhow::bail!("block status_root {REASON}");
    }
    if let Some(index) = block
        .transactions
        .iter()
        .position(Transaction::requires_vote_v4_activation)
    {
        anyhow::bail!("transaction {index} carries vote-v4-only data that {REASON}");
    }
    Ok(())
}

/// Validate every CR-07 and package-status transition in a block, including
/// the header's `status_root`, before any canonical or derived RocksDB write
/// is staged. Returned effects are the only derived state that insertion
/// should persist.
pub fn validate_block(
    chain: &ChainStore,
    block: &common::Block,
    config: &NamespaceConsensusConfig,
) -> Result<NamespaceBlockEffects> {
    let effects = validate_block_body(chain, block, config)?;
    effects.status.check_header(block)?;
    Ok(effects)
}

/// [`validate_block`] without the header's `status_root` check. Block
/// producers seal a block with the commitment from
/// `effects.status.status_root`.
pub fn validate_block_body(
    chain: &ChainStore,
    block: &common::Block,
    config: &NamespaceConsensusConfig,
) -> Result<NamespaceBlockEffects> {
    validate_block_inner(chain, block, config, true)
}

/// Every transition check of [`validate_block_body`], without computing the
/// status root: for transaction selection and API preflights, which run once
/// per candidate transaction.
pub fn validate_block_transitions(
    chain: &ChainStore,
    block: &common::Block,
    config: &NamespaceConsensusConfig,
) -> Result<NamespaceBlockEffects> {
    validate_block_inner(chain, block, config, false)
}

fn validate_block_inner(
    chain: &ChainStore,
    block: &common::Block,
    config: &NamespaceConsensusConfig,
    compute_status_root: bool,
) -> Result<NamespaceBlockEffects> {
    config.validate()?;
    reject_pre_activation_vote_v4_data(block, config)?;
    let active = config.is_active_at(block.header.height);
    if active && block.header.timestamp.timestamp_subsec_nanos() != 0 {
        anyhow::bail!("post-activation block timestamp must use whole seconds");
    }
    let reference_time = block.header.timestamp.timestamp();
    let mut effects = NamespaceBlockEffects::default();
    let mut loaded_controllers = BTreeMap::<String, Option<NamespaceControllerState>>::new();
    let mut in_block_published = HashMap::<String, String>::new();
    let mut publisher_nonces = HashSet::new();
    let mut lifecycle_nonces = HashSet::new();
    let mut revocations = BTreeMap::new();
    // Signature checks are pure, so they run ahead of the stateful walk in
    // parallel; each result is consumed only when its transaction is reached.
    // This applies pre- and post-activation alike: the walk verifies publisher
    // signatures in both modes, and only the certificate requirements differ.
    let mut preverified_signatures = preverify_authorized_signatures(block, config);

    for (index, transaction) in block.transactions.iter().enumerate() {
        let outcome = match transaction {
            Transaction::Publish(record) if active => {
                let _ = record;
                Err(anyhow::anyhow!(
                    "legacy publish transaction after activation"
                ))
            }
            Transaction::Publish(record) => {
                in_block_published.insert(record.id.canonical(), record.publisher_pubkey.clone());
                Ok(())
            }
            Transaction::NamespaceLifecycle(_) if active => Err(anyhow::anyhow!(
                "legacy namespace lifecycle transaction after activation"
            )),
            Transaction::RotatePublisherKey { .. } if active => Err(anyhow::anyhow!(
                "legacy publisher-key rotation transaction after activation"
            )),
            Transaction::Revoke { .. } if active => Err(anyhow::anyhow!(
                "legacy revocation transaction after activation"
            )),
            Transaction::PublishAuthorizedV1 {
                record,
                authorization,
                ..
            } => {
                let result = validate_authorized_publish(
                    chain,
                    block,
                    config,
                    record,
                    authorization,
                    reference_time,
                    &mut loaded_controllers,
                    &mut publisher_nonces,
                    &mut effects,
                    preverified_signatures
                        .get_mut(index)
                        .and_then(|slot| slot.take()),
                );
                if result.is_ok() {
                    in_block_published
                        .insert(record.id.canonical(), record.publisher_pubkey.clone());
                }
                result
            }
            Transaction::NamespaceLifecycleV2(event) => validate_lifecycle_v2(
                chain,
                block,
                config,
                transaction,
                event,
                reference_time,
                &mut loaded_controllers,
                &mut lifecycle_nonces,
                &mut effects,
            ),
            Transaction::RevokeV2 {
                request,
                quorum_certificate,
                ..
            } => validate_revoke_v2(
                chain,
                block,
                config,
                active,
                request,
                quorum_certificate.is_some(),
                &in_block_published,
                &loaded_controllers,
                &effects,
            )
            .map(|authority| {
                revocations.insert(index, authority);
            }),
            _ => Ok(()),
        };
        outcome.with_context(|| format!("invalid CR-07 transaction at block index {}", index))?;
    }
    effects.status = crate::package_status::apply_block(
        chain,
        block,
        config,
        &revocations,
        compute_status_root,
    )?;
    Ok(effects)
}

/// Authenticate a `RevokeV2` signer. Owners and namespace controllers
/// self-revoke. Before hybrid activation any active validator may revoke;
/// from activation on a validator needs a committee certificate, which
/// [`crate::package_status`] verifies (`ECA-02`, `ECO-INV-04`).
#[allow(clippy::too_many_arguments)]
fn validate_revoke_v2(
    chain: &ChainStore,
    block: &common::Block,
    config: &NamespaceConsensusConfig,
    active: bool,
    request: &common::SignedRevocationRequest,
    has_quorum_certificate: bool,
    in_block_published: &HashMap<String, String>,
    loaded_controllers: &BTreeMap<String, Option<NamespaceControllerState>>,
    effects: &NamespaceBlockEffects,
) -> Result<crate::package_status::RevocationAuthority> {
    use crate::package_status::RevocationAuthority;
    // ADR-017 §10.11: the height policy, and the ML-DSA-44 key chain state
    // binds to the revoker whichever authority it revokes under.
    let bound = revoker_bound_pq_key(chain, request, loaded_controllers, effects)?;
    request.verify_signature_with_policy(
        config.publisher_signature_policy_at(block.header.height),
        bound.as_deref(),
    )?;
    if active && request.signature_version != 1 {
        anyhow::bail!("legacy revocation signature version is retired after activation");
    }
    if request.signature_version == 1 {
        if !config.chain_id.is_empty() && request.chain_id != config.chain_id {
            anyhow::bail!("revocation targets another chain_id");
        }
        if !config.genesis_hash.is_empty() && request.genesis_hash != config.genesis_hash {
            anyhow::bail!("revocation targets another genesis_hash");
        }
    }

    if let Some(owner_pubkey) = in_block_published.get(&request.package_canonical) {
        if owner_pubkey.eq_ignore_ascii_case(&request.revoker_pubkey) {
            return Ok(RevocationAuthority::Owner);
        }
    } else if let Some(record) = chain.get_package(&request.package_canonical)? {
        if record
            .publisher_pubkey
            .eq_ignore_ascii_case(&request.revoker_pubkey)
        {
            return Ok(RevocationAuthority::Owner);
        }
    }

    if let Some((prefix, version)) = request.package_canonical.rsplit_once('@') {
        let legacy_ns = format!("{prefix}@");
        let auth_ns = prefix
            .split_once(':')
            .and_then(|(eco, name)| {
                let pkg = common::PackageId::new(eco, name, version);
                common::authoritative_package_namespace(&pkg).ok()
            })
            .unwrap_or_else(|| legacy_ns.clone());
        for ns in [&auth_ns, &legacy_ns] {
            if let Some(state) = effects.controllers.get(ns.as_str()) {
                if state
                    .root_ed25519_pubkey
                    .eq_ignore_ascii_case(&request.revoker_pubkey)
                {
                    return Ok(RevocationAuthority::Controller);
                }
            } else if let Some(Some(state)) = loaded_controllers.get(ns.as_str()) {
                if state
                    .root_ed25519_pubkey
                    .eq_ignore_ascii_case(&request.revoker_pubkey)
                {
                    return Ok(RevocationAuthority::Controller);
                }
            } else if let Some(state) = chain.namespace_controller_state(ns)? {
                if state
                    .root_ed25519_pubkey
                    .eq_ignore_ascii_case(&request.revoker_pubkey)
                {
                    return Ok(RevocationAuthority::Controller);
                }
            }
        }
        if let Some(legacy_owner) = chain.publisher_for_prefix(&legacy_ns) {
            if legacy_owner.eq_ignore_ascii_case(&request.revoker_pubkey) {
                return Ok(RevocationAuthority::Controller);
            }
        }
    }

    // ADR-019 §3.2: the "any active validator" branch ends at hybrid
    // activation for committed versions; after it a validator-signed
    // revocation of one must carry a committee certificate. Rejecting a
    // never-published submission changes no state and stays uncertified.
    if config.vote_v4_active_at(block.header.height)
        && !has_quorum_certificate
        && (in_block_published.contains_key(&request.package_canonical)
            || chain.get_package(&request.package_canonical)?.is_some())
    {
        anyhow::bail!(
            "revocation signer is not the owner or a controller, and carries no committee quorum certificate"
        );
    }
    if let Some(bootstrap) = config.validator_set_bootstrap.as_ref() {
        let authority = crate::validator_set_history::verification_set_at(
            chain.data_dir(),
            block.header.height,
            bootstrap,
        )
        .map_err(anyhow::Error::msg)?;
        if authority.validators.iter().any(|v| {
            common::validator_status_is_active(&v.status)
                && v.pubkey.eq_ignore_ascii_case(&request.revoker_pubkey)
        }) {
            return Ok(RevocationAuthority::Validator);
        }
    }

    anyhow::bail!("revocation signer is not an authorized owner, controller, or active validator")
}

/// The namespaces a package's revocation is authorized through: its
/// authoritative namespace and, when different, its legacy prefix.
fn revocation_namespaces(package_canonical: &str) -> Vec<String> {
    let Some((prefix, version)) = package_canonical.rsplit_once('@') else {
        return Vec::new();
    };
    let legacy = format!("{prefix}@");
    let authoritative = prefix
        .split_once(':')
        .and_then(|(ecosystem, name)| {
            common::authoritative_package_namespace(&common::PackageId::new(
                ecosystem, name, version,
            ))
            .ok()
        })
        .unwrap_or_else(|| legacy.clone());
    if authoritative == legacy {
        vec![legacy]
    } else {
        vec![authoritative, legacy]
    }
}

/// The ML-DSA-44 key chain state binds to a revoker: as the controller or
/// a delegate of the package's namespace (ADR-017 §10.11).
fn revoker_bound_pq_key(
    chain: &ChainStore,
    request: &common::SignedRevocationRequest,
    loaded_controllers: &BTreeMap<String, Option<NamespaceControllerState>>,
    effects: &NamespaceBlockEffects,
) -> Result<Option<String>> {
    for namespace in revocation_namespaces(&request.package_canonical) {
        let controller = match effects.controllers.get(&namespace) {
            Some(state) => Some(state.clone()),
            None => match loaded_controllers.get(&namespace) {
                Some(state) => state.clone(),
                None => chain.namespace_controller_state(&namespace)?,
            },
        };
        if let Some(pq) = controller
            .filter(|state| {
                state
                    .root_ed25519_pubkey
                    .eq_ignore_ascii_case(&request.revoker_pubkey)
            })
            .and_then(|state| state.root_pq_pubkey)
        {
            return Ok(Some(pq));
        }
        let key = delegation_key(&namespace, &request.revoker_pubkey);
        let delegation = match effects.delegations.get(&key) {
            Some(delegation) => Some(delegation.clone()),
            None => chain.namespace_delegation(&key)?,
        };
        if let Some(pq) = delegation.and_then(|delegation| delegation.delegate_pq_pubkey) {
            return Ok(Some(pq));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn validate_authorized_publish(
    chain: &ChainStore,
    block: &common::Block,
    config: &NamespaceConsensusConfig,
    record: &common::ChainRecord,
    authorization: &PublisherAuthorizationV1,
    reference_time: i64,
    controllers: &mut BTreeMap<String, Option<NamespaceControllerState>>,
    block_nonces: &mut HashSet<String>,
    effects: &mut NamespaceBlockEffects,
    preverified_signatures: Option<anyhow::Result<()>>,
) -> Result<()> {
    authorization
        .validate_record_binding(record)
        .map_err(|error| anyhow::anyhow!(error))?;
    if authorization.chain_id != config.chain_id
        || authorization.genesis_hash != config.genesis_hash
        || authorization.staking_contract != config.staking_contract
    {
        anyhow::bail!("publisher authorization targets another network");
    }
    if authorization.issued_at > reference_time || reference_time >= authorization.expires_at as i64
    {
        anyhow::bail!("publisher authorization is not live at block time");
    }
    let policy = config.publisher_signature_policy_at(block.header.height);
    match preverified_signatures {
        Some(result) => result?,
        None => verify_publisher_signatures(record, authorization, policy)?,
    }
    // The key the primary signer named; its signature verified hybrid with
    // it. Chain state binding is checked against it below.
    let primary_pq_pubkey = authorization.primary_pq_pubkey();

    let nonce_key =
        publisher_authorization_nonce_key(&authorization.publisher_address, &authorization.nonce);
    if !block_nonces.insert(nonce_key.clone())
        || chain.is_publisher_authorization_nonce_applied(&nonce_key)?
    {
        anyhow::bail!("publisher authorization nonce has already been applied");
    }

    let namespace = common::authoritative_package_namespace(&record.id)
        .map_err(|error| anyhow::anyhow!(error))?;
    let current = controller_for(chain, controllers, &namespace)?;
    match current {
        None => {
            // Before CR-07 activation, a publisher may establish a namespace
            // without upstream authority. Keep the signed v4 authorization in
            // the block and mark that controller as non-authoritative. After
            // activation, a first claim needs the quorum certificate.
            let certificate_digest = if config.is_active_at(block.header.height) {
                let certificate =
                    authorization
                        .authority_certificate
                        .as_ref()
                        .ok_or_else(|| {
                            anyhow::anyhow!("first namespace claim lacks authority certificate")
                        })?;
                validate_authority_certificate(
                    chain,
                    block.header.height,
                    config,
                    certificate,
                    NamespaceAuthorityPurpose::Claim,
                    reference_time,
                )?;
                certificate.digest()
            } else {
                if authorization.authority_certificate.is_some() {
                    anyhow::bail!("pre-activation claim must not assert upstream authority");
                }
                String::new()
            };
            let state = NamespaceControllerState {
                schema_version: 1,
                namespace: namespace.clone(),
                root_ed25519_pubkey: authorization.publisher_ed25519_pubkey.clone(),
                root_evm_address: authorization.publisher_address.clone(),
                authoritative: config.is_active_at(block.header.height),
                sequence: 0,
                last_lifecycle_nonce: 0,
                previous_event_hash: String::new(),
                authority_certificate_digest: certificate_digest,
                updated_at_height: block.header.height,
                root_pq_pubkey: primary_pq_pubkey.map(str::to_owned),
            };
            controllers.insert(namespace.clone(), Some(state.clone()));
            effects.controllers.insert(namespace, state);
        }
        Some(mut state) if state.root_ed25519_pubkey == authorization.publisher_ed25519_pubkey => {
            if config.is_active_at(block.header.height) && !state.authoritative {
                anyhow::bail!("pre-activation controller needs certified authority migration");
            }
            if authorization.authority_certificate.is_some() {
                anyhow::bail!("established controller publish must not replay a claim certificate");
            }
            check_publisher_signature_policy(
                policy,
                primary_pq_pubkey,
                state.root_pq_pubkey.as_deref(),
            )
            .context("namespace controller signature")?;
            // A controller's first accepted hybrid signature binds its key.
            if state.root_pq_pubkey.is_none() {
                if let Some(pq) = primary_pq_pubkey {
                    state.root_pq_pubkey = Some(pq.to_owned());
                    state.updated_at_height = block.header.height;
                    controllers.insert(namespace.clone(), Some(state.clone()));
                    effects.controllers.insert(namespace.clone(), state);
                }
            }
        }
        Some(state) => {
            if authorization.authority_certificate.is_some() {
                anyhow::bail!("delegated publish must not carry a first-claim certificate");
            }
            let key = delegation_key(&namespace, &authorization.publisher_ed25519_pubkey);
            let delegation = effects
                .delegations
                .get(&key)
                .cloned()
                .or(chain.namespace_delegation(&key)?);
            let Some(mut delegation) = delegation else {
                anyhow::bail!("publisher is not the namespace controller or an active delegate");
            };
            if delegation.root_ed25519_pubkey != state.root_ed25519_pubkey
                || delegation.delegate_evm_address != authorization.publisher_address
                || !delegation.scopes.iter().any(|scope| scope == "publish")
                || reference_time >= delegation.expires_at
            {
                anyhow::bail!(
                    "namespace delegation is expired or no longer rooted in the controller"
                );
            }
            check_publisher_signature_policy(
                policy,
                primary_pq_pubkey,
                delegation.delegate_pq_pubkey.as_deref(),
            )
            .context("namespace delegate signature")?;
            // A delegate's first accepted hybrid signature binds its key.
            if delegation.delegate_pq_pubkey.is_none() {
                if let Some(pq) = primary_pq_pubkey {
                    delegation.delegate_pq_pubkey = Some(pq.to_owned());
                    delegation.updated_at_height = block.header.height;
                    effects.delegations.insert(key, delegation);
                }
            }
        }
    }
    effects.publisher_nonce_keys.insert(nonce_key);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_lifecycle_v2(
    chain: &ChainStore,
    block: &common::Block,
    config: &NamespaceConsensusConfig,
    transaction: &Transaction,
    event: &common::NamespaceLifecycleEventV2,
    reference_time: i64,
    controllers: &mut BTreeMap<String, Option<NamespaceControllerState>>,
    block_nonces: &mut HashSet<String>,
    effects: &mut NamespaceBlockEffects,
) -> Result<()> {
    event
        .validate_structure()
        .map_err(|error| anyhow::anyhow!(error))?;
    if event.chain_id != config.chain_id || event.genesis_hash != config.genesis_hash {
        anyhow::bail!("namespace lifecycle event targets another network");
    }
    if !event.is_valid_at(reference_time) {
        anyhow::bail!("namespace lifecycle event is not live at block time");
    }
    let Some(mut state) = controller_for(chain, controllers, &event.namespace)? else {
        anyhow::bail!("namespace lifecycle event targets an unclaimed namespace");
    };
    if state.root_ed25519_pubkey != event.current_controller_ed25519_pubkey
        || state.root_evm_address != event.current_controller_evm_address
    {
        anyhow::bail!("namespace lifecycle current controller conflicts with chain state");
    }
    // ADR-017 §10.11: the height policy, and the current controller's bound
    // ML-DSA-44 key (recovery replaces it without its signature).
    let current_bound = if matches!(event.action, NamespaceLifecycleAction::Recover) {
        None
    } else {
        state.root_pq_pubkey.as_deref()
    };
    event
        .verify_controller_signatures_with_policy(
            config.publisher_signature_policy_at(block.header.height),
            current_bound,
        )
        .map_err(|error| anyhow::anyhow!(error))?;
    if event.nonce <= state.last_lifecycle_nonce {
        anyhow::bail!("namespace lifecycle nonce is stale");
    }
    let nonce_key = lifecycle_nonce_key(
        &event.namespace,
        &event.current_controller_ed25519_pubkey,
        event.nonce,
    );
    if !block_nonces.insert(nonce_key.clone())
        || chain.is_namespace_lifecycle_nonce_applied(&nonce_key)?
    {
        anyhow::bail!("namespace lifecycle nonce has already been applied");
    }

    let event_hash = common::transaction_hash(transaction);
    state.sequence = state.sequence.saturating_add(1);
    state.last_lifecycle_nonce = event.nonce;
    state.previous_event_hash = event_hash.clone();
    state.updated_at_height = block.header.height;
    match event.action {
        NamespaceLifecycleAction::Delegate => {
            let delegation = NamespaceDelegationState {
                schema_version: 1,
                namespace: event.namespace.clone(),
                root_ed25519_pubkey: state.root_ed25519_pubkey.clone(),
                delegate_ed25519_pubkey: event.next_controller_ed25519_pubkey.clone(),
                delegate_evm_address: event.next_controller_evm_address.clone(),
                scopes: event.delegation_scopes.clone(),
                expires_at: event
                    .delegation_expires_at
                    .expect("validated delegation expiry"),
                lifecycle_event_hash: event_hash,
                updated_at_height: block.header.height,
                delegate_pq_pubkey: event.next_controller_pq_pubkey.clone(),
            };
            effects.delegations.insert(
                delegation_key(&event.namespace, &event.next_controller_ed25519_pubkey),
                delegation,
            );
        }
        NamespaceLifecycleAction::Transfer => {
            state.root_ed25519_pubkey = event.next_controller_ed25519_pubkey.clone();
            state.root_evm_address = event.next_controller_evm_address.clone();
            state.root_pq_pubkey = event.next_controller_pq_pubkey.clone();
        }
        NamespaceLifecycleAction::Recover => {
            let certificate = event
                .authority_certificate
                .as_ref()
                .expect("validated recovery certificate");
            validate_authority_certificate(
                chain,
                block.header.height,
                config,
                certificate,
                NamespaceAuthorityPurpose::Recover,
                reference_time,
            )?;
            state.root_ed25519_pubkey = event.next_controller_ed25519_pubkey.clone();
            state.root_evm_address = event.next_controller_evm_address.clone();
            state.root_pq_pubkey = event.next_controller_pq_pubkey.clone();
            state.authoritative = true;
            state.authority_certificate_digest = certificate.digest();
        }
    }
    controllers.insert(event.namespace.clone(), Some(state.clone()));
    effects.controllers.insert(event.namespace.clone(), state);
    effects.lifecycle_nonce_keys.insert(nonce_key);
    Ok(())
}

fn controller_for(
    chain: &ChainStore,
    overlay: &mut BTreeMap<String, Option<NamespaceControllerState>>,
    namespace: &str,
) -> Result<Option<NamespaceControllerState>> {
    if let Some(value) = overlay.get(namespace) {
        return Ok(value.clone());
    }
    let value = chain.namespace_controller_state(namespace)?;
    overlay.insert(namespace.to_string(), value.clone());
    Ok(value)
}

pub(crate) fn validate_authority_certificate(
    chain: &ChainStore,
    target_height: u64,
    config: &NamespaceConsensusConfig,
    certificate: &CertifiedNamespaceAuthority,
    purpose: NamespaceAuthorityPurpose,
    reference_time: i64,
) -> Result<()> {
    let statement = &certificate.statement;
    if statement.purpose != purpose
        || statement.chain_id != config.chain_id
        || statement.genesis_hash != config.genesis_hash
        || statement.issued_at > reference_time
        || reference_time < statement.authority_proof.issued_at.timestamp()
        || reference_time >= statement.expires_at
        || statement.anchor_height >= target_height
        || target_height.saturating_sub(statement.anchor_height)
            > common::MAX_NAMESPACE_AUTHORITY_ANCHOR_LAG_BLOCKS
    {
        anyhow::bail!("namespace authority certificate context is invalid");
    }
    let policy_allowed = config.authority_policies.iter().any(|policy| {
        policy.authority == statement.authority_proof.authority
            && policy.adapter_id == statement.adapter_id
            && policy.adapter_version == statement.adapter_version
            && policy.verifier_sha256 == statement.verifier_sha256
            && policy.policy_sha256 == statement.policy_sha256
            && policy.trust_root_sha256 == statement.trust_root_sha256
    });
    if !policy_allowed {
        anyhow::bail!("namespace authority certificate uses an unpinned adapter policy");
    }
    let anchor = chain
        .get_block_by_height(statement.anchor_height)?
        .ok_or_else(|| anyhow::anyhow!("namespace authority certificate anchor is missing"))?;
    if anchor.hash() != statement.anchor_block_hash
        || anchor.header.validator_set_hash != statement.validator_set_hash
    {
        anyhow::bail!("namespace authority certificate anchor is not canonical");
    }
    // ADR-017: the anchor height decides the certificate's signature scheme.
    certificate
        .validate_quorum_against_hash(
            &anchor.header.validator_set_hash,
            config.vote_v4_activation_height,
        )
        .map_err(|error| anyhow::anyhow!(error))?;
    Ok(())
}

/// Verify the keyset signatures (Ed25519 or hybrid, as `policy` allows) and
/// the EVM signature over the same bound message.
fn verify_publisher_signatures(
    record: &common::ChainRecord,
    authorization: &PublisherAuthorizationV1,
    policy: PublisherSignaturePolicy,
) -> Result<()> {
    let message = authorization.signing_message(&record.id, &record.content_hash);
    if authorization.publisher_pubkeys.is_empty() {
        verify_publisher_signature(
            policy,
            &PublisherSignature {
                ed25519_pubkey: &authorization.publisher_ed25519_pubkey,
                ed25519_signature: &authorization.publisher_ed25519_signature,
                pq_pubkey: None,
                pq_signature: None,
            },
            &message,
            None,
        )
        .context("publisher Ed25519 signature verification failed")?;
    } else {
        let (valid, primary_signed) = authorization.count_valid_signatures(&message, policy);
        if valid < authorization.threshold || !primary_signed {
            anyhow::bail!("publisher multisig threshold or controller signature is missing");
        }
    }
    let recovered = crate::package_admission::recover_evm_personal_signer(
        &message,
        &authorization.publisher_evm_signature,
    )?;
    if recovered != authorization.publisher_address {
        anyhow::bail!("publisher EVM signature does not match its retained address");
    }
    Ok(())
}

/// Verify every authorized publish's signatures before the sequential walk.
///
/// `verify_publisher_signatures` is pure, so the expensive part - the keyset
/// (Ed25519 or hybrid) and the EVM recovery - can run in parallel. Results are
/// stored by transaction index and consumed only when that transaction is
/// reached, so the first error, its type and its message match serial order.
fn preverify_authorized_signatures(
    block: &common::Block,
    config: &NamespaceConsensusConfig,
) -> Vec<Option<Result<()>>> {
    const MIN_PARALLEL: usize = 8;
    const MAX_WORKERS: usize = 16;

    let mut results: Vec<Option<Result<()>>> = block.transactions.iter().map(|_| None).collect();
    let targets: Vec<usize> = block
        .transactions
        .iter()
        .enumerate()
        .filter(|(_, transaction)| matches!(transaction, Transaction::PublishAuthorizedV1 { .. }))
        .map(|(index, _)| index)
        .collect();
    if targets.len() < MIN_PARALLEL {
        return results;
    }
    let workers = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .min(MAX_WORKERS)
        .min(targets.len());
    if workers <= 1 {
        return results;
    }

    let policy = config.publisher_signature_policy_at(block.header.height);
    let per_worker = targets.len().div_ceil(workers);
    let mut verified = Vec::with_capacity(targets.len());
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in targets.chunks(per_worker) {
            handles.push(scope.spawn(move || {
                chunk
                    .iter()
                    .map(|&index| {
                        let Transaction::PublishAuthorizedV1 {
                            record,
                            authorization,
                            ..
                        } = &block.transactions[index]
                        else {
                            unreachable!("targets only holds authorized publishes")
                        };
                        (
                            index,
                            verify_publisher_signatures(record, authorization, policy),
                        )
                    })
                    .collect::<Vec<_>>()
            }));
        }
        for handle in handles {
            verified.extend(handle.join().expect("signature worker panicked"));
        }
    });
    for (index, outcome) in verified {
        results[index] = Some(outcome);
    }
    results
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value == value.to_ascii_lowercase()
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_revocation() -> Transaction {
        let committee = common::AnalysisCommittee::default();
        Transaction::RevokeV2 {
            request: common::SignedRevocationRequest {
                chain_id: "creg-testnet-1".into(),
                genesis_hash: "0".repeat(64),
                package_canonical: "npm/x@1.0.0".into(),
                reason: "r".into(),
                revoker_pubkey: "p".into(),
                signature: "s".into(),
                signature_version: 1,
                revoker_pq_pubkey: None,
                pq_signature: None,
            },
            evidence_hash: "e".into(),
            witness: None,
            quorum_certificate: Some(common::CommitteeQuorumCertificateV1::new(
                common::REVOKE_QC_DOMAIN,
                "npm/x@1.0.0",
                &"aa".repeat(32),
                &"bb".repeat(32),
                &committee,
                1,
            )),
        }
    }

    #[test]
    fn vote_v4_only_data_is_refused_before_activation() {
        let mut block = common::Block::genesis();
        block.header.height = 5;
        let pre = NamespaceConsensusConfig::default();
        assert!(reject_pre_activation_vote_v4_data(&block, &pre).is_ok());

        let mut with_root = block.clone();
        with_root.header.status_root = Some([1; 32]);
        let error = reject_pre_activation_vote_v4_data(&with_root, &pre).unwrap_err();
        assert!(error.to_string().contains("invalid before"), "{error}");

        let mut with_qc = block.clone();
        with_qc.transactions.push(v4_revocation());
        assert!(reject_pre_activation_vote_v4_data(&with_qc, &pre).is_err());

        // From activation on the data reaches `package_status`, which
        // verifies it (see `package_status_tests`).
        let post = NamespaceConsensusConfig {
            vote_v4_activation_height: Some(5),
            ..NamespaceConsensusConfig::default()
        };
        assert!(reject_pre_activation_vote_v4_data(&with_qc, &post).is_ok());
        assert!(reject_pre_activation_vote_v4_data(&with_root, &post).is_ok());
        let below = NamespaceConsensusConfig {
            vote_v4_activation_height: Some(6),
            ..NamespaceConsensusConfig::default()
        };
        assert!(reject_pre_activation_vote_v4_data(&with_qc, &below).is_err());
    }
    use chrono::DateTime;

    #[test]
    fn authority_certificate_cannot_be_consumed_before_its_proof_existed() {
        let proof_issued_at = 1_700_000_100;
        let genesis = common::Block::genesis();
        let certificate = CertifiedNamespaceAuthority {
            statement: common::NamespaceAuthorityStatement {
                schema_version: common::NAMESPACE_AUTHORITY_CERTIFICATE_SCHEMA_VERSION,
                chain_id: "creg-testnet-1".into(),
                genesis_hash: "1".repeat(64),
                purpose: NamespaceAuthorityPurpose::Claim,
                namespace: "npm:owned-package@".into(),
                current_controller_ed25519_pubkey: String::new(),
                current_controller_evm_address: String::new(),
                next_controller_ed25519_pubkey: "a".repeat(64),
                next_controller_evm_address: "0x1111111111111111111111111111111111111111".into(),
                next_controller_pq_pubkey: None,
                authority_nonce: 1,
                authority_intent_digest: "b".repeat(64),
                authority_proof: common::NamespaceAuthorityProof {
                    schema_version: common::NAMESPACE_AUTHORITY_PROOF_SCHEMA_VERSION,
                    authority: common::OwnershipAuthority::NpmTrustedPublisher,
                    namespace: "npm:owned-package@".into(),
                    issuer: "https://token.actions.githubusercontent.com".into(),
                    subject: "repo:creg/owned-package:ref:refs/tags/v1.0.0".into(),
                    audience: "npm:registry.npmjs.org".into(),
                    evidence_uri: format!("creg-evidence:sha256:{}", "c".repeat(64)),
                    registry_evidence_uri:
                        "https://registry.npmjs.org/-/npm/v1/attestations/owned-package@1.0.0"
                            .into(),
                    evidence_sha256: "c".repeat(64),
                    challenge_sha256: "b".repeat(64),
                    artifact_digest_algorithm: "sha512".into(),
                    artifact_digest: "d".repeat(128),
                    controller_evm_address: "0x1111111111111111111111111111111111111111".into(),
                    controller_ed25519_pubkey: "a".repeat(64),
                    issued_at: DateTime::from_timestamp(proof_issued_at, 0)
                        .expect("valid proof issuance"),
                    expires_at: DateTime::from_timestamp(1_700_000_900, 0)
                        .expect("valid proof expiry"),
                },
                adapter_id: "creg-npm-authority".into(),
                adapter_version: "1.0.0".into(),
                verifier_sha256: "e".repeat(64),
                policy_sha256: "f".repeat(64),
                trust_root_sha256: "0".repeat(64),
                anchor_height: 0,
                anchor_block_hash: genesis.hash(),
                validator_set_hash: genesis.header.validator_set_hash,
                issued_at: 1_700_000_000,
                expires_at: 1_700_000_800,
            },
            validators: common::ValidatorSet::default(),
            signatures: Vec::new(),
        };
        assert!(
            certificate.statement.validate_structure().is_ok(),
            "the adversarial statement must be structurally valid"
        );
        let config = NamespaceConsensusConfig {
            chain_id: certificate.statement.chain_id.clone(),
            genesis_hash: certificate.statement.genesis_hash.clone(),
            authority_policies: vec![NamespaceAuthorityPolicySpec {
                authority: common::OwnershipAuthority::NpmTrustedPublisher,
                adapter_id: certificate.statement.adapter_id.clone(),
                adapter_version: certificate.statement.adapter_version.clone(),
                verifier_sha256: certificate.statement.verifier_sha256.clone(),
                policy_sha256: certificate.statement.policy_sha256.clone(),
                trust_root_sha256: certificate.statement.trust_root_sha256.clone(),
            }],
            ..NamespaceConsensusConfig::default()
        };
        let directory = tempfile::tempdir().expect("temporary chain");
        let chain = ChainStore::open(directory.path()).expect("open chain");

        let error = validate_authority_certificate(
            &chain,
            1,
            &config,
            &certificate,
            NamespaceAuthorityPurpose::Claim,
            proof_issued_at - 1,
        )
        .expect_err("proof must already exist at the consuming block's timestamp");
        assert_eq!(
            error.to_string(),
            "namespace authority certificate context is invalid"
        );
    }

    #[test]
    fn revoke_v2_allows_owner_and_active_validator_and_rejects_forged_unauthorized_or_legacy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let chain = ChainStore::open(dir.path()).expect("open chain");
        let genesis = chain
            .get_block_by_height(0)
            .expect("get genesis")
            .expect("genesis");

        let owner_key = common::crypto::SigningKey::from_ed25519_seed(&[11u8; 32]);
        let owner_pubkey = owner_key.public_key().to_hex();
        let validator_key = common::crypto::SigningKey::from_ed25519_seed(&[22u8; 32]);
        let validator_pubkey = validator_key.public_key().to_hex();
        let outsider_key = common::crypto::SigningKey::from_ed25519_seed(&[33u8; 32]);
        let outsider_pubkey = outsider_key.public_key().to_hex();

        let pkg = common::PackageId::new("npm", "revoke-v2-pkg", "1.0.0");
        let record = common::ChainRecord {
            id: pkg.clone(),
            content_hash: "a".repeat(64),
            ipfs_cid: "bafytestrevokepkg".into(),
            publisher_pubkey: owner_pubkey.clone(),
            block_hash: String::new(),
            published_at: DateTime::from_timestamp(1_700_000_005, 0).expect("ts"),
            status: common::PackageStatus::Verified,
            ..Default::default()
        };
        let b1_txs = vec![Transaction::Publish(record)];
        let b1 = common::Block {
            header: common::BlockHeader {
                height: 1,
                prev_hash: genesis.hash(),
                merkle_root: common::merkle_root(&b1_txs),
                proposer_id: "validator-1".into(),
                timestamp: genesis.header.timestamp + chrono::Duration::seconds(10),
                validator_set_hash: genesis.header.validator_set_hash.clone(),
                vrf_output: None,
                vrf_proof: None,
                view_number: 0,
                view_change_certificate: Vec::new(),
                status_root: None,
            },
            transactions: b1_txs,
            pbft_signatures: Vec::new(),
        };
        chain.insert_block(&b1).expect("insert block 1");

        let config = NamespaceConsensusConfig {
            chain_id: "creg-testnet-1".into(),
            genesis_hash: genesis.hash(),
            staking_contract: "0x1111111111111111111111111111111111111111".into(),
            activation_height: Some(2),
            authority_policies: vec![NamespaceAuthorityPolicySpec {
                authority: common::OwnershipAuthority::NpmTrustedPublisher,
                adapter_id: "creg-npm-authority".into(),
                adapter_version: "1.0.0".into(),
                verifier_sha256: "e".repeat(64),
                policy_sha256: "f".repeat(64),
                trust_root_sha256: "0".repeat(64),
            }],
            policy_source_verified: true,
            validator_set_bootstrap: Some(common::ValidatorSet::new(vec![common::Validator {
                id: "validator-1".into(),
                pubkey: validator_pubkey.clone(),
                status: "active".into(),
                stake: 100,
                ..Default::default()
            }])),
            vote_v4_activation_height: None,
            publisher_ed25519_sunset_height: None,
        };

        let make_block2 = |tx: Transaction| -> common::Block {
            let txs = vec![tx];
            common::Block {
                header: common::BlockHeader {
                    height: 2,
                    prev_hash: b1.hash(),
                    merkle_root: common::merkle_root(&txs),
                    proposer_id: "validator-1".into(),
                    timestamp: genesis.header.timestamp + chrono::Duration::seconds(20),
                    validator_set_hash: genesis.header.validator_set_hash.clone(),
                    vrf_output: None,
                    vrf_proof: None,
                    view_number: 0,
                    view_change_certificate: Vec::new(),
                    status_root: None,
                },
                transactions: txs,
                pbft_signatures: Vec::new(),
            }
        };

        let sign_revoke = |key: &common::crypto::SigningKey, pubkey: &str, reason: &str| {
            let mut req = common::SignedRevocationRequest {
                chain_id: config.chain_id.clone(),
                genesis_hash: config.genesis_hash.clone(),
                package_canonical: pkg.canonical(),
                reason: reason.into(),
                revoker_pubkey: pubkey.to_string(),
                signature: String::new(),
                signature_version: 1,
                revoker_pq_pubkey: None,
                pq_signature: None,
            };
            req.signature = key.sign(req.signing_message().as_bytes()).to_hex();
            req
        };

        // 1. Package owner allowed
        let owner_req = sign_revoke(&owner_key, &owner_pubkey, "owner yanked release");
        validate_block(
            &chain,
            &make_block2(Transaction::RevokeV2 {
                request: owner_req.clone(),
                evidence_hash: "1".repeat(64),
                witness: None,
                quorum_certificate: None,
            }),
            &config,
        )
        .expect("package owner RevokeV2 should validate");

        // 2. Active validator allowed
        let val_req = sign_revoke(&validator_key, &validator_pubkey, "quorum malware finding");
        validate_block(
            &chain,
            &make_block2(Transaction::RevokeV2 {
                request: val_req,
                evidence_hash: "2".repeat(64),
                witness: None,
                quorum_certificate: None,
            }),
            &config,
        )
        .expect("active validator RevokeV2 should validate");

        // 3. Forged / tampered reason rejected
        let mut forged_req = owner_req;
        forged_req.reason = "tampered reason".into();
        assert!(validate_block(
            &chain,
            &make_block2(Transaction::RevokeV2 {
                request: forged_req,
                evidence_hash: "3".repeat(64),
                witness: None,
                quorum_certificate: None,
            }),
            &config,
        )
        .is_err());

        // 4. Unauthorized signer rejected
        let outsider_req = sign_revoke(&outsider_key, &outsider_pubkey, "unauthorized");
        assert!(validate_block(
            &chain,
            &make_block2(Transaction::RevokeV2 {
                request: outsider_req,
                evidence_hash: "4".repeat(64),
                witness: None,
                quorum_certificate: None,
            }),
            &config,
        )
        .is_err());

        // 5. Legacy Transaction::Revoke rejected post-activation
        let legacy_err = validate_block(
            &chain,
            &make_block2(Transaction::Revoke {
                package_canonical: pkg.canonical(),
                reason: "legacy".into(),
                revoked_by: "validator-1".into(),
                evidence_hash: "5".repeat(64),
            }),
            &config,
        )
        .expect_err("legacy Revoke must be rejected post-activation");
        assert!(
            format!("{legacy_err:#}").contains("legacy revocation transaction after activation")
        );
    }

    /// ADR-017 §10.11: RevokeV2 signatures follow the height policy, and a
    /// revoker that chain state binds to an ML-DSA-44 key must sign hybrid
    /// with that key.
    #[test]
    fn revoke_v2_signatures_follow_the_hybrid_policy_and_binding() {
        use common::publisher_signature::sign_publisher_message;
        use common::validator_signature::{
            validator_ed25519_pubkey_hex, validator_mldsa44_pubkey_hex,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let chain = ChainStore::open(dir.path()).expect("open chain");
        let genesis = chain
            .get_block_by_height(0)
            .expect("get genesis")
            .expect("genesis");
        // The same Ed25519 seed, with and without an ML-DSA-44 half.
        let hybrid_owner = common::crypto::SigningKey::hybrid_from_seeds(&[41; 32], &[42; 32]);
        let classical_owner = common::crypto::SigningKey::from_ed25519_seed(&[41; 32]);
        let owner_ed = validator_ed25519_pubkey_hex(&hybrid_owner);
        assert_eq!(owner_ed, validator_ed25519_pubkey_hex(&classical_owner));
        let owner_pq = validator_mldsa44_pubkey_hex(&hybrid_owner).unwrap();
        let package = common::PackageId::new("npm", "hybrid-revoke", "1.0.0");
        let canonical = package.canonical();
        let namespace = common::authoritative_package_namespace(&package).unwrap();

        let request = |hybrid: bool| {
            let mut request = common::SignedRevocationRequest {
                chain_id: "creg-testnet-1".into(),
                genesis_hash: genesis.hash(),
                package_canonical: canonical.clone(),
                reason: "owner yanked release".into(),
                revoker_pubkey: owner_ed.clone(),
                signature: String::new(),
                signature_version: 1,
                revoker_pq_pubkey: hybrid.then(|| owner_pq.clone()),
                pq_signature: None,
            };
            let key = if hybrid {
                &hybrid_owner
            } else {
                &classical_owner
            };
            let (ed25519, mldsa44) = sign_publisher_message(key, &request.signing_message());
            request.signature = ed25519;
            request.pq_signature = mldsa44;
            request
        };
        let (classical, hybrid) = (request(false), request(true));
        assert!(classical.pq_signature.is_none() && hybrid.pq_signature.is_some());

        let config = NamespaceConsensusConfig {
            chain_id: "creg-testnet-1".into(),
            genesis_hash: genesis.hash(),
            vote_v4_activation_height: Some(10),
            publisher_ed25519_sunset_height: Some(20),
            ..NamespaceConsensusConfig::default()
        };
        let published = HashMap::from([(canonical.clone(), owner_ed.clone())]);
        let loaded = BTreeMap::new();
        let check = |request: &common::SignedRevocationRequest,
                     height: u64,
                     effects: &NamespaceBlockEffects| {
            let mut block = common::Block::genesis();
            block.header.height = height;
            validate_revoke_v2(
                &chain, &block, &config, true, request, false, &published, &loaded, effects,
            )
        };
        let unbound = NamespaceBlockEffects::default();

        // Below H: Ed25519 only.
        assert!(check(&classical, 9, &unbound).is_ok());
        assert!(check(&hybrid, 9, &unbound).is_err());
        // From H: either.
        assert!(check(&classical, 10, &unbound).is_ok());
        assert!(check(&hybrid, 10, &unbound).is_ok());
        // From the sunset: hybrid only.
        assert!(check(&classical, 20, &unbound).is_err());
        assert!(check(&hybrid, 20, &unbound).is_ok());

        // A controller bound to its ML-DSA-44 key must sign hybrid with it,
        // even when it revokes as the package owner.
        let bound_to = |pq: &str| {
            let mut state = NamespaceControllerState::legacy(&namespace, &owner_ed);
            state.root_pq_pubkey = Some(pq.to_owned());
            let mut effects = NamespaceBlockEffects::default();
            effects.controllers.insert(namespace.clone(), state);
            effects
        };
        let bound = bound_to(&owner_pq);
        assert!(check(&classical, 10, &bound).is_err());
        assert!(check(&hybrid, 10, &bound).is_ok());
        let other_pq = validator_mldsa44_pubkey_hex(
            &common::crypto::SigningKey::hybrid_from_seeds(&[43; 32], &[44; 32]),
        )
        .unwrap();
        assert!(check(&hybrid, 10, &bound_to(&other_pq)).is_err());
    }

    /// ADR-017 §10.11: a CR-07 publish follows the height policy. The first
    /// accepted hybrid signature of a controller, delegate or first claimant
    /// binds its ML-DSA-44 key, for the rest of the block as well as in the
    /// block's effects, and from then on that signer must sign hybrid with
    /// that key.
    #[test]
    fn authorized_publish_binds_the_first_hybrid_key_and_then_requires_it() {
        use common::crypto::SigningKey;
        use common::publisher_signature::sign_publisher_message;
        use common::validator_signature::{
            validator_ed25519_pubkey_hex, validator_mldsa44_pubkey_hex,
        };

        struct Publisher {
            classical: SigningKey,
            hybrid: SigningKey,
            /// The same Ed25519 key with another ML-DSA-44 half.
            swapped: SigningKey,
            ed25519: String,
            pq: String,
            evm: k256::ecdsa::SigningKey,
            address: String,
        }
        fn publisher(seed: u8) -> Publisher {
            let hybrid = SigningKey::hybrid_from_seeds(&[seed; 32], &[seed + 1; 32]);
            let evm = k256::ecdsa::SigningKey::from_slice(&[seed + 2; 32]).unwrap();
            let point = evm.verifying_key().to_encoded_point(false);
            let hash = alloy::primitives::keccak256(&point.as_bytes()[1..]);
            Publisher {
                classical: SigningKey::from_ed25519_seed(&[seed; 32]),
                swapped: SigningKey::hybrid_from_seeds(&[seed; 32], &[seed + 3; 32]),
                ed25519: validator_ed25519_pubkey_hex(&hybrid),
                pq: validator_mldsa44_pubkey_hex(&hybrid).unwrap(),
                address: format!("0x{}", hex::encode(&hash.as_slice()[12..])),
                hybrid,
                evm,
            }
        }
        fn sign_evm(key: &k256::ecdsa::SigningKey, message: &str) -> String {
            let mut payload =
                format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
            payload.extend_from_slice(message.as_bytes());
            let digest = alloy::primitives::keccak256(payload);
            let (signature, recovery) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
            let mut bytes = signature.to_bytes().to_vec();
            bytes.push(recovery.to_byte() + 27);
            hex::encode(bytes)
        }

        let package = common::PackageId::new("npm", "hybrid-publish", "1.0.0");
        let namespace = common::authoritative_package_namespace(&package).unwrap();
        let genesis_hash = "2".repeat(64);
        let staking_contract = "0x1111111111111111111111111111111111111111";
        let reference_time: i64 = 1_700_000_100;

        // A publish of `package` by `publisher`, signed with `key`: Ed25519
        // only, or hybrid with the ML-DSA-44 key bound into the message.
        let authorize = |publisher: &Publisher, key: &SigningKey, nonce: &str| {
            let record = common::ChainRecord {
                id: package.clone(),
                content_hash: "1".repeat(64),
                ipfs_cid: "bafy-hybrid-publish".into(),
                publisher_pubkey: publisher.ed25519.clone(),
                threshold: 1,
                publisher_pubkeys: vec![publisher.ed25519.clone()],
                manifest: Some(common::PackageManifest::default()),
                ..Default::default()
            };
            let manifest = serde_json::to_vec(record.manifest.as_ref().unwrap()).unwrap();
            let mut authorization = PublisherAuthorizationV1 {
                schema_version: common::PUBLISHER_AUTHORIZATION_SCHEMA_VERSION,
                chain_id: "creg-testnet-1".into(),
                genesis_hash: genesis_hash.clone(),
                staking_contract: staking_contract.into(),
                publisher_address: publisher.address.clone(),
                publisher_ed25519_pubkey: publisher.ed25519.clone(),
                publisher_ed25519_signature: String::new(),
                publisher_evm_signature: String::new(),
                nonce: nonce.into(),
                issued_at: 1_700_000_000,
                expires_at: 1_700_000_600,
                source_hash: "3".repeat(64),
                manifest_hash: common::sha256_hex(&manifest),
                ipfs_cid: record.ipfs_cid.clone(),
                shielded: false,
                key_bundle_sha256: String::new(),
                pgp_signature_sha256: String::new(),
                pgp_public_key_sha256: String::new(),
                ownership_claim: namespace.trim_end_matches('@').into(),
                threshold: 1,
                publisher_pubkeys: record.publisher_pubkeys.clone(),
                signatures: Vec::new(),
                publisher_pq_pubkeys: validator_mldsa44_pubkey_hex(key).into_iter().collect(),
                pq_signatures: Vec::new(),
                ownership_proof: None,
                authority_certificate: None,
            };
            let message = authorization.signing_message(&record.id, &record.content_hash);
            let (ed25519, mldsa44) = sign_publisher_message(key, &message);
            authorization.signatures = vec![ed25519];
            authorization.pq_signatures = mldsa44.into_iter().collect();
            authorization.publisher_evm_signature = sign_evm(&publisher.evm, &message);
            (record, authorization)
        };

        // One block's view: the namespace's controller, an optional
        // delegation, and the nonces and effects so far.
        struct Overlay {
            controllers: BTreeMap<String, Option<NamespaceControllerState>>,
            nonces: HashSet<String>,
            effects: NamespaceBlockEffects,
        }
        let fresh = |controller: Option<NamespaceControllerState>,
                     delegation: Option<NamespaceDelegationState>| {
            let mut effects = NamespaceBlockEffects::default();
            if let Some(delegation) = delegation {
                effects.delegations.insert(
                    delegation_key(&namespace, &delegation.delegate_ed25519_pubkey),
                    delegation,
                );
            }
            Overlay {
                controllers: BTreeMap::from([(namespace.clone(), controller)]),
                nonces: HashSet::new(),
                effects,
            }
        };
        let controller_of = |publisher: &Publisher, pq: Option<&str>| {
            let mut state = NamespaceControllerState::legacy(&namespace, &publisher.ed25519);
            state.root_evm_address = publisher.address.clone();
            state.authoritative = true;
            state.root_pq_pubkey = pq.map(str::to_owned);
            Some(state)
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let chain = ChainStore::open(dir.path()).expect("open chain");
        let publish = |overlay: &mut Overlay,
                       config: &NamespaceConsensusConfig,
                       height: u64,
                       (record, authorization): &(
            common::ChainRecord,
            PublisherAuthorizationV1,
        )| {
            let mut block = common::Block::genesis();
            block.header.height = height;
            validate_authorized_publish(
                &chain,
                &block,
                config,
                record,
                authorization,
                reference_time,
                &mut overlay.controllers,
                &mut overlay.nonces,
                &mut overlay.effects,
                None,
            )
            .map_err(|error| format!("{error:#}"))
        };

        // CR-07 is active from 5, hybrid signatures from H = 10, and
        // Ed25519-only publisher signatures are refused from S = 20.
        let config = NamespaceConsensusConfig {
            chain_id: "creg-testnet-1".into(),
            genesis_hash: genesis_hash.clone(),
            staking_contract: staking_contract.into(),
            activation_height: Some(5),
            vote_v4_activation_height: Some(10),
            publisher_ed25519_sunset_height: Some(20),
            ..NamespaceConsensusConfig::default()
        };

        // The namespace controller.
        let owner = publisher(51);
        let classical = authorize(&owner, &owner.classical, "n1");
        let hybrid = authorize(&owner, &owner.hybrid, "n1");
        let swapped = authorize(&owner, &owner.swapped, "n1");
        assert!(classical.1.pq_signatures.is_empty());
        assert_eq!(hybrid.1.pq_signatures.len(), 1);
        assert_ne!(
            classical
                .1
                .signing_message(&package, &classical.0.content_hash),
            hybrid.1.signing_message(&package, &hybrid.0.content_hash),
            "a hybrid signer's key is bound into the message"
        );

        // Below H: Ed25519 only.
        publish(
            &mut fresh(controller_of(&owner, None), None),
            &config,
            9,
            &classical,
        )
        .unwrap();
        let error = publish(
            &mut fresh(controller_of(&owner, None), None),
            &config,
            9,
            &hybrid,
        )
        .unwrap_err();
        assert!(error.contains("multisig threshold"), "{error}");

        // From H an unbound controller may sign either way. An Ed25519-only
        // signature binds nothing; the first hybrid one binds its key.
        let mut block = fresh(controller_of(&owner, None), None);
        publish(&mut block, &config, 10, &classical).unwrap();
        assert!(block.effects.controllers.is_empty());
        let mut block = fresh(controller_of(&owner, None), None);
        publish(&mut block, &config, 10, &hybrid).unwrap();
        let bound = &block.effects.controllers[&namespace];
        assert_eq!(bound.root_pq_pubkey.as_deref(), Some(owner.pq.as_str()));
        assert_eq!(bound.updated_at_height, 10);
        // The binding holds for the rest of the block.
        let error = publish(
            &mut block,
            &config,
            10,
            &authorize(&owner, &owner.classical, "n2"),
        )
        .unwrap_err();
        assert!(
            error.contains("namespace controller signature") && error.contains("must sign hybrid"),
            "{error}"
        );
        let error = publish(
            &mut block,
            &config,
            10,
            &authorize(&owner, &owner.swapped, "n3"),
        )
        .unwrap_err();
        assert!(error.contains("not the one bound"), "{error}");
        publish(
            &mut block,
            &config,
            10,
            &authorize(&owner, &owner.hybrid, "n4"),
        )
        .unwrap();

        // A controller that chain state already binds signs hybrid with its
        // key, and the binding is not rewritten.
        let mut block = fresh(controller_of(&owner, Some(owner.pq.as_str())), None);
        publish(&mut block, &config, 12, &hybrid).unwrap();
        assert!(block.effects.controllers.is_empty());
        let error = publish(
            &mut fresh(controller_of(&owner, Some(owner.pq.as_str())), None),
            &config,
            12,
            &classical,
        )
        .unwrap_err();
        assert!(error.contains("must sign hybrid"), "{error}");
        let error = publish(
            &mut fresh(controller_of(&owner, Some(owner.pq.as_str())), None),
            &config,
            12,
            &swapped,
        )
        .unwrap_err();
        assert!(error.contains("not the one bound"), "{error}");

        // From S: hybrid only. A controller without a key can still bind one.
        let error = publish(
            &mut fresh(controller_of(&owner, None), None),
            &config,
            20,
            &classical,
        )
        .unwrap_err();
        assert!(error.contains("multisig threshold"), "{error}");
        let mut block = fresh(controller_of(&owner, None), None);
        publish(&mut block, &config, 20, &hybrid).unwrap();
        assert_eq!(
            block.effects.controllers[&namespace]
                .root_pq_pubkey
                .as_deref(),
            Some(owner.pq.as_str())
        );

        // A delegate of another controller.
        let root = publisher(61);
        let delegate = publisher(71);
        let delegation = |pq: Option<&str>| NamespaceDelegationState {
            schema_version: 1,
            namespace: namespace.clone(),
            root_ed25519_pubkey: root.ed25519.clone(),
            delegate_ed25519_pubkey: delegate.ed25519.clone(),
            delegate_evm_address: delegate.address.clone(),
            scopes: vec!["publish".into()],
            expires_at: reference_time + 3_600,
            lifecycle_event_hash: "d".repeat(64),
            updated_at_height: 6,
            delegate_pq_pubkey: pq.map(str::to_owned),
        };
        let delegate_key = delegation_key(&namespace, &delegate.ed25519);
        let delegated = |key: &SigningKey, nonce: &str| authorize(&delegate, key, nonce);

        // An unbound delegate's Ed25519-only publish binds nothing. Its first
        // hybrid publish binds its key and leaves the controller untouched.
        let mut block = fresh(controller_of(&root, None), Some(delegation(None)));
        publish(
            &mut block,
            &config,
            10,
            &delegated(&delegate.classical, "d1"),
        )
        .unwrap();
        assert_eq!(
            block.effects.delegations[&delegate_key].delegate_pq_pubkey,
            None
        );
        let mut block = fresh(controller_of(&root, None), Some(delegation(None)));
        publish(&mut block, &config, 10, &delegated(&delegate.hybrid, "d1")).unwrap();
        let bound = &block.effects.delegations[&delegate_key];
        assert_eq!(
            bound.delegate_pq_pubkey.as_deref(),
            Some(delegate.pq.as_str())
        );
        assert_eq!(bound.updated_at_height, 10);
        assert!(block.effects.controllers.is_empty());
        let error = publish(
            &mut block,
            &config,
            10,
            &delegated(&delegate.classical, "d2"),
        )
        .unwrap_err();
        assert!(
            error.contains("namespace delegate signature") && error.contains("must sign hybrid"),
            "{error}"
        );
        let error =
            publish(&mut block, &config, 10, &delegated(&delegate.swapped, "d3")).unwrap_err();
        assert!(error.contains("not the one bound"), "{error}");

        // A delegation that chain state already binds.
        let error = publish(
            &mut fresh(
                controller_of(&root, None),
                Some(delegation(Some(delegate.pq.as_str()))),
            ),
            &config,
            10,
            &delegated(&delegate.classical, "d1"),
        )
        .unwrap_err();
        assert!(error.contains("must sign hybrid"), "{error}");
        // The controller's binding does not bind its delegate.
        publish(
            &mut fresh(
                controller_of(&root, Some(root.pq.as_str())),
                Some(delegation(None)),
            ),
            &config,
            10,
            &delegated(&delegate.classical, "d1"),
        )
        .unwrap();

        // Before CR-07 activation a first claim needs no certificate. A
        // hybrid first claim binds the claimant's key; an Ed25519-only one
        // binds none.
        let pre_cr07 = NamespaceConsensusConfig {
            activation_height: None,
            publisher_ed25519_sunset_height: None,
            ..config.clone()
        };
        let mut block = fresh(None, None);
        publish(&mut block, &pre_cr07, 10, &hybrid).unwrap();
        let claimed = &block.effects.controllers[&namespace];
        assert_eq!(claimed.root_ed25519_pubkey, owner.ed25519);
        assert_eq!(claimed.root_pq_pubkey.as_deref(), Some(owner.pq.as_str()));
        let mut block = fresh(None, None);
        publish(&mut block, &pre_cr07, 10, &classical).unwrap();
        assert_eq!(block.effects.controllers[&namespace].root_pq_pubkey, None);
    }
}
