//! Operational readiness for new quorum increases on hybrid networks.
use std::{
    collections::{HashMap, HashSet},
    io::Read,
    net::IpAddr,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{anyhow, ensure, Context, Result};
use common::{AuthenticatedValidatorSetSnapshot, Validator, ValidatorSet};
use futures::{stream::FuturesUnordered, StreamExt};
use libp2p::PeerId;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};

use crate::{p2p::P2PHandle, SharedState};

pub(crate) const ROUTE: &str = "/v1/operator/transition-readiness";
const TOKEN_FILE_ENV: &str = "CREG_TRANSITION_READINESS_TOKEN_FILE";
const ROSTER_ENV: &str = "CREG_TRANSITION_READINESS_FILE";
const MAX_ROSTER_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const READINESS_VALID_FOR: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Anchor {
    chain_id: String,
    genesis_hash: String,
    height: u64,
    hash: String,
    previous_set_hash: String,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Readiness {
    nonce: uuid::Uuid,
    anchor: Anchor,
    node_id: String,
    peer_id: String,
    connected_peers: Vec<String>,
    ed25519_hash: Option<String>,
    mldsa44_hash: Option<String>,
    voting: bool,
    auto_activate: bool,
    synced: bool,
    sandbox_ready: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    node_id: String,
    peer_id: String,
    origin: String,
    token_file: PathBuf,
}

pub(crate) struct Evidence {
    started: Instant,
    transition_id: String,
}

impl Evidence {
    pub(crate) fn is_fresh(&self) -> bool {
        self.started.elapsed() <= READINESS_VALID_FOR
    }

    pub(crate) fn confirms(&self, proposal: &AuthenticatedValidatorSetSnapshot) -> bool {
        self.is_fresh()
            && self.transition_id == common::validator_snapshot_certificate_hash(proposal)
    }
}

pub(crate) fn raises_quorum(
    state: &crate::NodeState,
    previous: &ValidatorSet,
    next: &ValidatorSet,
) -> bool {
    let small = state.pbft_engine.allow_small_cluster_quorum();
    state.config.vote_v4_activation_height.is_some()
        && consensus::pbft::quorum_threshold(next.validators.len(), small)
            > consensus::pbft::quorum_threshold(previous.validators.len(), small)
}

fn safe_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

fn absolute_file(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| c == Component::ParentDir)
}

fn valid_origin(url: &Url) -> bool {
    let loopback_ip = url.host_str().is_some_and(|host| {
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    (url.scheme() == "https" || (url.scheme() == "http" && loopback_ip))
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
}

fn read_targets(path: &Path) -> Result<HashMap<String, Target>> {
    const INVALID: &str = "readiness roster file is missing or invalid";
    ensure!(absolute_file(path), INVALID);
    ensure!(
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()),
        INVALID
    );
    let file = std::fs::File::open(path).map_err(|_| anyhow!(INVALID))?;
    let mut bytes = Vec::new();
    file.take(MAX_ROSTER_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!(INVALID))?;
    ensure!(bytes.len() <= MAX_ROSTER_BYTES, INVALID);
    let entries: Vec<Target> = serde_json::from_slice(&bytes).map_err(|_| anyhow!(INVALID))?;
    let mut targets = HashMap::new();
    let mut peers = HashSet::new();
    let mut origins = HashSet::new();
    for target in entries {
        let origin = Url::parse(&target.origin).map_err(|_| anyhow!(INVALID))?;
        ensure!(
            safe_node_id(&target.node_id)
                && target.peer_id.parse::<PeerId>().is_ok()
                && valid_origin(&origin)
                && absolute_file(&target.token_file)
                && peers.insert(target.peer_id.clone())
                && origins.insert(origin)
                && !targets.contains_key(&target.node_id),
            INVALID
        );
        targets.insert(target.node_id.clone(), target);
    }
    Ok(targets)
}

async fn token(path: &Path) -> Result<chain_registry_secrets::SecretString> {
    const INVALID: &str = "readiness token file is missing or invalid";
    ensure!(absolute_file(path), INVALID);
    let provider =
        chain_registry_secrets::SecretsProvider::from_env().map_err(|_| anyhow!(INVALID))?;
    let value = provider
        .resolve_secret_ref(&format!("file:{}", path.to_str().context(INVALID)?))
        .await
        .map_err(|_| anyhow!(INVALID))?;
    validate_token(value)
}

fn validate_token(
    value: chain_registry_secrets::SecretString,
) -> Result<chain_registry_secrets::SecretString> {
    ensure!(
        (32..=512).contains(&value.len()) && value.bytes().all(|c| c.is_ascii_graphic()),
        "invalid readiness token"
    );
    Ok(value)
}

pub(crate) async fn local_token() -> Result<chain_registry_secrets::SecretString> {
    if let Some(path) = std::env::var_os(TOKEN_FILE_ENV) {
        return token(Path::new(&path)).await;
    }
    let value = std::env::var("CREG_TRANSITION_READINESS_TOKEN")
        .map_err(|_| anyhow!("readiness token is not configured"))?;
    validate_token(value.into())
}

fn key_hash(key: &str) -> String {
    common::sha256_hex(key.as_bytes())
}

/// Obtain the peer view from the local swarm on demand, alongside the canonical
/// committed tip. Endpoint authentication belongs to the private HTTP handler.
pub(crate) async fn sample(
    state: &SharedState,
    p2p: &P2PHandle,
    nonce: uuid::Uuid,
) -> Result<Readiness> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let peers = async {
        p2p.sender
            .send(crate::p2p::P2PCommand::ReadinessPeers { reply: tx })
            .await
            .map_err(|_| anyhow!("local peer view unavailable"))?;
        rx.await.context("local peer view unavailable")
    };
    let (peers, sandbox) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(2), peers),
        tokio::time::timeout(
            Duration::from_secs(3),
            validator::sandbox_backend::probe_engine_status(Duration::ZERO),
        ),
    );
    let (peer_id, connected_peers) = peers??;
    let s = state.read().await;
    let height = s.chain.tip_height()?;
    let prior = crate::validator_set_history::verification_set_at(
        &s.config.data_dir,
        height,
        &s.validator_set_bootstrap,
    )
    .map_err(anyhow::Error::msg)?;
    let keys = s
        .config
        .validator_signing_keys()
        .map_err(anyhow::Error::msg)?;
    let ed25519_hash = keys.as_ref().map(|keys| key_hash(&keys.pubkey_hex()));
    let mldsa44_hash = keys
        .and_then(|keys| keys.hybrid)
        .as_ref()
        .and_then(common::validator_signature::validator_mldsa44_pubkey_hex)
        .as_deref()
        .map(key_hash);
    Ok(Readiness {
        nonce,
        anchor: Anchor {
            chain_id: s.config.chain_id.clone(),
            genesis_hash: s.config.network_genesis_hash.clone(),
            height,
            hash: s.chain.tip_hash()?,
            previous_set_hash: common::canonical_validator_set_hash(&prior),
        },
        node_id: s.config.node_id.clone(),
        peer_id: peer_id.to_string(),
        connected_peers: connected_peers
            .into_iter()
            .map(|peer| peer.to_string())
            .collect(),
        ed25519_hash,
        mldsa44_hash,
        voting: s.config.is_validator,
        auto_activate: s.config.admission_auto_activate,
        synced: s.config.namespace_authority_policy_source_verified
            && s.sync_lag_blocks == 0
            && s.sync_max_peer_tip <= height,
        sandbox_ready: sandbox
            .is_ok_and(|status| crate::signing_gate::sandbox_error(&status).is_none()),
    })
}

async fn fetch(client: &Client, target: &Target, nonce: uuid::Uuid) -> Result<Readiness> {
    let mut url = Url::parse(&target.origin)?;
    url.set_path(ROUTE);
    url.query_pairs_mut()
        .append_pair("nonce", &nonce.to_string());
    let credential = token(&target.token_file).await?;
    let mut response = client
        .get(url)
        .bearer_auth(credential.expose_secret())
        .send()
        .await?
        .error_for_status()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= MAX_RESPONSE_BYTES - bytes.len(),
            "oversized readiness response"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn verify_sample(
    sample: &Readiness,
    member: &Validator,
    incumbent: bool,
    target: &Target,
    expected_peers: &HashSet<&str>,
    anchor: &Anchor,
    nonce: uuid::Uuid,
) -> Result<()> {
    ensure!(sample.nonce == nonce, "readiness response is stale");
    ensure!(
        sample.node_id == member.id
            && sample.peer_id == target.peer_id
            && sample.ed25519_hash.as_deref() == Some(&key_hash(&member.pubkey))
            && member
                .pq_pubkey
                .as_deref()
                .is_none_or(|pq| { sample.mldsa44_hash.as_deref() == Some(&key_hash(pq)) }),
        "configured validator identity does not match"
    );
    ensure!(
        sample.synced && sample.anchor == *anchor,
        "finalized tip or authority does not match"
    );
    ensure!(
        sample.voting || (!incumbent && sample.auto_activate),
        "validator role is not ready"
    );
    ensure!(sample.sandbox_ready, "isolated sandbox is not ready");
    let observed: HashSet<_> = sample.connected_peers.iter().map(String::as_str).collect();
    ensure!(
        expected_peers
            .iter()
            .all(|peer| *peer == target.peer_id || observed.contains(peer)),
        "expected validator peers are not connected"
    );
    Ok(())
}

/// Poll the operator roster for the exact proposed membership and canonical
/// anchor. The caller rechecks the chain tip and consumes the result under its
/// existing signing or persistence guard.
pub(crate) async fn check(
    state: &SharedState,
    previous: &ValidatorSet,
    proposal: &AuthenticatedValidatorSetSnapshot,
) -> Result<Option<Evidence>> {
    let anchor = {
        let s = state.read().await;
        if !raises_quorum(&s, previous, &proposal.validators) {
            return Ok(None);
        }
        let height = s
            .chain
            .tip_height()
            .map_err(|_| anyhow!("canonical tip unavailable"))?;
        let hash = s
            .chain
            .tip_hash()
            .map_err(|_| anyhow!("canonical tip unavailable"))?;
        ensure!(
            proposal.effective_from_height == height.saturating_add(1)
                && proposal.previous_block_hash == hash,
            "canonical tip moved before the readiness check"
        );
        Anchor {
            height,
            hash,
            chain_id: s.config.chain_id.clone(),
            genesis_hash: s.config.network_genesis_hash.clone(),
            previous_set_hash: proposal.previous_validator_set_hash.clone(),
        }
    };
    let roster = std::env::var_os(ROSTER_ENV).context("readiness roster is not configured")?;
    let targets = read_targets(Path::new(&roster))?;
    let members = proposal
        .validators
        .validators
        .iter()
        .map(|member| {
            ensure!(
                safe_node_id(&member.id),
                "invalid validator identity in readiness roster"
            );
            let target = targets
                .get(&member.id)
                .with_context(|| format!("{}: readiness endpoint is not configured", member.id))?;
            Ok((member, target))
        })
        .collect::<Result<Vec<_>>>()?;
    let mesh: HashSet<_> = members
        .iter()
        .map(|(_, target)| target.peer_id.as_str())
        .collect();
    let incumbents: HashSet<_> = previous.validators.iter().map(|v| v.id.as_str()).collect();
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PROBE_TIMEOUT)
        .build()
        .map_err(|_| anyhow!("readiness client unavailable"))?;
    let nonce = uuid::Uuid::new_v4();
    let started = Instant::now();
    let probes = async {
        let mut reports = Vec::with_capacity(members.len());
        for batch in members.chunks(16) {
            let mut pending = FuturesUnordered::new();
            for &(member, target) in batch {
                let client = &client;
                pending.push(async move {
                    let report = fetch(client, target, nonce)
                        .await
                        .map_err(|_| anyhow!("{}: readiness endpoint unavailable", member.id))?;
                    Ok::<_, anyhow::Error>((member, target, report))
                });
            }
            while let Some(report) = pending.next().await {
                reports.push(report?);
            }
        }
        Ok::<_, anyhow::Error>(reports)
    };
    let reports = tokio::time::timeout(PROBE_TIMEOUT, probes)
        .await
        .context("readiness probes timed out")??;
    for (member, target, report) in reports {
        verify_sample(
            &report,
            member,
            incumbents.contains(member.id.as_str()),
            target,
            &mesh,
            &anchor,
            nonce,
        )
        .with_context(|| member.id.clone())?;
    }
    Ok(Some(Evidence {
        started,
        transition_id: common::validator_snapshot_certificate_hash(proposal),
    }))
}

#[cfg(test)]
mod tests;
