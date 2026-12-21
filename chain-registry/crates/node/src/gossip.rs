// crates/node/src/gossip.rs
// Peer-to-peer gossip layer.
//
// Responsibilities:
//   1. When this node produces or receives a PBFT vote, forward it to all peers.
//   2. When this node writes a new block, announce it to peers so they can sync.
//   3. When a peer announces a block we don't have, fetch and apply it.
//
// The gossip model is simple: every node fans out to every known peer.
// WARNING: This full fan-out model does NOT scale to 10k+ validators.
// Every submission and vote would be sent to everyone → catastrophic bandwidth
// and redundant analysis. For public testnets we must move to:
//   - structured/epidemic gossip with limits
//   - analysis committees (only a small sampled subset runs full pipeline)
//   - possibly topic sharding per ecosystem or package prefix.

// anyhow::Result is unused in this module
use common::Block;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

/// Configurable gossip parameters for larger validator sets.
#[derive(Debug, Clone)]
pub struct GossipConfig {
    /// HTTP request timeout for peer calls (default: 3 s).
    pub request_timeout: Duration,
    /// Maximum concurrent outbound requests per broadcast (default: 20).
    /// Prevents overwhelming the local network stack at 50+ validators.
    pub max_concurrent_fanout: usize,
    /// How long (in seconds) to remember a message hash for dedup (default: 60 s).
    pub message_ttl_secs: u64,
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(3),
            max_concurrent_fanout: 20,
            message_ttl_secs: 60,
        }
    }
}

#[allow(unused_imports)]
pub use consensus::vote_accumulator::{
    canonical_authorized_vote_message, canonical_vote_message, vote_metadata_digest,
    AUTHORIZED_VOTE_MESSAGE_DOMAIN, VOTE_MESSAGE_DOMAIN,
};

/// Message sent to peers when we produce a PBFT vote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoteGossip {
    /// Package-consensus subject identifier.
    ///
    /// Deserializes legacy `block_hash` payloads during the field rename.
    #[serde(alias = "block_hash")]
    pub consensus_subject: String,
    /// SHA-256 of the tarball bytes — bound into the signature to prevent
    /// cross-version replay. Serde default keeps wire-format backward compat.
    #[serde(default)]
    pub content_hash: String,
    /// Empty for historical v2 votes; required for publisher authorization v4.
    #[serde(default)]
    pub publisher_authorization_digest: String,
    pub validator_id: String,
    /// Hex-encoded Ed25519 public key of the voting validator.
    pub validator_pubkey: String,
    /// ML model version used by the validator during deep scan.
    #[serde(default)]
    pub ml_model_version: String,
    /// Versioned analysis bundles active for this vote.
    #[serde(default)]
    pub analysis_bundles: common::AnalysisBundleRefs,
    /// Digest over deterministic evidence considered by the sender.
    #[serde(default)]
    pub evidence_digest: String,
    /// Compact deterministic risk summary captured when the vote was formed.
    #[serde(default)]
    pub deterministic_risk: common::DeterministicRiskSummary,
    pub phase: String, // "prepare" | "commit"
    pub approved: bool,
    pub reject_reason: Option<String>,
    /// Hex-encoded Ed25519 signature of `canonical_vote_message(...)`.
    /// The signed payload includes the scanner profile and evidence digest.
    pub signature: String,

    // === HYBRID FIELDS ===
    #[serde(default)]
    pub is_mandatory: bool, // true if this voter was in the primary mandatory committee for the package

    /// ADR-019 (part 2b): this member's signature over the committee
    /// certificate for its own decision (`committee_qc::sign_qc`), or for
    /// `committee_qc_domain` when set.
    /// Sent from hybrid activation on; omitted before it, so older peers
    /// see the same wire form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committee_qc_signature: Option<common::QcSignatureV1>,
    /// Domain of `committee_qc_signature` when it is not this vote's own
    /// decision (a Class C quarantine certificate, part 3c). Absent means
    /// `committee_qc::vote_qc_domain(approved)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committee_qc_domain: Option<String>,
    /// This member's signed `creg-vote-v4` envelope (from hybrid activation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vote_v4: Option<common::VoteV4Envelope>,
}

/// Message sent to peers when we write a new block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockAnnouncement {
    pub height: u64,
    pub block_hash: String,
    pub proposer: String,
}

/// Message sent to peers to share a decryption share for a shielded package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptionShareGossip {
    /// The canonical package identifier being decrypted.
    pub canonical: String,
    /// The validator broadcasting this share.
    pub validator_id: String,
    /// Share index (1-based; corresponds to the validator's position).
    pub share_index: u8,
    /// The decrypted share value (hex-encoded).
    pub share_value: String,
    /// Ed25519 signature over "decrypt:<canonical>:<share_index>:<share_value>".
    pub signature: String,
}

pub struct Gossip {
    client: Client,
    peer_urls: Vec<String>,
    config: GossipConfig,
    /// Recently-seen message hashes to avoid re-processing duplicates.
    seen: Mutex<HashSet<String>>,
}

impl Gossip {
    pub fn new(peer_urls: Vec<String>) -> Self {
        Self::with_config(peer_urls, GossipConfig::default())
    }

    pub fn with_config(peer_urls: Vec<String>, config: GossipConfig) -> Self {
        let client = Client::builder()
            .timeout(config.request_timeout)
            .build()
            .expect("Failed to build HTTP client");
        Self {
            client,
            peer_urls,
            config,
            seen: Mutex::new(HashSet::new()),
        }
    }

    /// Returns `true` if this message hash has already been processed within the
    /// configured TTL window.  Inserts the hash if it is new.
    pub fn is_duplicate(&self, msg_hash: &str) -> bool {
        let mut seen = self.seen.lock().expect("gossip seen-set mutex poisoned");
        !seen.insert(msg_hash.to_owned())
    }

    /// Evict entries older than `message_ttl_secs`.
    /// Call periodically (e.g. from a background timer) to bound memory.
    pub fn evict_stale(&self) {
        let mut seen = self.seen.lock().expect("gossip seen-set mutex poisoned");
        // Simple strategy: just clear when the set grows large.
        // A production implementation would pair each entry with an Instant.
        if seen.len() > 10_000 {
            seen.clear();
            tracing::debug!(
                "Evicted gossip dedup cache ({} TTL)",
                self.config.message_ttl_secs
            );
        }
    }

    // ── Vote fan-out ──────────────────────────────────────────────────────────

    /// Broadcast an evidence vote to every configured peer over HTTP.
    ///
    /// This is the deterministic delivery path. Gossipsub only reaches peers it
    /// has grafted onto the topic mesh, so a validator that is not grafted (NAT,
    /// firewall, freshly re-dialed link) never sees the vote and the round times
    /// out with fewer votes than quorum even though every peer approved. Blocks
    /// survive that because they also re-sync over HTTP; votes had no second
    /// path. Receivers dedupe by validator id, so double delivery counts once.
    ///
    /// Failures are logged but do not propagate — a peer being down is expected.
    /// Fan-out is bounded by `config.max_concurrent_fanout` to avoid overwhelming
    /// the local network stack in large validator sets.
    ///
    /// Returns the number of peers that accepted the vote.
    pub async fn broadcast_vote(&self, vote: &VoteGossip) -> usize {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(
            self.config.max_concurrent_fanout,
        ));

        let targets: Vec<&String> = self
            .peer_urls
            .iter()
            .filter(|url| !url.trim().is_empty())
            .collect();

        let tasks: Vec<_> = targets
            .iter()
            .map(|url| {
                let client = self.client.clone();
                let url = format!("{}/v1/consensus/vote", url.trim().trim_end_matches('/'));
                let body = vote.clone();
                let sem = sem.clone();
                tokio::spawn(async move {
                    let _permit = sem.acquire().await;
                    match client.post(&url).json(&body).send().await {
                        Ok(resp) if resp.status().is_success() => true,
                        Ok(resp) => {
                            tracing::debug!(
                                peer = %url,
                                status = %resp.status(),
                                "Vote fan-out rejected by peer"
                            );
                            false
                        }
                        Err(e) => {
                            tracing::debug!(peer = %url, error = %e, "Vote fan-out failed");
                            false
                        }
                    }
                })
            })
            .collect();

        let delivered = futures::future::join_all(tasks)
            .await
            .into_iter()
            .filter(|result| matches!(result, Ok(true)))
            .count();

        if delivered == 0 && !targets.is_empty() {
            tracing::warn!(
                peers = targets.len(),
                "Vote fan-out reached no peer; this round relies on gossipsub alone"
            );
        }

        delivered
    }

    // ── Block announcement ────────────────────────────────────────────────────

    /// Announce a new block height to all peers.
    /// Peers will fetch the full block via GET /v1/blocks/:height if they need it.
    pub async fn announce_block(&self, block: &Block) {
        let ann = BlockAnnouncement {
            height: block.header.height,
            block_hash: block.hash(),
            proposer: block.header.proposer_id.clone(),
        };

        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(
            self.config.max_concurrent_fanout,
        ));

        let tasks: Vec<_> = self
            .peer_urls
            .iter()
            .map(|url| {
                let client = self.client.clone();
                let url = format!("{}/v1/blocks/announce", url.trim_end_matches('/'));
                let body = ann.clone();
                let sem = sem.clone();
                tokio::spawn(async move {
                    let _permit = sem.acquire().await;
                    if let Err(e) = client.post(&url).json(&body).send().await {
                        tracing::debug!("Block announce to {} failed: {}", url, e);
                    }
                })
            })
            .collect();

        futures::future::join_all(tasks).await;
    }

    // ── Block fetching ────────────────────────────────────────────────────────

    /// Fetch a specific block from the first peer that has it.
    pub async fn fetch_block(&self, height: u64) -> Option<Block> {
        for url in &self.peer_urls {
            let full_url = format!("{}/v1/blocks/{}", url.trim_end_matches('/'), height);
            match self.client.get(&full_url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(block) = resp.json::<Block>().await {
                        tracing::debug!("Fetched block {} from {}", height, url);
                        return Some(block);
                    }
                }
                _ => continue,
            }
        }
        None
    }

    /// Fetch the chain tip height from the first reachable peer.
    pub async fn peer_tip_height(&self) -> Option<u64> {
        #[derive(Deserialize)]
        struct Stats {
            tip_height: u64,
        }

        for url in &self.peer_urls {
            let full_url = format!("{}/v1/chain/stats", url.trim_end_matches('/'));
            if let Ok(resp) = self.client.get(&full_url).send().await {
                if let Ok(stats) = resp.json::<Stats>().await {
                    return Some(stats.tip_height);
                }
            }
        }
        None
    }

    pub fn peer_count(&self) -> usize {
        self.peer_urls.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct VoteSink {
        hits: Arc<AtomicUsize>,
        bodies: Arc<Mutex<Vec<serde_json::Value>>>,
    }

    type SinkState = (VoteSink, StatusCode);

    async fn record_vote(
        State((sink, status)): State<SinkState>,
        Json(body): Json<serde_json::Value>,
    ) -> StatusCode {
        sink.hits.fetch_add(1, Ordering::SeqCst);
        sink.bodies
            .lock()
            .expect("vote sink mutex poisoned")
            .push(body);
        status
    }

    /// Start a stand-in peer that records every vote it is pushed.
    async fn spawn_sink(status: StatusCode) -> (String, VoteSink) {
        let sink = VoteSink::default();
        let app = Router::new()
            .route("/v1/consensus/vote", post(record_vote))
            .with_state((sink.clone(), status));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind vote sink");
        let addr = listener.local_addr().expect("vote sink addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), sink)
    }

    fn vote_fixture() -> VoteGossip {
        VoteGossip {
            consensus_subject: "npm:creg-self-test-benign@1.0.3".into(),
            content_hash: "aa".repeat(32),
            publisher_authorization_digest: "bb".repeat(32),
            validator_id: "r9-val-4".into(),
            validator_pubkey: "cc".repeat(32),
            ml_model_version: "deep-scan-v1".into(),
            analysis_bundles: Default::default(),
            evidence_digest: "dd".repeat(32),
            deterministic_risk: Default::default(),
            phase: "commit".into(),
            approved: true,
            reject_reason: None,
            signature: "ee".repeat(64),
            is_mandatory: true,
            committee_qc_signature: None,
            committee_qc_domain: None,
            vote_v4: None,
        }
    }

    /// Every configured peer must receive the vote: this is the whole point of
    /// the HTTP path — a vote that only some of the fleet sees cannot reach
    /// quorum while the mesh is partially connected.
    #[tokio::test]
    async fn broadcast_vote_reaches_every_configured_peer() {
        let (url_a, sink_a) = spawn_sink(StatusCode::OK).await;
        let (url_b, sink_b) = spawn_sink(StatusCode::OK).await;
        let (url_c, sink_c) = spawn_sink(StatusCode::OK).await;

        let gossip = Gossip::new(vec![url_a, url_b, url_c]);
        let delivered = gossip.broadcast_vote(&vote_fixture()).await;

        assert_eq!(delivered, 3, "all three peers must accept the vote");
        for (name, sink) in [("a", &sink_a), ("b", &sink_b), ("c", &sink_c)] {
            assert_eq!(sink.hits.load(Ordering::SeqCst), 1, "sink {name}");
            let bodies = sink.bodies.lock().expect("vote sink mutex poisoned");
            assert_eq!(bodies.len(), 1, "sink {name} body count");
            assert_eq!(
                bodies[0]["consensus_subject"],
                serde_json::json!("npm:creg-self-test-benign@1.0.3"),
                "sink {name} must receive the vote payload, not just any POST"
            );
            assert_eq!(bodies[0]["validator_id"], serde_json::json!("r9-val-4"));
        }
    }

    /// A peer that rejects the vote is not a delivery, and a blank entry in
    /// `CREG_PEERS` must not turn into a request to `/v1/consensus/vote`.
    #[tokio::test]
    async fn broadcast_vote_counts_only_accepted_peers() {
        let (ok_url, ok_sink) = spawn_sink(StatusCode::OK).await;
        let (rejecting_url, rejecting_sink) = spawn_sink(StatusCode::FORBIDDEN).await;

        let gossip = Gossip::new(vec![ok_url, "  ".into(), rejecting_url]);
        let delivered = gossip.broadcast_vote(&vote_fixture()).await;

        assert_eq!(delivered, 1, "only the accepting peer counts");
        assert_eq!(ok_sink.hits.load(Ordering::SeqCst), 1);
        assert_eq!(rejecting_sink.hits.load(Ordering::SeqCst), 1);
    }

    /// An unreachable peer must not abort the fan-out to the reachable ones.
    #[tokio::test]
    async fn broadcast_vote_survives_an_unreachable_peer() {
        let (ok_url, ok_sink) = spawn_sink(StatusCode::OK).await;
        let gossip = Gossip::new(vec!["http://127.0.0.1:1".into(), ok_url]);
        let delivered = gossip.broadcast_vote(&vote_fixture()).await;

        assert_eq!(delivered, 1, "reachable peer still receives the vote");
        assert_eq!(ok_sink.hits.load(Ordering::SeqCst), 1);
    }
}
