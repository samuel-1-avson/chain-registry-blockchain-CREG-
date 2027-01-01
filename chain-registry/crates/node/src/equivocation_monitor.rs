// crates/node/src/equivocation_monitor.rs
//! Equivocation detection inside the node (ADR-016, increment 2).
//!
//! **Detection only.** This module never signs, never changes PBFT behaviour
//! and never triggers a slash. It watches PBFT votes that ingress has already
//! validated, and the block headers they name, and records self-contained
//! evidence when one validator signs two conflicting blocks. Always on for
//! validators in fleet builds (`phase-c-real-fleet`); every other node opts in
//! with `CREG_EQUIVOCATION_DETECTION=true`.
//!
//! A signed PBFT vote carries only `(phase, block_hash)`, so proving which slot
//! it belongs to needs the block header. The monitor keeps a bounded cache of
//! proposal headers seen near the local tip, including proposals PBFT later
//! rejects (a Byzantine leader's second proposal is usually refused), and holds
//! a vote for an unseen header briefly until that header arrives.
//!
//! Evidence is written as one JSON file per offense under
//! `<data_dir>/equivocation-evidence/`, deliberately outside the chain
//! database: adding a RocksDB column family would stop an older binary from
//! opening the data directory, which would break a canary rollback.

use common::{BlockHeader, BlockSignature};
use consensus::slashing_relay::{
    header_hash, EquivocationDetector, EquivocationEvidence, SignedVote, VotePhase,
};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Environment switch for nodes that are not fleet validators (ADR-016
/// section 4): detection runs there only when this is `true`, `1`, `on` or
/// `yes` (case-insensitive).
pub const ENABLE_ENV: &str = "CREG_EQUIVOCATION_DETECTION";

/// Parse [`ENABLE_ENV`]. Unset, empty and unrecognized values are off, so a
/// typo never silently enables detection.
fn detection_enabled(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("true" | "1" | "on" | "yes")
    )
}

/// Whether a node watches for equivocation. A validator in a fleet build
/// always does, whatever [`ENABLE_ENV`] says (ADR-016 decision 7).
fn should_detect(value: Option<&str>, fleet_build: bool, is_validator: bool) -> bool {
    (fleet_build && is_validator) || detection_enabled(value)
}

/// Directory under the node data directory that holds persisted evidence.
pub const EVIDENCE_DIR: &str = "equivocation-evidence";

/// Longest total text of a header worth caching; a real one is about 500
/// bytes. Headers are observed before validation and can come from any peer.
const MAX_HEADER_BYTES: usize = 4 * 1024;
/// Offenses recorded per validator key. Each is a synced file written under
/// the node state lock, so a hostile validator must not create them without
/// limit. The contract ejects at the third slash.
const MAX_EVIDENCE_PER_VALIDATOR: usize = 32;
const MAX_CACHED_HEADERS: usize = 1_024;
const MAX_HEADERS_PER_HEIGHT: usize = 16;
const MAX_PENDING_VOTES: usize = 1_024;
const PENDING_VOTE_TTL: Duration = Duration::from_secs(120);
/// Proposals are tracked only this close to the local tip. The lower bound
/// matches the deepest reorg the node follows; the upper bound allows a
/// proposal for the next height or two while this node catches up.
const WINDOW_BEHIND: u64 = 64;
const WINDOW_AHEAD: u64 = 4;

/// Counters exposed through `/metrics` and the evidence API.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MonitorStats {
    pub votes_observed: u64,
    /// Votes refused (malformed hash, bad signature or a header mismatch).
    pub votes_rejected: u64,
    /// Votes dropped because their header never arrived in time or the
    /// waiting queue was full.
    pub votes_unresolved_dropped: u64,
    /// Proposal headers ignored as outside the tip window, oversized or over
    /// the per-height cap.
    pub headers_ignored: u64,
    pub persist_failures: u64,
    /// Votes not checked because the signer already has
    /// `MAX_EVIDENCE_PER_VALIDATOR` recorded offenses.
    pub votes_skipped: u64,
}

struct PendingVote {
    vote: SignedVote,
    received_at: Instant,
}

pub struct EquivocationMonitor {
    enabled: bool,
    evidence_dir: Option<PathBuf>,
    detector: EquivocationDetector,
    headers: HashMap<String, BlockHeader>,
    header_order: VecDeque<String>,
    pending: VecDeque<PendingVote>,
    stats: MonitorStats,
}

impl EquivocationMonitor {
    /// A monitor that ignores everything. Used when detection is switched off.
    pub fn disabled() -> Self {
        Self::new(false, None)
    }

    pub fn new(enabled: bool, evidence_dir: Option<PathBuf>) -> Self {
        Self {
            enabled,
            evidence_dir,
            detector: EquivocationDetector::new(),
            headers: HashMap::new(),
            header_order: VecDeque::new(),
            pending: VecDeque::new(),
            stats: MonitorStats::default(),
        }
    }

    /// ADR-017: the signed hybrid activation height. Votes and saved
    /// evidence must use the signature scheme it assigns to their height.
    pub fn with_hybrid_activation_height(mut self, hybrid_activation_height: Option<u64>) -> Self {
        self.detector
            .set_hybrid_activation_height(hybrid_activation_height);
        self
    }

    /// Build the monitor for this node and reload saved evidence, checked
    /// against `hybrid_activation_height`. Validators in fleet builds always
    /// detect; other nodes only with `CREG_EQUIVOCATION_DETECTION=true`.
    pub fn from_env(
        data_dir: &Path,
        hybrid_activation_height: Option<u64>,
        is_validator: bool,
    ) -> Self {
        let value = std::env::var(ENABLE_ENV).ok();
        let fleet_build = cfg!(feature = "phase-c-real-fleet");
        if !should_detect(value.as_deref(), fleet_build, is_validator) {
            return Self::disabled();
        }
        if value.is_some_and(|value| !value.trim().is_empty() && !detection_enabled(Some(&value))) {
            tracing::warn!(
                "{ENABLE_ENV} is ignored: equivocation detection is always on for fleet validators (ADR-016)"
            );
        }
        let mut monitor = Self::new(true, Some(data_dir.join(EVIDENCE_DIR)))
            .with_hybrid_activation_height(hybrid_activation_height);
        let loaded = monitor.load_persisted();
        tracing::info!(
            loaded,
            "Equivocation detection enabled (detection only, no slashing; ADR-016)"
        );
        monitor
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Reload evidence saved by an earlier run. Every file is verified again;
    /// a file that does not verify is skipped and logged, never trusted.
    pub fn load_persisted(&mut self) -> usize {
        let Some(dir) = self.evidence_dir.clone() else {
            return 0;
        };
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return 0,
            Err(error) => {
                tracing::error!(dir = %dir.display(), error = %error, "Cannot read saved equivocation evidence");
                return 0;
            }
        };
        let mut loaded = 0;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let result = std::fs::read(&path)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| {
                    serde_json::from_slice::<EquivocationEvidence>(&bytes)
                        .map_err(anyhow::Error::from)
                })
                .and_then(|evidence| self.detector.import_evidence(evidence));
            match result {
                Ok(true) => loaded += 1,
                Ok(false) => {}
                Err(error) => tracing::warn!(
                    path = %path.display(),
                    error = %error,
                    "Skipping saved equivocation evidence that does not verify"
                ),
            }
        }
        loaded
    }

    /// Remember a proposal header seen on the wire. Call it before any
    /// validation that might reject the proposal.
    pub fn observe_header(
        &mut self,
        header: &BlockHeader,
        tip_height: u64,
    ) -> Vec<EquivocationEvidence> {
        self.observe_header_at(header, tip_height, Instant::now())
    }

    fn observe_header_at(
        &mut self,
        header: &BlockHeader,
        tip_height: u64,
        now: Instant,
    ) -> Vec<EquivocationEvidence> {
        if !self.enabled {
            return Vec::new();
        }
        self.expire_pending(now);
        let in_window = header.height.saturating_add(WINDOW_BEHIND) >= tip_height
            && header.height <= tip_height.saturating_add(WINDOW_AHEAD);
        if !in_window || header_text_len(header) > MAX_HEADER_BYTES {
            self.stats.headers_ignored += 1;
            return Vec::new();
        }
        // The certificate can be large and is not part of the block hash.
        let header = &BlockHeader {
            view_change_certificate: Vec::new(),
            ..header.clone()
        };
        let hash = header_hash(header);
        if !self.cache_header(&hash, header) {
            return Vec::new();
        }

        let mut waiting = Vec::new();
        self.pending.retain(|pending| {
            if pending.vote.block_hash == hash {
                waiting.push(pending.vote.clone());
                false
            } else {
                true
            }
        });
        let mut found = Vec::new();
        for vote in waiting {
            found.extend(self.record(vote, header.clone()));
        }
        found
    }

    /// Record a PBFT vote that ingress has already validated against the
    /// active validator set. `pq_pubkey` is the signer's certified ML-DSA-44
    /// key, needed for a hybrid vote (ADR-017). The detector re-verifies the
    /// signature in the scheme its height requires.
    pub fn observe_vote(
        &mut self,
        phase: VotePhase,
        block_hash: &str,
        signature: &BlockSignature,
        pq_pubkey: Option<&str>,
    ) -> Vec<EquivocationEvidence> {
        self.observe_vote_at(phase, block_hash, signature, pq_pubkey, Instant::now())
    }

    fn observe_vote_at(
        &mut self,
        phase: VotePhase,
        block_hash: &str,
        signature: &BlockSignature,
        pq_pubkey: Option<&str>,
        now: Instant,
    ) -> Vec<EquivocationEvidence> {
        if !self.enabled {
            return Vec::new();
        }
        self.stats.votes_observed += 1;
        self.expire_pending(now);
        if block_hash.len() != 64 || !block_hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            self.stats.votes_rejected += 1;
            return Vec::new();
        }
        let vote = SignedVote {
            validator_id: signature.validator_id.clone(),
            pubkey_hex: signature.pubkey.clone(),
            pq_pubkey_hex: signature
                .pq_signature
                .as_ref()
                .and(pq_pubkey)
                .map(str::to_owned),
            phase,
            block_hash: block_hash.to_string(),
            signature_hex: signature.signature.clone(),
            pq_signature_hex: signature.pq_signature.clone(),
        };
        if let Some(header) = self.headers.get(block_hash).cloned() {
            return self.record(vote, header);
        }
        if self.pending.len() >= MAX_PENDING_VOTES {
            self.pending.pop_front();
            self.stats.votes_unresolved_dropped += 1;
        }
        self.pending.push_back(PendingVote {
            vote,
            received_at: now,
        });
        Vec::new()
    }

    /// Forget state too far below the finalized height to matter. Evidence is
    /// kept.
    pub fn prune(&mut self, finalized_height: u64) {
        if !self.enabled {
            return;
        }
        let floor = finalized_height.saturating_sub(WINDOW_BEHIND);
        self.detector.prune_below(floor);
        let headers = &mut self.headers;
        self.header_order.retain(|hash| {
            let keep = headers
                .get(hash)
                .is_some_and(|header| header.height >= floor);
            if !keep {
                headers.remove(hash);
            }
            keep
        });
    }

    /// All verified evidence known to this node, ordered by id.
    pub fn evidence(&self) -> Vec<EquivocationEvidence> {
        self.detector.evidence().cloned().collect()
    }

    pub fn get(&self, evidence_id: &str) -> Option<&EquivocationEvidence> {
        self.detector.get(evidence_id)
    }

    pub fn evidence_count(&self) -> usize {
        self.detector.evidence_count()
    }

    pub fn tracked_votes(&self) -> usize {
        self.detector.tracked_votes()
    }

    pub fn pending_votes(&self) -> usize {
        self.pending.len()
    }

    pub fn cached_headers(&self) -> usize {
        self.headers.len()
    }

    pub fn stats(&self) -> &MonitorStats {
        &self.stats
    }

    fn cache_header(&mut self, hash: &str, header: &BlockHeader) -> bool {
        if self.headers.contains_key(hash) {
            return false;
        }
        let same_height = self
            .headers
            .values()
            .filter(|cached| cached.height == header.height)
            .count();
        if same_height >= MAX_HEADERS_PER_HEIGHT {
            self.stats.headers_ignored += 1;
            return false;
        }
        while self.headers.len() >= MAX_CACHED_HEADERS {
            let Some(oldest) = self.header_order.pop_front() else {
                break;
            };
            self.headers.remove(&oldest);
        }
        self.header_order.push_back(hash.to_string());
        self.headers.insert(hash.to_string(), header.clone());
        true
    }

    fn expire_pending(&mut self, now: Instant) {
        let before = self.pending.len();
        self.pending.retain(|pending| {
            now.saturating_duration_since(pending.received_at) < PENDING_VOTE_TTL
        });
        self.stats.votes_unresolved_dropped += (before - self.pending.len()) as u64;
    }

    /// Whether `pubkey` already has as much evidence as is worth keeping.
    fn has_enough_evidence(&self, pubkey: &str) -> bool {
        let pubkey = pubkey.trim_start_matches("0x");
        self.detector
            .evidence()
            .filter(|evidence| evidence.pubkey_hex.eq_ignore_ascii_case(pubkey))
            .count()
            >= MAX_EVIDENCE_PER_VALIDATOR
    }

    fn record(&mut self, vote: SignedVote, header: BlockHeader) -> Vec<EquivocationEvidence> {
        if self.has_enough_evidence(&vote.pubkey_hex) {
            self.stats.votes_skipped += 1;
            return Vec::new();
        }
        match self.detector.record_vote(vote, header) {
            Ok(Some(evidence)) => {
                self.persist(&evidence);
                vec![evidence]
            }
            Ok(None) => Vec::new(),
            Err(error) => {
                self.stats.votes_rejected += 1;
                tracing::debug!(error = %error, "Equivocation monitor rejected a vote");
                Vec::new()
            }
        }
    }

    fn persist(&mut self, evidence: &EquivocationEvidence) {
        let Some(dir) = &self.evidence_dir else {
            return;
        };
        let result = (|| -> anyhow::Result<()> {
            use std::io::Write;
            std::fs::create_dir_all(dir)?;
            let path = dir.join(format!("{}.json", evidence.evidence_id));
            let temp = dir.join(format!("{}.json.tmp", evidence.evidence_id));
            let encoded = serde_json::to_vec_pretty(evidence)?;
            let mut file = std::fs::File::create(&temp)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
            drop(file);
            if let Err(error) = std::fs::rename(&temp, &path) {
                let _ = std::fs::remove_file(&temp);
                return Err(error.into());
            }
            #[cfg(unix)]
            std::fs::File::open(dir)?.sync_all()?;
            Ok(())
        })();
        if let Err(error) = result {
            self.stats.persist_failures += 1;
            tracing::error!(
                evidence_id = %evidence.evidence_id,
                error = %error,
                "Could not save equivocation evidence; it is kept in memory only"
            );
        }
    }
}

/// Total length of the peer-supplied text that ends up in the cache.
fn header_text_len(header: &BlockHeader) -> usize {
    header.prev_hash.len()
        + header.merkle_root.len()
        + header.proposer_id.len()
        + header.validator_set_hash.len()
        + header.vrf_output.as_ref().map_or(0, String::len)
        + header.vrf_proof.as_ref().map_or(0, String::len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::{sha256_hex, Block};
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn header(height: u64, view: u32, tag: &str) -> BlockHeader {
        let mut header = Block::genesis().header;
        header.height = height;
        header.prev_hash = "11".repeat(32);
        header.view_number = view;
        header.merkle_root = sha256_hex(tag.as_bytes());
        header
    }

    fn signed(
        key: &SigningKey,
        phase: VotePhase,
        header: &BlockHeader,
    ) -> (String, BlockSignature) {
        let block_hash = header_hash(header);
        let message = consensus::pbft::pbft_signature_message(phase.as_str(), &block_hash);
        (
            block_hash,
            BlockSignature {
                validator_id: "validator-1".into(),
                pubkey: hex::encode(key.verifying_key().as_bytes()),
                signature: hex::encode(key.sign(message.as_bytes()).to_bytes()),
                pq_signature: None,
            },
        )
    }

    fn enabled_in(dir: &Path) -> EquivocationMonitor {
        EquivocationMonitor::new(true, Some(dir.join(EVIDENCE_DIR)))
    }

    #[test]
    fn detection_is_opt_in() {
        // ADR-016 section 4: off unless explicitly enabled. The observer-3
        // canary sets `=true`, so the flip does not change it.
        assert!(!detection_enabled(None), "unset is off");
        for off in ["", " ", "false", "0", "no", "off", "FALSE", "tru", "2"] {
            assert!(!detection_enabled(Some(off)), "{off:?} is off");
        }
        for on in ["true", "1", "on", "yes", "TRUE", " True "] {
            assert!(detection_enabled(Some(on)), "{on:?} is on");
        }
    }

    #[test]
    fn fleet_validators_always_detect_and_other_nodes_opt_in() {
        for value in [None, Some(""), Some("false"), Some("off"), Some("tru")] {
            assert!(
                should_detect(value, true, true),
                "{value:?}: fleet validator"
            );
            assert!(!should_detect(value, true, false), "{value:?}: observer");
            assert!(
                !should_detect(value, false, true),
                "{value:?}: dev validator"
            );
        }
        assert!(should_detect(Some("true"), true, false));
        assert!(should_detect(Some("true"), false, true));
    }

    #[test]
    fn from_env_enables_detection_for_validators_in_fleet_builds() {
        if std::env::var_os(ENABLE_ENV).is_some() {
            return; // The developer's own setting decides; nothing to check.
        }
        let dir = tempfile::tempdir().unwrap();
        let validator = EquivocationMonitor::from_env(dir.path(), None, true);
        assert_eq!(validator.is_enabled(), cfg!(feature = "phase-c-real-fleet"));
        let observer = EquivocationMonitor::from_env(dir.path(), None, false);
        assert!(!observer.is_enabled());
    }

    #[test]
    fn a_disabled_monitor_ignores_everything() {
        let mut monitor = EquivocationMonitor::disabled();
        let (a, b) = (header(10, 0, "a"), header(10, 0, "b"));
        let key = key(7);
        assert!(monitor.observe_header(&a, 9).is_empty());
        assert!(monitor.observe_header(&b, 9).is_empty());
        let (hash_a, sig_a) = signed(&key, VotePhase::Prepare, &a);
        let (hash_b, sig_b) = signed(&key, VotePhase::Prepare, &b);
        assert!(monitor
            .observe_vote(VotePhase::Prepare, &hash_a, &sig_a, None)
            .is_empty());
        assert!(monitor
            .observe_vote(VotePhase::Prepare, &hash_b, &sig_b, None)
            .is_empty());
        assert_eq!(monitor.cached_headers(), 0);
        assert_eq!(monitor.stats().votes_observed, 0);
    }

    #[test]
    fn conflicting_votes_become_saved_evidence_that_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let mut monitor = enabled_in(dir.path());
        let key = key(7);
        let (a, b) = (header(10, 0, "a"), header(10, 0, "b"));
        monitor.observe_header(&a, 9);
        monitor.observe_header(&b, 9);

        let (hash_a, sig_a) = signed(&key, VotePhase::Prepare, &a);
        let (hash_b, sig_b) = signed(&key, VotePhase::Prepare, &b);
        assert!(monitor
            .observe_vote(VotePhase::Prepare, &hash_a, &sig_a, None)
            .is_empty());
        let found = monitor.observe_vote(VotePhase::Prepare, &hash_b, &sig_b, None);
        assert_eq!(found.len(), 1);
        let evidence = &found[0];
        evidence.verify().unwrap();

        let saved = dir
            .path()
            .join(EVIDENCE_DIR)
            .join(format!("{}.json", evidence.evidence_id));
        assert!(saved.exists(), "evidence is written to disk");

        // A restarted node reloads and re-verifies it.
        let mut restarted = enabled_in(dir.path());
        assert_eq!(restarted.load_persisted(), 1);
        assert!(restarted.get(&evidence.evidence_id).is_some());
    }

    #[test]
    fn hybrid_double_votes_are_detected_saved_and_reloaded_under_the_height_rule() {
        let dir = tempfile::tempdir().unwrap();
        let key = common::crypto::SigningKey::hybrid_from_seeds(&[7; 32], &[107; 32]);
        let pq_pubkey = common::validator_signature::validator_mldsa44_pubkey_hex(&key);
        let hybrid_signed = |header: &BlockHeader| {
            let block_hash = header_hash(header);
            let message = consensus::pbft::pbft_signature_message("commit", &block_hash);
            let (signature, pq_signature) =
                common::validator_signature::sign_validator_message(&key, message.as_bytes());
            (
                block_hash,
                BlockSignature {
                    validator_id: "validator-1".into(),
                    pubkey: common::validator_signature::validator_ed25519_pubkey_hex(&key),
                    signature,
                    pq_signature,
                },
            )
        };
        let mut monitor = enabled_in(dir.path()).with_hybrid_activation_height(Some(10));
        let (a, b) = (header(10, 0, "a"), header(10, 0, "b"));
        monitor.observe_header(&a, 9);
        monitor.observe_header(&b, 9);
        let (hash_a, sig_a) = hybrid_signed(&a);
        let (hash_b, sig_b) = hybrid_signed(&b);

        // Without the certified ML-DSA-44 key a hybrid vote cannot be checked.
        assert!(monitor
            .observe_vote(VotePhase::Commit, &hash_a, &sig_a, None)
            .is_empty());
        assert_eq!(monitor.stats().votes_rejected, 1);

        assert!(monitor
            .observe_vote(VotePhase::Commit, &hash_a, &sig_a, pq_pubkey.as_deref())
            .is_empty());
        let found = monitor.observe_vote(VotePhase::Commit, &hash_b, &sig_b, pq_pubkey.as_deref());
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].version,
            consensus::slashing_relay::HYBRID_EVIDENCE_VERSION
        );
        found[0].verify_at(Some(10)).unwrap();

        // A restart with the same activation height reloads it; classical
        // rules refuse it.
        let mut restarted = enabled_in(dir.path()).with_hybrid_activation_height(Some(10));
        assert_eq!(restarted.load_persisted(), 1);
        let mut classical = enabled_in(dir.path());
        assert_eq!(classical.load_persisted(), 0);
    }

    #[test]
    fn a_vote_that_arrives_before_its_header_is_resolved_later() {
        let mut monitor = EquivocationMonitor::new(true, None);
        let key = key(7);
        let (a, b) = (header(10, 0, "a"), header(10, 0, "b"));
        monitor.observe_header(&a, 9);
        let (hash_a, sig_a) = signed(&key, VotePhase::Commit, &a);
        let (hash_b, sig_b) = signed(&key, VotePhase::Commit, &b);
        monitor.observe_vote(VotePhase::Commit, &hash_a, &sig_a, None);

        // The conflicting header has not been seen yet: the vote waits.
        assert!(monitor
            .observe_vote(VotePhase::Commit, &hash_b, &sig_b, None)
            .is_empty());
        assert_eq!(monitor.pending_votes(), 1);

        let found = monitor.observe_header(&b, 9);
        assert_eq!(found.len(), 1, "the waiting vote resolves into evidence");
        assert_eq!(monitor.pending_votes(), 0);
    }

    #[test]
    fn waiting_votes_expire() {
        let mut monitor = EquivocationMonitor::new(true, None);
        let key = key(7);
        let a = header(10, 0, "a");
        let (hash_a, sig_a) = signed(&key, VotePhase::Prepare, &a);
        let start = Instant::now();
        monitor.observe_vote_at(VotePhase::Prepare, &hash_a, &sig_a, None, start);
        assert_eq!(monitor.pending_votes(), 1);

        let later = start + PENDING_VOTE_TTL + Duration::from_secs(1);
        monitor.observe_header_at(&header(11, 0, "other"), 10, later);
        assert_eq!(monitor.pending_votes(), 0);
        assert_eq!(monitor.stats().votes_unresolved_dropped, 1);
    }

    #[test]
    fn headers_far_from_the_tip_are_ignored() {
        let mut monitor = EquivocationMonitor::new(true, None);
        monitor.observe_header(&header(1_000, 0, "ahead"), 10);
        monitor.observe_header(&header(1, 0, "behind"), 1_000);
        assert_eq!(monitor.cached_headers(), 0);
        assert_eq!(monitor.stats().headers_ignored, 2);

        monitor.observe_header(&header(11, 0, "next"), 10);
        assert_eq!(monitor.cached_headers(), 1);
    }

    /// Proposals are observed before they are validated, so any peer can send
    /// these headers; a gossip message may be 4 MiB.
    #[test]
    fn oversized_headers_are_not_cached() {
        let mut monitor = EquivocationMonitor::new(true, None);
        let huge = "x".repeat(MAX_HEADER_BYTES);
        let set: [fn(&mut BlockHeader, String); 6] = [
            |h, v| h.prev_hash = v,
            |h, v| h.merkle_root = v,
            |h, v| h.proposer_id = v,
            |h, v| h.validator_set_hash = v,
            |h, v| h.vrf_output = Some(v),
            |h, v| h.vrf_proof = Some(v),
        ];
        for (index, set_field) in set.iter().enumerate() {
            let mut oversized = header(11, 0, "big");
            set_field(&mut oversized, huge.clone());
            monitor.observe_header(&oversized, 10);
            assert_eq!(monitor.cached_headers(), 0, "field {index}");
        }
        assert_eq!(monitor.stats().headers_ignored, set.len() as u64);
    }

    /// The certificate is not part of the block hash, so the cache drops it and
    /// the evidence still verifies.
    #[test]
    fn view_change_certificates_are_not_kept() {
        let mut monitor = EquivocationMonitor::new(true, None);
        let key = key(7);
        let with_certificate = |tag: &str| {
            let mut header = header(10, 1, tag);
            header.view_change_certificate = vec![
                common::ViewChangeVote {
                    height: 10,
                    prev_hash: header.prev_hash.clone(),
                    new_view: 1,
                    validator_id: "validator-1".into(),
                    prepared: None,
                    signature: "00".repeat(MAX_HEADER_BYTES),
                };
                4
            ];
            header
        };
        let (a, b) = (with_certificate("a"), with_certificate("b"));
        monitor.observe_header(&a, 9);
        monitor.observe_header(&b, 9);
        let (hash_a, sig_a) = signed(&key, VotePhase::Commit, &a);
        let (hash_b, sig_b) = signed(&key, VotePhase::Commit, &b);
        monitor.observe_vote(VotePhase::Commit, &hash_a, &sig_a, None);
        let found = monitor.observe_vote(VotePhase::Commit, &hash_b, &sig_b, None);
        assert_eq!(found.len(), 1);
        found[0].verify().unwrap();
        assert!(found[0].header_a.view_change_certificate.is_empty());
        assert!(found[0].header_b.view_change_certificate.is_empty());
    }

    #[test]
    fn a_vote_for_a_malformed_hash_does_not_wait() {
        let mut monitor = EquivocationMonitor::new(true, None);
        let (hash, signature) = signed(&key(7), VotePhase::Commit, &header(10, 0, "a"));
        for malformed in [String::new(), hash[1..].to_string(), hash.repeat(1_000)] {
            monitor.observe_vote(VotePhase::Commit, &malformed, &signature, None);
        }
        assert_eq!(monitor.pending_votes(), 0);
        assert_eq!(monitor.stats().votes_rejected, 3);
        monitor.observe_vote(VotePhase::Commit, &hash, &signature, None);
        assert_eq!(monitor.pending_votes(), 1, "a real hash still waits");
    }

    /// Every offense is a synced file written under the node state lock, so one
    /// hostile validator must not be able to create them without limit.
    #[test]
    fn evidence_per_validator_is_limited_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let saved = || {
            std::fs::read_dir(dir.path().join(EVIDENCE_DIR))
                .unwrap()
                .count()
        };
        // Two conflicting COMMITs at each height, one offense per height.
        let offend =
            |monitor: &mut EquivocationMonitor, key: &SigningKey, heights: std::ops::Range<u64>| {
                for height in heights {
                    for tag in ["a", "b"] {
                        let header = header(height, 0, tag);
                        monitor.observe_header(&header, height);
                        let (hash, signature) = signed(key, VotePhase::Commit, &header);
                        monitor.observe_vote(VotePhase::Commit, &hash, &signature, None);
                    }
                }
            };
        let limit = MAX_EVIDENCE_PER_VALIDATOR;
        let mut monitor = enabled_in(dir.path());
        offend(&mut monitor, &key(7), 10..10 + limit as u64 + 5);
        assert_eq!(monitor.evidence_count(), limit);
        assert_eq!(saved(), limit);
        assert_eq!(monitor.stats().votes_skipped, 10);

        // Other validators are still watched.
        offend(&mut monitor, &key(8), 10..11);
        assert_eq!(monitor.evidence_count(), limit + 1);

        // A restart does not reset the limit.
        let mut restarted = enabled_in(dir.path());
        assert_eq!(restarted.load_persisted(), limit + 1);
        offend(&mut restarted, &key(7), 500..501);
        assert_eq!(restarted.evidence_count(), limit + 1);
        assert_eq!(saved(), limit + 1);
    }

    #[test]
    fn one_height_cannot_flood_the_header_cache() {
        let mut monitor = EquivocationMonitor::new(true, None);
        for index in 0..(MAX_HEADERS_PER_HEIGHT + 10) {
            monitor.observe_header(&header(11, 0, &format!("spam-{index}")), 10);
        }
        assert_eq!(monitor.cached_headers(), MAX_HEADERS_PER_HEIGHT);
        // A proposal at another height is still accepted.
        monitor.observe_header(&header(12, 0, "real"), 10);
        assert_eq!(monitor.cached_headers(), MAX_HEADERS_PER_HEIGHT + 1);
    }

    #[test]
    fn forged_votes_are_counted_and_ignored() {
        let mut monitor = EquivocationMonitor::new(true, None);
        let a = header(10, 0, "a");
        monitor.observe_header(&a, 9);
        let (hash_a, mut forged) = signed(&key(9), VotePhase::Prepare, &a);
        forged.pubkey = hex::encode(key(7).verifying_key().as_bytes());
        assert!(monitor
            .observe_vote(VotePhase::Prepare, &hash_a, &forged, None)
            .is_empty());
        assert_eq!(monitor.stats().votes_rejected, 1);
        assert_eq!(monitor.tracked_votes(), 0);
    }

    #[test]
    fn pruning_drops_old_headers_but_keeps_evidence() {
        let mut monitor = EquivocationMonitor::new(true, None);
        let key = key(7);
        let (a, b) = (header(10, 0, "a"), header(10, 0, "b"));
        monitor.observe_header(&a, 9);
        monitor.observe_header(&b, 9);
        let (hash_a, sig_a) = signed(&key, VotePhase::Prepare, &a);
        let (hash_b, sig_b) = signed(&key, VotePhase::Prepare, &b);
        monitor.observe_vote(VotePhase::Prepare, &hash_a, &sig_a, None);
        monitor.observe_vote(VotePhase::Prepare, &hash_b, &sig_b, None);
        assert_eq!(monitor.evidence_count(), 1);

        monitor.prune(10 + WINDOW_BEHIND + 1);
        assert_eq!(monitor.cached_headers(), 0);
        assert_eq!(monitor.tracked_votes(), 0);
        assert_eq!(monitor.evidence_count(), 1, "evidence outlives pruning");
    }

    #[test]
    fn tampered_saved_evidence_is_not_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let mut monitor = enabled_in(dir.path());
        let key = key(7);
        let (a, b) = (header(10, 0, "a"), header(10, 0, "b"));
        monitor.observe_header(&a, 9);
        monitor.observe_header(&b, 9);
        let (hash_a, sig_a) = signed(&key, VotePhase::Prepare, &a);
        let (hash_b, sig_b) = signed(&key, VotePhase::Prepare, &b);
        monitor.observe_vote(VotePhase::Prepare, &hash_a, &sig_a, None);
        let evidence = monitor
            .observe_vote(VotePhase::Prepare, &hash_b, &sig_b, None)
            .pop()
            .unwrap();

        let path = dir
            .path()
            .join(EVIDENCE_DIR)
            .join(format!("{}.json", evidence.evidence_id));
        let mut tampered = evidence.clone();
        tampered.height += 1;
        std::fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        std::fs::write(path.with_extension("txt"), b"not evidence").unwrap();

        let mut restarted = enabled_in(dir.path());
        assert_eq!(restarted.load_persisted(), 0);
        assert_eq!(restarted.evidence_count(), 0);
    }
}
