//! Chain-derived inputs of a package's evidence digest (HI-12).
//!
//! A vote counts toward the quorum only with an identical evidence digest,
//! risk band and disposition, so every validator has to analyse a publication
//! against the same publisher history and the same previous version. Reading
//! those at the local tip splits honest votes whenever two validators are a
//! block apart.
//!
//! They are read as of the last block before [`reference_time`] instead. The
//! publisher signs the times it is derived from, so it is the same everywhere,
//! and it lies far enough in the past that no live block can still be added
//! behind it. A validator that has not synced that far may still compute
//! another digest; its vote then does not count.

use anyhow::Result;
use chrono::{DateTime, Utc};
use common::{PackageManifest, PublishRequest};
use validator::reputation::PublisherReputationSnapshot;

use crate::block_time::MAX_LIVE_BLOCK_CLOCK_SKEW_SECS;
use crate::chain_store::ChainStore;
use crate::package_admission::{
    MAX_PUBLISHER_PROOF_CLOCK_SKEW_SECS, MAX_PUBLISHER_PROOF_LIFETIME_SECS,
};

/// Allowance for a block to be finalized and to reach every validator.
const PROPAGATION_SECS: i64 = 240;

/// Distance from the signed time to the reference (ten minutes): the request
/// may be dated ahead of the clock, and so may a live block.
const SETTLE_SECS: i64 =
    MAX_PUBLISHER_PROOF_CLOCK_SKEW_SECS + MAX_LIVE_BLOCK_CLOCK_SKEW_SECS + PROPAGATION_SECS;

/// Chain state a validator feeds into the analysis of one publication.
#[derive(Debug, Clone)]
pub struct EvidenceInputs {
    /// Height the chain state below was read at.
    pub height: u64,
    /// `None` for a publisher with no history at `height`.
    pub reputation: Option<PublisherReputationSnapshot>,
    /// Manifest of the latest verified version at `height`.
    pub previous_manifest: Option<PackageManifest>,
}

/// Time up to which chain state counts for `req`.
///
/// Admission bounds the signed expiry to [`MAX_PUBLISHER_PROOF_LIFETIME_SECS`]
/// from now but sets no lower bound on `submitted_at`. Taking the later of the
/// two keeps a backdated request from reaching more than about a day behind a
/// revocation.
pub fn reference_time(req: &PublishRequest) -> DateTime<Utc> {
    let earliest_issue = i64::try_from(req.publisher_expires_at)
        .unwrap_or(0)
        .saturating_sub(MAX_PUBLISHER_PROOF_LIFETIME_SECS);
    let issued_at = req.submitted_at.timestamp().max(earliest_issue);
    DateTime::from_timestamp(issued_at.saturating_sub(SETTLE_SECS), 0).unwrap_or_default()
}

/// Read the publisher's history and the previous version for `req` from the
/// chain state every validator agrees on.
pub fn evidence_inputs(chain: &ChainStore, req: &PublishRequest) -> Result<EvidenceInputs> {
    let reference = reference_time(req);
    let height = chain.height_at_or_before(reference)?;
    let reputation = chain
        .publisher_stats_as_of(&req.publisher_pubkey, height)?
        .map(|stats| PublisherReputationSnapshot {
            total_packages: stats.total_packages,
            verified_count: stats.verified_count,
            revoked_count: stats.revoked_count,
            stake_wei: stats.stake_wei,
            account_age_days: stats.account_age_days_at(reference),
            revoked_pgp_fps: Vec::new(),
        });
    let previous_manifest =
        chain.verified_manifest_as_of(&req.id.ecosystem, &req.id.name, height)?;
    Ok(EvidenceInputs {
        height,
        reputation,
        previous_manifest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use common::{
        merkle_root, AnalysisCommittee, Block, BlockHeader, ChainRecord, PackageId, PackageStatus,
        Transaction, ValidatorSignature, ValidatorVote,
    };
    use consensus::evidence_votes::{aggregate_evidence_votes, EvidenceVoteOutcome};
    use validator::{
        bundle::AnalysisBundleSet, report::ValidationReport, risk::RiskAggregator,
        sandbox::SandboxMetrics, sandbox::SandboxResult,
    };

    const DAY: i64 = 86_400;
    const PUBLISHER: &str = "publisher-a";

    /// One validator's chain, with block times given in seconds after genesis.
    struct Node {
        _dir: tempfile::TempDir,
        store: ChainStore,
        start: DateTime<Utc>,
    }

    impl Node {
        /// Three packages published by `PUBLISHER` on days 1 to 3.
        fn with_history() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = ChainStore::open(dir.path()).expect("open store");
            let start = store
                .get_block_by_height(0)
                .expect("read genesis")
                .expect("genesis")
                .header
                .timestamp;
            let node = Self {
                _dir: dir,
                store,
                start,
            };
            node.commit(DAY, vec![publish("lib", "1.0.0", &["api.example"])]);
            node.commit(2 * DAY, vec![publish("tool", "1.0.0", &[])]);
            node.commit(3 * DAY, vec![publish("extra", "1.0.0", &[])]);
            node
        }

        fn commit(&self, at_secs: i64, transactions: Vec<Transaction>) {
            let tip = self.store.tip_height().expect("tip");
            let parent = self
                .store
                .get_block_by_height(tip)
                .expect("read parent")
                .expect("parent");
            self.store
                .insert_block(&Block {
                    header: BlockHeader {
                        height: tip + 1,
                        prev_hash: parent.hash(),
                        merkle_root: merkle_root(&transactions),
                        proposer_id: "evidence-inputs-test".into(),
                        timestamp: self.start + Duration::seconds(at_secs),
                        validator_set_hash: "test".into(),
                        vrf_output: None,
                        vrf_proof: None,
                        view_number: 0,
                        view_change_certificate: vec![],
                        status_root: None,
                    },
                    transactions,
                    pbft_signatures: vec![],
                })
                .expect("insert block");
        }

        /// `npm:lib@1.2.0`, signed `at_secs` after genesis for one hour.
        fn request(&self, publisher: &str, at_secs: i64) -> PublishRequest {
            let submitted_at = self.start + Duration::seconds(at_secs);
            PublishRequest {
                id: PackageId::new("npm", "lib", "1.2.0"),
                content_hash: common::sha256_hex(b"lib-1.2.0"),
                publisher_pubkey: publisher.into(),
                manifest: manifest(&["api.example", "cdn.example"]),
                submitted_at,
                publisher_expires_at: u64::try_from(submitted_at.timestamp() + 3_600)
                    .expect("expiry"),
                ..PublishRequest::default()
            }
        }

        fn inputs(&self, request: &PublishRequest) -> EvidenceInputs {
            evidence_inputs(&self.store, request).expect("evidence inputs")
        }

        /// The vote this validator casts, scored by the real risk stage.
        fn vote(&self, validator_id: &str, request: &PublishRequest) -> ValidatorSignature {
            let inputs = self.inputs(request);
            let reputation = validator::reputation::assess_publisher_from_snapshot(
                &request.publisher_pubkey,
                inputs.reputation.as_ref(),
            );
            let mut report = ValidationReport::new(request.id.clone());
            report.apply_diff(validator::diff::analyze(
                &request.manifest,
                &SandboxResult {
                    findings: vec![],
                    observed_network_hosts: vec![],
                    observed_fs_writes: vec![],
                    observed_process_spawns: vec![],
                    kernel_graph: None,
                    metrics: SandboxMetrics {
                        engine_used: "test".into(),
                        wall_time_ms: 0,
                        exit_code: 0,
                        observations_count: 0,
                        findings_count: 0,
                    },
                },
                inputs.previous_manifest.as_ref(),
                None,
            ));
            let bundles = AnalysisBundleSet::default();
            let risk = RiskAggregator::default().summarize(
                &request.id,
                &report.findings,
                report.deterministic_score,
                0.0,
                0.0,
                None,
                &bundles,
                &reputation,
            );
            ValidatorSignature {
                validator_id: validator_id.into(),
                validator_pubkey: format!("pubkey-{validator_id}"),
                vote: ValidatorVote::Approve,
                ml_model_version: "creg-detect-v1.0.0".into(),
                analysis_bundles: bundles.to_refs(),
                evidence_digest: risk.evidence_digest.clone(),
                deterministic_risk: risk.to_common_summary(),
                is_mandatory: true,
                ..ValidatorSignature::default()
            }
        }
    }

    fn manifest(hosts: &[&str]) -> PackageManifest {
        PackageManifest {
            allowed_network_hosts: hosts.iter().map(|host| host.to_string()).collect(),
            ..PackageManifest::default()
        }
    }

    fn publish(name: &str, version: &str, hosts: &[&str]) -> Transaction {
        Transaction::Publish(ChainRecord {
            id: PackageId::new("npm", name, version),
            content_hash: common::sha256_hex(format!("{name}@{version}").as_bytes()),
            publisher_pubkey: PUBLISHER.into(),
            status: PackageStatus::Verified,
            manifest: Some(manifest(hosts)),
            ..ChainRecord::default()
        })
    }

    fn revoke(canonical: &str) -> Transaction {
        Transaction::Revoke {
            package_canonical: canonical.into(),
            reason: "malicious".into(),
            revoked_by: "validator-1".into(),
            evidence_hash: "e".into(),
        }
    }

    fn rotate(old: &str, new: &str, at: DateTime<Utc>) -> Transaction {
        Transaction::RotatePublisherKey {
            canonical_prefix: "npm:".into(),
            old_pubkey: old.into(),
            new_pubkey: new.into(),
            sig_from_old: String::new(),
            sig_from_new: String::new(),
            timestamp: at,
            nonce: 1,
        }
    }

    fn counts(inputs: &EvidenceInputs) -> Option<(u32, u32, u32, u32)> {
        inputs.reputation.as_ref().map(|rep| {
            (
                rep.total_packages,
                rep.verified_count,
                rep.revoked_count,
                rep.account_age_days,
            )
        })
    }

    fn hosts(inputs: &EvidenceInputs) -> Option<Vec<String>> {
        inputs
            .previous_manifest
            .as_ref()
            .map(|manifest| manifest.allowed_network_hosts.clone())
    }

    /// HI-12: four honest validators, two of which already hold blocks the
    /// other two have not received, must still agree on the exact digest.
    #[test]
    fn validators_at_different_tips_reach_quorum_on_the_exact_digest() {
        let behind = Node::with_history();
        let ahead = Node::with_history();
        ahead.commit(
            40 * DAY - 30,
            vec![publish("lib", "1.1.0", &["api.example", "cdn.example"])],
        );
        ahead.commit(40 * DAY + 5, vec![revoke("npm:extra@1.0.0")]);
        let request = behind.request(PUBLISHER, 40 * DAY);

        let votes = [
            behind.vote("v1", &request),
            behind.vote("v2", &request),
            ahead.vote("v3", &request),
            ahead.vote("v4", &request),
        ];
        assert_eq!(
            votes[0].evidence_digest, votes[2].evidence_digest,
            "honest validators at different tips must produce one evidence digest"
        );
        let committee = AnalysisCommittee {
            size: 4,
            effective_size: 4,
            members: ["v1", "v2", "v3", "v4"].map(String::from).to_vec(),
            ..AnalysisCommittee::default()
        };
        assert!(matches!(
            aggregate_evidence_votes(&votes, &committee),
            Some(EvidenceVoteOutcome::Verified(_))
        ));
    }

    #[test]
    fn blocks_that_may_not_have_arrived_everywhere_are_ignored() {
        let node = Node::with_history();
        node.commit(
            40 * DAY - 30,
            vec![publish("lib", "1.1.0", &["late.example"])],
        );
        node.commit(40 * DAY + 5, vec![revoke("npm:extra@1.0.0")]);

        let inputs = node.inputs(&node.request(PUBLISHER, 40 * DAY));

        assert_eq!(inputs.height, 3);
        assert_eq!(counts(&inputs), Some((3, 3, 0, 38)));
        assert_eq!(hosts(&inputs), Some(vec!["api.example".to_string()]));
    }

    #[test]
    fn settled_revocations_and_versions_still_count() {
        let node = Node::with_history();
        node.commit(20 * DAY, vec![revoke("npm:extra@1.0.0")]);
        node.commit(30 * DAY, vec![publish("lib", "1.1.0", &["cdn.example"])]);
        node.commit(31 * DAY, vec![publish("lib", "1.1.1", &["bad.example"])]);
        node.commit(32 * DAY, vec![revoke("npm:lib@1.1.1")]);

        let inputs = node.inputs(&node.request(PUBLISHER, 40 * DAY));

        assert_eq!(inputs.height, 7);
        assert_eq!(counts(&inputs), Some((5, 3, 2, 38)));
        assert_eq!(hosts(&inputs), Some(vec!["cdn.example".to_string()]));
    }

    /// A publisher signs `submitted_at`, so it must not be able to name a
    /// time before its own revocations.
    #[test]
    fn a_backdated_request_cannot_hide_a_revocation() {
        let node = Node::with_history();
        node.commit(20 * DAY, vec![revoke("npm:extra@1.0.0")]);
        let mut request = node.request(PUBLISHER, 40 * DAY);
        let honest = node.inputs(&request);
        request.submitted_at = node.start + Duration::seconds(10 * DAY);

        let backdated = node.inputs(&request);

        assert_eq!(counts(&honest).expect("history").2, 1);
        assert_eq!(counts(&backdated).expect("history").2, 1);
        assert_eq!(backdated.height, honest.height);
        let oldest = i64::try_from(request.publisher_expires_at).expect("expiry") - 25 * 3_600;
        assert!(reference_time(&request).timestamp() >= oldest);
    }

    /// A key rotation the other validators may not have seen must not move the
    /// publisher's history, for either key.
    #[test]
    fn a_recent_key_rotation_does_not_move_history() {
        let behind = Node::with_history();
        let ahead = Node::with_history();
        ahead.commit(
            40 * DAY - 30,
            vec![rotate(
                PUBLISHER,
                "publisher-b",
                ahead.start + Duration::seconds(40 * DAY - 30),
            )],
        );
        for publisher in [PUBLISHER, "publisher-b"] {
            let request = behind.request(publisher, 40 * DAY);
            assert_eq!(
                counts(&behind.inputs(&request)),
                counts(&ahead.inputs(&request)),
                "{publisher}"
            );
        }

        // Once it is settled, the history follows the new key.
        let later = ahead.request("publisher-b", 41 * DAY);
        assert_eq!(counts(&ahead.inputs(&later)), Some((3, 3, 0, 39)));
        let old = ahead.request(PUBLISHER, 41 * DAY);
        assert_eq!(counts(&ahead.inputs(&old)), None);
    }

    #[test]
    fn the_previous_manifest_comes_from_the_same_package() {
        let node = Node::with_history();
        node.commit(
            10 * DAY,
            vec![publish("library", "9.0.0", &["other.example"])],
        );

        let inputs = node.inputs(&node.request(PUBLISHER, 40 * DAY));

        assert_eq!(hosts(&inputs), Some(vec!["api.example".to_string()]));
    }

    /// Before activation a version can be published again; the baseline is the
    /// manifest that was on chain at the reference height.
    #[test]
    fn a_later_republication_does_not_replace_the_baseline_manifest() {
        let node = Node::with_history();
        node.commit(
            40 * DAY - 30,
            vec![publish("lib", "1.0.0", &["replaced.example"])],
        );

        let inputs = node.inputs(&node.request(PUBLISHER, 40 * DAY));

        assert_eq!(hosts(&inputs), Some(vec!["api.example".to_string()]));
    }
}
