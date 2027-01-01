//! Where the L1 itself says an applicant was approved (R9.1 V07).
//!
//! The finality lag counts from the block that approved the application, so
//! that block has to come from the L1. A peer's transaction notice only helps
//! to find it, because any single active validator can sign a notice with a
//! false block number. The answer is always the Staking contract's own
//! `ValidatorApprovedByConsensus` event, and the L1 provider returns events
//! only when a majority of the configured endpoints agree on them.
//!
//! A validator that missed every notice searches the contract's events
//! instead, newest first, back to the time of the application.

use alloy::{
    primitives::{Address, TxHash, U256},
    providers::{Provider, RootProvider},
    rpc::types::{BlockTransactionsKind, Filter},
    sol_types::SolEvent,
};
use anyhow::Context;

use super::{now_ms, AttestationStore, L1TxRecord};
use crate::{
    rpc_failover::FailoverTransport,
    validator_set_sync::{eth_get_logs_block_chunk, IStakingEvents::ValidatorApprovedByConsensus},
};

/// `eth_getLogs` requests one admission tick may spend on searches. A longer
/// search continues on the next tick.
pub(super) const LOG_QUERIES_PER_TICK: usize = 4;
/// Pause before searching again when the contract has no approval event for
/// an active applicant, as after an emergency governance approval.
const SEARCH_AGAIN_AFTER_MS: i64 = 5 * 60 * 1_000;

/// The transaction and L1 block that approved an application.
#[derive(Clone, Copy, Debug)]
pub(super) struct L1Approval {
    tx_hash: TxHash,
    pub(super) block: u64,
}

impl L1Approval {
    pub(super) fn tx_hash(&self) -> String {
        self.tx_hash.to_string()
    }
}

/// What the L1 says about a transaction that may have approved an application.
pub(super) enum TxCheck {
    Approved(L1Approval),
    NotMined,
    Reverted,
    /// Mined, but it did not approve this application.
    Unrelated,
}

/// What this node already knows about an application's approval.
#[derive(Clone, Copy, Debug)]
pub(super) enum ApprovalLookup {
    /// The L1 reported this approval while `head` was its latest block.
    Found { approval: L1Approval, head: u64 },
    /// The event search found nothing above this block.
    ContinueAt(u64),
    /// The event search found nothing at all; search again after this time.
    PausedUntil(i64),
}

/// One application on the Staking contract.
pub(super) struct Application<'a> {
    pub(super) provider: &'a RootProvider<FailoverTransport>,
    pub(super) staking: Address,
    pub(super) applicant: Address,
    /// The contract's `appliedAt` time, which the approval signs as its nonce.
    pub(super) nonce: U256,
}

impl Application<'_> {
    fn applicant_key(&self) -> String {
        format!("0x{:040x}", self.applicant)
    }

    fn lookup_key(&self) -> String {
        format!("{}:0x{:x}", self.applicant_key(), self.nonce)
    }

    /// The approval event for this application in blocks `from..=to`.
    async fn approval_between(&self, from: u64, to: u64) -> anyhow::Result<Option<L1Approval>> {
        let filter = Filter::new()
            .address(self.staking)
            .event_signature(ValidatorApprovedByConsensus::SIGNATURE_HASH)
            .topic1(self.applicant.into_word())
            .from_block(from)
            .to_block(to);
        let logs = self
            .provider
            .get_logs(&filter)
            .await
            .context("could not read approval events")?;
        Ok(logs.iter().find_map(|log| {
            let event = log.log_decode::<ValidatorApprovedByConsensus>().ok()?;
            let matches = !log.removed
                && log.address() == self.staking
                && event.inner.validator == self.applicant
                && event.inner.nonce == self.nonce;
            let block = log.block_number.filter(|b| (from..=to).contains(b))?;
            matches.then_some(L1Approval {
                tx_hash: log.transaction_hash?,
                block,
            })
        }))
    }

    /// Whether `tx_hash` approved this application. The receipt only says
    /// which block to read the contract's events from.
    pub(super) async fn check_tx(&self, tx_hash: &str) -> anyhow::Result<TxCheck> {
        let Ok(tx_hash) = tx_hash.parse::<TxHash>() else {
            return Ok(TxCheck::Unrelated);
        };
        let receipt = self
            .provider
            .get_transaction_receipt(tx_hash)
            .await
            .context("could not read the approval receipt")?;
        let Some((receipt, block)) = receipt.and_then(|r| r.block_number.map(|block| (r, block)))
        else {
            return Ok(TxCheck::NotMined);
        };
        if !receipt.status() {
            return Ok(TxCheck::Reverted);
        }
        if receipt.to != Some(self.staking) {
            return Ok(TxCheck::Unrelated);
        }
        Ok(self
            .approval_between(block, block)
            .await?
            .map_or(TxCheck::Unrelated, TxCheck::Approved))
    }

    /// Finds the block that approved this application, or says why it is not
    /// known. It is read again whenever the L1 has a new head, so a reorg that
    /// moves the approval also moves the start of the finality lag.
    pub(super) async fn locate_approval(
        &self,
        store: &AttestationStore,
        head: Option<u64>,
        log_queries: &mut usize,
    ) -> Result<L1Approval, String> {
        let known = store.approval_lookup(&self.lookup_key()).await;
        if let (Some(ApprovalLookup::Found { approval, head: at }), Some(head)) = (known, head) {
            if at == head {
                return Ok(approval);
            }
        }
        let approval = self.read_approval(store, head, log_queries).await?;
        self.record_approval(store, &approval).await;
        if let Some(head) = head {
            let found = ApprovalLookup::Found { approval, head };
            store.set_approval_lookup(self.lookup_key(), found).await;
        }
        Ok(approval)
    }

    async fn read_approval(
        &self,
        store: &AttestationStore,
        head: Option<u64>,
        log_queries: &mut usize,
    ) -> Result<L1Approval, String> {
        let applicant = self.applicant_key();
        let confirmed = store
            .latest_confirmed_tx_record(&applicant, self.nonce)
            .await;
        let submitted = store.submitted_tx_records(&applicant, self.nonce).await;
        for record in confirmed.into_iter().chain(submitted) {
            match self.check_tx(&record.tx_hash).await {
                Ok(TxCheck::Approved(approval)) => return Ok(approval),
                Ok(TxCheck::Reverted) => store.close_tx_record(&record, "reverted").await,
                Ok(TxCheck::Unrelated) => store.close_tx_record(&record, "rejected").await,
                Ok(TxCheck::NotMined) => {}
                Err(error) => {
                    tracing::debug!(%applicant, "Approval transaction check failed: {error:#}");
                }
            }
        }
        self.search_events(store, head, log_queries).await
    }

    /// Searches the contract's events from `head` back to the application.
    async fn search_events(
        &self,
        store: &AttestationStore,
        head: Option<u64>,
        log_queries: &mut usize,
    ) -> Result<L1Approval, String> {
        const NOT_FOUND: &str = "Active on Sepolia, but the Staking contract has no consensus \
             approval event for this application, so it is not admitted automatically";
        let key = self.lookup_key();
        let mut to = match store.approval_lookup(&key).await {
            Some(ApprovalLookup::ContinueAt(block)) => block,
            Some(ApprovalLookup::PausedUntil(time)) if now_ms() < time => {
                return Err(NOT_FOUND.into());
            }
            _ => head.ok_or("Active on Sepolia; waiting for an L1 head to find the approval")?,
        };
        let failed = |error: anyhow::Error| {
            format!("Active on Sepolia, but the approval event search failed: {error:#}")
        };
        while *log_queries > 0 {
            *log_queries -= 1;
            let from = to.saturating_sub(eth_get_logs_block_chunk() - 1);
            if let Some(approval) = self.approval_between(from, to).await.map_err(failed)? {
                return Ok(approval);
            }
            // An approval cannot be older than the application it approves.
            if from == 0 || self.block_time(from).await.map_err(failed)? < self.nonce {
                let paused = ApprovalLookup::PausedUntil(now_ms() + SEARCH_AGAIN_AFTER_MS);
                store.set_approval_lookup(key, paused).await;
                return Err(NOT_FOUND.into());
            }
            to = from - 1;
            store
                .set_approval_lookup(key.clone(), ApprovalLookup::ContinueAt(to))
                .await;
        }
        Err(format!(
            "Active on Sepolia; searching for its approval event from L1 block #{to} down"
        ))
    }

    async fn block_time(&self, number: u64) -> anyhow::Result<U256> {
        let block = self
            .provider
            .get_block_by_number(number.into(), BlockTransactionsKind::Hashes)
            .await
            .context("could not read an L1 block")?
            .with_context(|| format!("L1 block #{number} is not available"))?;
        Ok(U256::from(block.header.timestamp))
    }

    /// Stores an approval that the L1 reported.
    pub(super) async fn record_approval(
        &self,
        store: &AttestationStore,
        approval: &L1Approval,
    ) -> L1TxRecord {
        let applicant = self.applicant_key();
        let record = store
            .record_approval(&applicant, self.nonce, approval)
            .await;
        store
            .update_timings(&applicant, |timings| {
                timings.l1_confirmed_at_ms = timings.l1_confirmed_at_ms.or(record.confirmed_at_ms);
            })
            .await;
        record
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use alloy::{
        primitives::{Address, TxHash, B256, U256},
        signers::local::PrivateKeySigner,
        sol_types::{SolCall, SolEvent, SolValue},
    };
    use axum::{extract::State, routing::post, Json, Router};
    use serde_json::{json, Value};

    use super::{ValidatorApprovedByConsensus, LOG_QUERIES_PER_TICK};
    use crate::consensus_admission::{
        accept_transition_gossip, auto_tick, broadcast_tx_notice, build_admission_status_report,
        now_ms,
        pq_enrollment::tests::{
            broadcast_topics, fixture_with_members, member, registration, registrations, Fixture,
        },
        IStakingAdmission, L1TxRecord, MAX_TX_RECORDS_PER_APPLICANT, PENDING_TX_GRACE_SECS,
        TRANSITION_TOPIC,
    };

    const STAKING: Address = Address::repeat_byte(0xaa);
    const APPLICANT: Address = Address::repeat_byte(5);
    const APPROVAL_TX: TxHash = TxHash::repeat_byte(0xc1);
    /// A mined, successful transaction that has nothing to do with admission.
    const UNRELATED_TX: TxHash = TxHash::repeat_byte(0xc2);
    const REVERTED_TX: TxHash = TxHash::repeat_byte(0xc3);
    /// Block of both transactions that approve nothing.
    const UNRELATED_BLOCK: u64 = 95;
    const FINALITY_LAG: u64 = 6;
    const BLOCK_SECS: u64 = 12;
    const PENDING: u8 = 1;
    const ACTIVE: u8 = 2;

    /// The parts of an L1 that an admission tick reads.
    struct L1 {
        head: u64,
        applicant_state: u8,
        applied_at: u64,
        /// Transaction and block that emitted `ValidatorApprovedByConsensus`.
        approval: Option<(TxHash, u64)>,
        /// Application that the event approved.
        approved_nonce: u64,
        /// Ranges asked for with `eth_getLogs`.
        log_queries: Vec<(u64, u64)>,
        approval_simulations: usize,
    }

    impl L1 {
        /// An applicant that applied at L1 block 90.
        fn new(applicant_state: u8, approval: Option<(TxHash, u64)>, head: u64) -> Self {
            Self {
                head,
                applicant_state,
                applied_at: 90 * BLOCK_SECS,
                approval,
                approved_nonce: 90 * BLOCK_SECS,
                log_queries: Vec::new(),
                approval_simulations: 0,
            }
        }

        fn answer(&mut self, method: &str, params: &Value) -> Result<Value, &'static str> {
            let hex = |value: u64| json!(format!("{value:#x}"));
            let block_param = |value: &Value| {
                u64::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
            };
            Ok(match method {
                "eth_chainId" => hex(31337),
                "eth_blockNumber" => hex(self.head),
                "eth_getBalance" => json!("0xde0b6b3a7640000"),
                "eth_call" => json!(self.call(&params[0])?),
                "eth_getTransactionReceipt" => {
                    let hash: TxHash = params[0].as_str().unwrap().parse().unwrap();
                    self.approval
                        .into_iter()
                        .chain([UNRELATED_TX, REVERTED_TX].map(|tx| (tx, UNRELATED_BLOCK)))
                        .find(|(mined, block)| *mined == hash && *block <= self.head)
                        .map_or(Value::Null, |(hash, block)| receipt(hash, block))
                }
                "eth_getLogs" => {
                    let from = block_param(&params[0]["fromBlock"]);
                    let to = block_param(&params[0]["toBlock"]);
                    self.log_queries.push((from, to));
                    self.approval
                        .into_iter()
                        .filter(|(_, block)| (from..=to.min(self.head)).contains(block))
                        .map(|(hash, block)| approval_log(hash, block, self.approved_nonce))
                        .collect()
                }
                "eth_getBlockByNumber" => block(block_param(&params[0])),
                other => panic!("the admission tick made an unexpected {other} request"),
            })
        }

        fn call(&mut self, request: &Value) -> Result<String, &'static str> {
            let input = request["input"].as_str().or(request["data"].as_str());
            let input = hex::decode(input.unwrap().trim_start_matches("0x")).unwrap();
            let selector: [u8; 4] = input[..4].try_into().unwrap();
            let word = |value: u64| U256::from(value).abi_encode();
            let output = match selector {
                IStakingAdmission::validatorsCall::SELECTOR => {
                    let account = Address::from_slice(&input[16..36]);
                    let (state, applied_at) = if account == APPLICANT {
                        (self.applicant_state, self.applied_at)
                    } else {
                        (ACTIVE, 0)
                    };
                    [100, u64::from(state), 0, 0, 0, applied_at]
                        .into_iter()
                        .flat_map(word)
                        .collect()
                }
                IStakingAdmission::activeValidatorCountCall::SELECTOR => word(1),
                IStakingAdmission::validatorSetEpochCall::SELECTOR => word(4),
                IStakingAdmission::RULE_SET_VERSIONCall::SELECTOR => word(1),
                IStakingAdmission::minValidatorStakeCall::SELECTOR => word(100),
                IStakingAdmission::APPLICATION_TIMEOUTCall::SELECTOR => word(7 * 24 * 60 * 60),
                IStakingAdmission::consensusNonceUsedCall::SELECTOR => word(0),
                IStakingAdmission::approveByConsensusCall::SELECTOR => {
                    self.approval_simulations += 1;
                    return Err("execution reverted");
                }
                other => panic!("the admission tick called an unexpected selector {other:02x?}"),
            };
            Ok(format!("0x{}", hex::encode(output)))
        }
    }

    fn block_hash(number: u64) -> B256 {
        B256::from(U256::from(number + 1))
    }

    fn receipt(hash: TxHash, block: u64) -> Value {
        json!({
            "transactionHash": hash,
            "transactionIndex": "0x0",
            "blockHash": block_hash(block),
            "blockNumber": format!("{block:#x}"),
            "from": Address::repeat_byte(1),
            "to": STAKING,
            "cumulativeGasUsed": "0x5208",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x1",
            "contractAddress": null,
            "logs": [],
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "status": if hash == REVERTED_TX { "0x0" } else { "0x1" },
            "type": "0x2",
        })
    }

    fn approval_log(hash: TxHash, block: u64, nonce: u64) -> Value {
        json!({
            "address": STAKING,
            "topics": [ValidatorApprovedByConsensus::SIGNATURE_HASH, APPLICANT.into_word()],
            "data": format!(
                "0x{}",
                hex::encode((U256::from(nonce), U256::from(3)).abi_encode())
            ),
            "blockHash": block_hash(block),
            "blockNumber": format!("{block:#x}"),
            "transactionHash": hash,
            "transactionIndex": "0x0",
            "logIndex": "0x0",
            "removed": false,
        })
    }

    fn block(number: u64) -> Value {
        json!({
            "number": format!("{number:#x}"),
            "hash": block_hash(number),
            "parentHash": B256::ZERO,
            "sha3Uncles": B256::ZERO,
            "miner": Address::ZERO,
            "stateRoot": B256::ZERO,
            "transactionsRoot": B256::ZERO,
            "receiptsRoot": B256::ZERO,
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "difficulty": "0x0",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x0",
            "timestamp": format!("{:#x}", number * BLOCK_SECS),
            "extraData": "0x",
            "mixHash": B256::ZERO,
            "nonce": "0x0000000000000000",
            "baseFeePerGas": "0x1",
            "size": "0x200",
            "transactions": [],
            "uncles": [],
        })
    }

    async fn serve(l1: L1) -> (String, Arc<Mutex<L1>>) {
        async fn handle(State(l1): State<Arc<Mutex<L1>>>, Json(call): Json<Value>) -> Json<Value> {
            let answer = l1
                .lock()
                .unwrap()
                .answer(call["method"].as_str().unwrap(), &call["params"]);
            let (field, value) = match answer {
                Ok(result) => ("result", result),
                Err(message) => ("error", json!({ "code": 3, "message": message })),
            };
            Json(json!({ "jsonrpc": "2.0", "id": call["id"], field: value }))
        }
        let l1 = Arc::new(Mutex::new(l1));
        let app = Router::new()
            .route("/", post(handle))
            .with_state(Arc::clone(&l1));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, l1)
    }

    /// What one admission tick of validator-1 did about the applicant.
    #[derive(Debug)]
    struct Tick {
        /// Signed the validator-set transition that admits the applicant.
        admitted: bool,
        stage: String,
        reason: String,
        confirmed_block: Option<u64>,
        log_queries: usize,
    }

    struct Node {
        fixture: Fixture,
        l1: Arc<Mutex<L1>>,
    }

    impl Node {
        async fn new(l1: L1) -> Self {
            let signer = PrivateKeySigner::from_slice(&[7; 32]).unwrap();
            let mut members: Vec<_> = (1..=4).map(member).collect();
            members[0].eth_address = format!("0x{:040x}", signer.address());
            let fixture =
                fixture_with_members(members, registrations([registration(&member(5), None)]));
            let (url, l1) = serve(l1).await;
            {
                let mut state = fixture.state.write().await;
                state.config.eth_rpc_url = url;
                state.config.staking_addr = STAKING.to_string();
            }
            fixture
                .store
                .set_admission_signer_override(Some(Some(hex::encode([7; 32]))))
                .await;
            fixture
                .store
                .set_finality_lag_override(Some(FINALITY_LAG))
                .await;
            Self { fixture, l1 }
        }

        /// Delivers a notice that validator-2, an active validator, signed.
        async fn receive_notice(&self, tx_hash: TxHash, status: &str, confirmed: Option<u64>) {
            let applied_at = self.l1.lock().unwrap().applied_at;
            let (sender, mut rx) = tokio::sync::mpsc::channel(1);
            let record = L1TxRecord {
                applicant: format!("0x{APPLICANT:040x}"),
                nonce: format!("{applied_at:#x}"),
                validator_set_epoch: "0x4".into(),
                tx_hash: tx_hash.to_string(),
                status: status.into(),
                confirmed_block: confirmed,
                ..Default::default()
            };
            let p2p = crate::p2p::P2PHandle { sender };
            broadcast_tx_notice(&p2p, "validator-2", &hex::encode([2; 32]), &record)
                .await
                .unwrap();
            let Some(crate::p2p::P2PCommand::Broadcast { data, .. }) = rx.recv().await else {
                panic!("the notice was not broadcast");
            };
            accept_transition_gossip(&self.fixture.store, &self.fixture.state, &data)
                .await
                .unwrap();
        }

        async fn tick(&mut self) -> Tick {
            let f = &mut self.fixture;
            let queries_before = self.l1.lock().unwrap().log_queries.len();
            auto_tick(&f.state, &f.store, &f.p2p).await.unwrap();
            let report = build_admission_status_report(&f.state, &f.store, None, None).await;
            let view = report
                .applicants
                .into_iter()
                .find(|view| view.node_id == "validator-5")
                .unwrap();
            Tick {
                admitted: broadcast_topics(&mut f.rx).contains(&TRANSITION_TOPIC.to_owned()),
                stage: view.stage,
                reason: view.stage_reason,
                confirmed_block: view.l1_confirmed_block,
                log_queries: self.l1.lock().unwrap().log_queries.len() - queries_before,
            }
        }

        async fn assert_waits_for_finality(&mut self, depth: u64) {
            let tick = self.tick().await;
            assert!(!tick.admitted, "{tick:?}");
            assert_eq!(tick.stage, "waiting_l1_finality", "{tick:?}");
            assert!(
                tick.reason
                    .contains(&format!("finality lag ({depth}/{FINALITY_LAG} blocks)")),
                "{tick:?}"
            );
        }

        fn set_head(&self, head: u64) {
            self.l1.lock().unwrap().head = head;
        }
    }

    #[tokio::test]
    async fn a_false_confirmation_block_does_not_pass_the_finality_gate() {
        let mut node = Node::new(L1::new(ACTIVE, Some((APPROVAL_TX, 100)), 101)).await;
        node.receive_notice(APPROVAL_TX, "confirmed", Some(0)).await;
        node.assert_waits_for_finality(1).await;

        node.set_head(105);
        node.assert_waits_for_finality(5).await;

        node.set_head(106);
        let tick = node.tick().await;
        assert!(tick.admitted, "{tick:?}");
        assert_eq!(tick.confirmed_block, Some(100));
    }

    #[tokio::test]
    async fn an_unrelated_transaction_is_not_taken_for_the_approval() {
        for tx_hash in [UNRELATED_TX, REVERTED_TX] {
            let mut node = Node::new(L1::new(ACTIVE, Some((APPROVAL_TX, 100)), 101)).await;
            node.receive_notice(tx_hash, "confirmed", Some(UNRELATED_BLOCK))
                .await;
            node.assert_waits_for_finality(1).await;
            assert_eq!(node.tick().await.confirmed_block, Some(100));
        }
    }

    #[tokio::test]
    async fn a_validator_that_missed_every_notice_finds_the_approval_on_l1() {
        let mut node = Node::new(L1::new(ACTIVE, Some((APPROVAL_TX, 100)), 105)).await;
        node.assert_waits_for_finality(5).await;

        node.set_head(106);
        let tick = node.tick().await;
        assert!(tick.admitted, "{tick:?}");
        assert_eq!(tick.confirmed_block, Some(100));
    }

    #[tokio::test]
    async fn a_reorg_that_moves_the_approval_restarts_the_finality_lag() {
        let mut node = Node::new(L1::new(ACTIVE, Some((APPROVAL_TX, 100)), 104)).await;
        node.receive_notice(APPROVAL_TX, "confirmed", Some(100))
            .await;
        node.assert_waits_for_finality(4).await;

        node.l1.lock().unwrap().approval = Some((APPROVAL_TX, 105));
        node.set_head(106);
        node.assert_waits_for_finality(1).await;
    }

    #[tokio::test]
    async fn a_false_notice_does_not_stop_the_approval_from_being_submitted() {
        for tx_hash in [UNRELATED_TX, REVERTED_TX] {
            let mut l1 = L1::new(PENDING, None, 101);
            l1.applied_at = u64::try_from(now_ms() / 1_000).unwrap() - 60;
            let node = Node::new(l1).await;
            node.receive_notice(tx_hash, "confirmed", Some(UNRELATED_BLOCK))
                .await;
            let f = &node.fixture;
            let _ = auto_tick(&f.state, &f.store, &f.p2p).await;
            assert_eq!(node.l1.lock().unwrap().approval_simulations, 1);
        }
    }

    #[tokio::test]
    async fn repeated_notices_do_not_extend_the_wait_for_a_pending_transaction() {
        let mut l1 = L1::new(PENDING, None, 101);
        l1.applied_at = u64::try_from(now_ms() / 1_000).unwrap() - 60;
        let node = Node::new(l1).await;
        let f = &node.fixture;
        node.receive_notice(TxHash::repeat_byte(0xd1), "submitted", None)
            .await;
        auto_tick(&f.state, &f.store, &f.p2p).await.unwrap();
        assert_eq!(
            node.l1.lock().unwrap().approval_simulations,
            0,
            "a transaction another validator just sent gets time to be mined"
        );

        for record in f.store.inner.lock().await.tx_records.values_mut() {
            record.submitted_at_ms -= (PENDING_TX_GRACE_SECS + 1) * 1_000;
        }
        node.receive_notice(TxHash::repeat_byte(0xd2), "submitted", None)
            .await;
        let _ = auto_tick(&f.state, &f.store, &f.p2p).await;
        assert_eq!(node.l1.lock().unwrap().approval_simulations, 1);
    }

    #[tokio::test]
    async fn an_approval_is_read_again_only_when_the_l1_head_moves() {
        let mut node = Node::new(L1::new(ACTIVE, Some((APPROVAL_TX, 100)), 106)).await;
        assert_eq!(node.tick().await.log_queries, 1);
        assert_eq!(node.tick().await.log_queries, 0);
        node.set_head(107);
        let tick = node.tick().await;
        assert!(tick.admitted, "{tick:?}");
        assert_eq!(tick.log_queries, 1);
    }

    #[tokio::test]
    async fn a_long_event_search_is_spread_over_several_ticks() {
        let mut l1 = L1::new(ACTIVE, Some((APPROVAL_TX, 1_000)), 95_000);
        l1.applied_at = 900 * BLOCK_SECS;
        l1.approved_nonce = l1.applied_at;
        let mut node = Node::new(l1).await;
        for _ in 0..2 {
            let tick = node.tick().await;
            assert!(!tick.admitted, "{tick:?}");
            assert_eq!(tick.stage, "waiting_l1_finality", "{tick:?}");
            assert_eq!(tick.log_queries, LOG_QUERIES_PER_TICK);
        }
        let tick = node.tick().await;
        assert!(tick.admitted, "{tick:?}");
        assert_eq!(tick.confirmed_block, Some(1_000));

        let queries = node.l1.lock().unwrap().log_queries.clone();
        assert_eq!(queries.first(), Some(&(85_001, 95_000)));
        assert_eq!(queries.last(), Some(&(0, 5_000)));
        assert!(
            queries.windows(2).all(|pair| pair[1].1 + 1 == pair[0].0),
            "the search must not skip a block: {queries:?}"
        );
    }

    #[tokio::test]
    async fn an_applicant_without_an_approval_event_is_not_admitted() {
        let without_event = L1::new(ACTIVE, None, 50_000);
        let mut earlier_application = L1::new(ACTIVE, Some((APPROVAL_TX, 49_000)), 50_000);
        earlier_application.approved_nonce -= 1;
        for mut l1 in [without_event, earlier_application] {
            // The search ends at the application, not at the first L1 block.
            l1.applied_at = 45_000 * BLOCK_SECS;
            let mut node = Node::new(l1).await;
            let tick = node.tick().await;
            assert!(!tick.admitted, "{tick:?}");
            assert_eq!(tick.stage, "waiting_l1_finality", "{tick:?}");
            assert!(
                tick.reason.contains("no consensus approval event"),
                "{tick:?}"
            );
            assert_eq!(tick.log_queries, 1);

            let next = node.tick().await;
            assert!(!next.admitted, "{next:?}");
            assert_eq!(next.log_queries, 0, "the search pauses before it repeats");
        }
    }

    #[tokio::test]
    async fn a_confirmation_stored_by_an_older_version_is_checked_on_l1() {
        let mut node = Node::new(L1::new(ACTIVE, Some((APPROVAL_TX, 100)), 101)).await;
        for (epoch, tx_hash, block) in [("0x4", APPROVAL_TX, 0), ("0x3", UNRELATED_TX, 99)] {
            let record = L1TxRecord {
                applicant: format!("0x{APPLICANT:040x}"),
                nonce: format!("{:#x}", 90 * BLOCK_SECS),
                validator_set_epoch: epoch.into(),
                tx_hash: tx_hash.to_string(),
                status: "confirmed".into(),
                confirmed_block: Some(block),
                ..Default::default()
            };
            node.fixture.store.upsert_tx_record(record).await;
        }
        node.assert_waits_for_finality(1).await;
        assert_eq!(node.tick().await.confirmed_block, Some(100));
    }

    #[tokio::test]
    async fn peers_cannot_grow_the_transaction_records_without_limit() {
        let node = Node::new(L1::new(PENDING, None, 101)).await;
        for applied_at in 1..=2 * MAX_TX_RECORDS_PER_APPLICANT {
            node.l1.lock().unwrap().applied_at = applied_at as u64;
            node.receive_notice(UNRELATED_TX, "submitted", None).await;
        }
        let store = &node.fixture.store;
        assert_eq!(
            store.inner.lock().await.tx_records.len(),
            MAX_TX_RECORDS_PER_APPLICANT
        );

        // A notice about a wallet that never registered is not kept at all.
        store.inner.lock().await.tx_records.clear();
        let mut state = node.fixture.state.write().await;
        state.validator_registrations.clear();
        drop(state);
        node.receive_notice(UNRELATED_TX, "submitted", None).await;
        assert!(store.inner.lock().await.tx_records.is_empty());
    }
}
