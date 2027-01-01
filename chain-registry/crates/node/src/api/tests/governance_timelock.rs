//! Governance writes and reads against both contract generations: with the
//! execution delay, and without it (R7 and R9.1, which cannot be upgraded).

use super::route_c::{governance_write_app, TEST_GOVERNANCE_KEY};
use super::*;
use std::{str::FromStr, sync::Mutex as StdMutex};

const EXECUTE_AFTER: u64 = 1_800_000_000;
const EXPIRES_AT: u64 = EXECUTE_AFTER + 14 * 24 * 3600;

const PENDING: u64 = 0;
const EXECUTED: u64 = 1;
const QUEUED: u64 = 3;

fn selector(signature: &str) -> String {
    hex::encode(&alloy::primitives::keccak256(signature.as_bytes())[..4])
}

fn words(values: &[u64]) -> String {
    values.iter().map(|v| format!("{v:064x}")).collect()
}

/// What the simulated `execute` call answers.
#[derive(Clone, Copy, PartialEq)]
enum Execute {
    Succeeds,
    TooEarly,
    Expired,
    CallFails,
}

#[derive(Clone)]
struct MockGovernance {
    status: u64,
    /// `None`: the contract predates the delay. `Some(false)`: the RPC is failing.
    timelock: Option<bool>,
    execute: Execute,
    /// Calldata of every transaction the node tried to send.
    sent: Arc<StdMutex<Vec<String>>>,
}

impl MockGovernance {
    fn new(status: u64, timelock: Option<bool>, execute: Execute) -> Self {
        Self {
            status,
            timelock,
            execute,
            sent: Arc::default(),
        }
    }

    fn sent(&self) -> Vec<String> {
        self.sent.lock().unwrap().clone()
    }

    fn eth_call(&self, from: Option<&str>, data: &str) -> Result<String, Value> {
        let reverted = |data: String| serde_json::json!({"code": 3, "message": "execution reverted", "data": format!("0x{data}")});
        let called = |signature: &str| data.starts_with(&selector(signature));
        if called("isSigner(address)") {
            return Ok(words(&[1]));
        }
        if called("proposalCount()") {
            return Ok(words(&[1]));
        }
        if called("threshold()") {
            return Ok(words(&[2]));
        }
        if called("getProposal(uint256)") {
            // target, offset of description, submittedAt, status, yes, no, then "Raise quorum"
            let title = "Raise quorum";
            return Ok(format!(
                "{}{}{}",
                words(&[0x11, 6 * 32, EXECUTE_AFTER - 200_000, self.status, 2, 0]),
                words(&[title.len() as u64]),
                format_args!("{:0<64}", hex::encode(title)),
            ));
        }
        if called("timelockDelay()") {
            return match self.timelock {
                Some(true) => Ok(words(&[48 * 3600])),
                Some(false) => Err(serde_json::json!({"code": -32005, "message": "rate limited"})),
                // Geth's answer for a selector the contract does not have.
                None => Err(serde_json::json!({"code": -32000, "message": "execution reverted"})),
            };
        }
        if called("getQueue(uint256)") {
            return Ok(words(&[EXECUTE_AFTER, EXPIRES_AT, 1]));
        }
        if called("execute(uint256)") {
            // The contract accepts signers only, in a simulation as well.
            let signer = alloy::signers::local::PrivateKeySigner::from_str(TEST_GOVERNANCE_KEY);
            if from.and_then(|f| f.parse().ok()) != signer.map(|s| s.address()).ok() {
                return Err(reverted(selector("NotSigner()")));
            }
            return match self.execute {
                Execute::Succeeds => Ok(String::new()),
                Execute::TooEarly => Err(reverted(
                    selector("TimelockNotElapsed(uint256)") + &words(&[EXECUTE_AFTER]),
                )),
                Execute::Expired => Err(reverted(selector("ProposalExpired()"))),
                Execute::CallFails => Err(reverted(selector("ExecutionFailed()"))),
            };
        }
        panic!("unexpected eth_call {data}");
    }

    fn answer(&self, request: &Value) -> Value {
        let method = request["method"].as_str().unwrap_or_default();
        let calldata = || {
            let tx = &request["params"][0];
            let data = tx["input"].as_str().or(tx["data"].as_str()).unwrap_or("0x");
            data.trim_start_matches("0x").to_string()
        };
        let result = match method {
            "eth_call" => self
                .eth_call(request["params"][0]["from"].as_str(), &calldata())
                .map(|hex| Value::from(format!("0x{hex}"))),
            // The first request that only a write makes. Record what would be
            // sent, then stop: no test needs a transaction to be mined.
            "eth_estimateGas" => {
                self.sent.lock().unwrap().push(calldata());
                Err(serde_json::json!({"code": -32000, "message": "mock stops here"}))
            }
            "eth_chainId" => Ok("0x7a69".into()),
            "eth_blockNumber" => Ok("0x10".into()),
            "eth_getTransactionCount" => Ok("0x0".into()),
            "eth_getLogs" => Ok(serde_json::json!([])),
            _ => Err(serde_json::json!({"code": -32601, "message": "method not found"})),
        };
        let mut response = serde_json::json!({"jsonrpc": "2.0", "id": request["id"]});
        match result {
            Ok(value) => response["result"] = value,
            Err(error) => response["error"] = error,
        }
        response
    }

    async fn spawn(&self) -> String {
        let mock = self.clone();
        let app = Router::new().route(
            "/",
            post(move |Json(payload): Json<Value>| async move {
                Json(match payload.as_array() {
                    Some(batch) => batch.iter().map(|r| mock.answer(r)).collect(),
                    None => mock.answer(&payload),
                })
            }),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }
}

async fn send(
    mock: &MockGovernance,
    request: Request<Body>,
) -> anyhow::Result<(StatusCode, Value)> {
    let _env_lock = api_env_lock().lock().await;
    let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
    let _fallbacks = EnvRestore::remove("CREG_ETH_RPC_FALLBACKS");
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
    let _gov_key = EnvRestore::set(
        crate::governance_api::GOVERNANCE_KEY_ENV,
        TEST_GOVERNANCE_KEY,
    );
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    {
        let mut s = state.write().await;
        s.config.eth_rpc_url = mock.spawn().await;
        s.config.governance_addr = "0x1111111111111111111111111111111111111111".into();
    }
    let app = governance_write_app(state, p2p_handle, tx_sender).await;
    let response = app.oneshot(request).await?;
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, serde_json::from_slice(&body)?))
}

async fn execute(mock: &MockGovernance) -> anyhow::Result<(StatusCode, Value)> {
    let request = Request::post("/v1/operator/governance/proposals/0/execute")
        .header(OPERATOR_KEY_HEADER, "gov-write-secret")
        .body(Body::empty())?;
    send(mock, request).await
}

async fn vote(mock: &MockGovernance) -> anyhow::Result<(StatusCode, Value)> {
    let request = Request::post("/v1/operator/governance/proposals/0/vote")
        .header(OPERATOR_KEY_HEADER, "gov-write-secret")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"approve":true}"#))?;
    send(mock, request).await
}

async fn list(mock: &MockGovernance) -> anyhow::Result<Value> {
    let request = Request::get("/v1/public/governance/proposals").body(Body::empty())?;
    let (status, body) = send(mock, request).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(body["proposals"][0].clone())
}

#[tokio::test]
async fn queued_proposal_is_listed_with_its_execution_window() -> anyhow::Result<()> {
    let proposal = list(&MockGovernance::new(QUEUED, Some(true), Execute::TooEarly)).await?;
    assert_eq!(proposal["title"], "Raise quorum");
    assert_eq!(proposal["status"], "queued");
    assert_eq!(proposal["execute_after"], EXECUTE_AFTER);
    assert_eq!(proposal["expires_at"], EXPIRES_AT);
    Ok(())
}

/// A contract without the delay has no queue, so the list must not ask for one.
#[tokio::test]
async fn proposals_that_never_waited_have_no_window() -> anyhow::Result<()> {
    let proposal = list(&MockGovernance::new(EXECUTED, None, Execute::Succeeds)).await?;
    assert_eq!(proposal["status"], "executed");
    assert!(proposal.get("execute_after").is_none(), "{proposal}");
    assert!(proposal.get("expires_at").is_none(), "{proposal}");
    Ok(())
}

#[tokio::test]
async fn execute_calls_execute_once_the_delay_has_passed() -> anyhow::Result<()> {
    let mock = MockGovernance::new(QUEUED, Some(true), Execute::Succeeds);
    execute(&mock).await?;
    assert_eq!(mock.sent(), [selector("execute(uint256)") + &words(&[0])]);
    Ok(())
}

#[tokio::test]
async fn execute_explains_why_a_queued_proposal_cannot_run_and_sends_nothing() -> anyhow::Result<()>
{
    for (answer, error, detail) in [
        (
            Execute::TooEarly,
            "proposal_timelocked",
            "2027-01-15T08:00:00+00:00",
        ),
        (Execute::Expired, "proposal_expired", "expired"),
        (Execute::CallFails, "proposal_execution_failed", "failed"),
    ] {
        let mock = MockGovernance::new(QUEUED, Some(true), answer);
        let (status, body) = execute(&mock).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], error);
        let message = body["message"].as_str().unwrap_or_default();
        assert!(message.contains(detail), "{message}");
        assert!(mock.sent().is_empty(), "{error}: nothing may be sent");
    }
    Ok(())
}

/// "Execute" used to cast an approval vote, because the old contract had no
/// other way to execute. With a delay that would approve a proposal the
/// operator only asked to run.
#[tokio::test]
async fn execute_does_not_approve_a_pending_proposal_when_there_is_a_delay() -> anyhow::Result<()> {
    let mock = MockGovernance::new(PENDING, Some(true), Execute::Succeeds);
    let (status, body) = execute(&mock).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "proposal_not_approved");
    assert!(mock.sent().is_empty());
    Ok(())
}

#[tokio::test]
async fn execute_still_votes_on_a_contract_without_the_delay() -> anyhow::Result<()> {
    let mock = MockGovernance::new(PENDING, None, Execute::Succeeds);
    execute(&mock).await?;
    assert_eq!(
        mock.sent(),
        [selector("vote(uint256,bool)") + &words(&[0, 1])]
    );
    Ok(())
}

/// An RPC failure is not evidence that the contract is an old one.
#[tokio::test]
async fn execute_sends_nothing_when_the_contract_generation_is_unknown() -> anyhow::Result<()> {
    let mock = MockGovernance::new(PENDING, Some(false), Execute::Succeeds);
    let (status, body) = execute(&mock).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "governance_l1_unavailable");
    assert!(mock.sent().is_empty());
    Ok(())
}

#[tokio::test]
async fn voting_on_a_queued_proposal_is_a_conflict() -> anyhow::Result<()> {
    let mock = MockGovernance::new(QUEUED, Some(true), Execute::TooEarly);
    let (status, body) = vote(&mock).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "proposal_already_approved");
    assert!(mock.sent().is_empty());
    Ok(())
}
