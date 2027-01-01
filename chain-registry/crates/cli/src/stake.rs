// crates/cli/src/stake.rs
// `creg stake` — stakes tokens on the Staking contract so a publisher
// can submit packages or a validator can join the consensus set.
//
// The Staking contract custodies **ERC-20 CREG**, not native ETH, so
// this runs a read-only preflight (RPC chain, contract code, token
// balance, allowance and on-chain minimum) and then the two-step flow
// used on Sepolia: `approve(staking, amount)` on the token contract only
// when the existing allowance is short, then `stakeAsPublisher(uint256)`
// / `applyToBeValidator(uint256)` on the staking contract. Transactions
// are signed and sent in-process (alloy) — no Foundry `cast`
// dependency and the private key never appears on a child process's
// argv (F-08). Amounts are exact integer wei; the secp256k1 EOA key
// arrives via file/`env:` reference (see `secret_input.rs`), NOT an
// Ed25519 `creg keygen` key.

use alloy::primitives::U256;
use anyhow::{bail, Context, Result};

/// R7 testnet staking contract (Sepolia). Kept honest by the golden
/// test below, which compares these constants against the signed
/// `chain-registry/testnet/phase-c/r7/chain-spec.json`.
#[allow(dead_code)] // test-only pin: the CLI no longer defaults to these
pub const R7_STAKING_ADDR: &str = "0x61c00EBe7C46f0bcE63942F7E15Bcc434DFC9B7C";
/// R7 testnet CREG token contract (Sepolia).
#[allow(dead_code)] // test-only pin: the CLI no longer defaults to these
pub const R7_TOKEN_ADDR: &str = "0xbC2a72107C6765364D0A822a88A6e6C61f30EAa6";
/// Default Sepolia JSON-RPC used when no flag/env overrides it. The R9.1
/// explorer `/rpc` relay omits `Content-Encoding: gzip` on compressed replies,
/// which breaks HTTP clients with transparent decompression, so the CLI uses
/// the public Sepolia RPC documented in the publisher onboarding guide.
pub const DEFAULT_RPC_URL: &str = "https://ethereum-sepolia-rpc.publicnode.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum StakeRole {
    Publisher,
    Validator,
}

impl std::fmt::Display for StakeRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            StakeRole::Publisher => "publisher",
            StakeRole::Validator => "validator",
        })
    }
}

impl StakeRole {
    /// Minimum stake in whole tokens (spec `min_*_stake_wei` / 1e18).
    pub fn min_tokens(&self) -> u128 {
        match self {
            StakeRole::Publisher => 1,
            StakeRole::Validator => 100,
        }
    }

    fn min_wei(&self) -> u128 {
        self.min_tokens() * 10u128.pow(crate::secret_input::TOKEN_DECIMALS)
    }
}

/// Resolve the RPC URL: flag > `SEPOLIA_RPC_URL` > `CREG_ETH_RPC` > default.
pub fn resolve_rpc_url(explicit: Option<&str>) -> String {
    explicit
        .map(str::to_string)
        .or_else(|| std::env::var("SEPOLIA_RPC_URL").ok())
        .or_else(|| std::env::var("CREG_ETH_RPC").ok())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_RPC_URL.to_string())
}

/// Resolve the staking contract: explicit flag > env vars.
///
/// No built-in default on purpose. The old fallback pointed `stake-publisher` at
/// the retired R7 staking contract, so an operator who missed one variable staked
/// into the wrong network and saw only "publisher stake failed". Failing closed
/// with the fix in the message is the honest behaviour.
pub fn resolve_staking_addr(explicit: Option<&str>) -> Result<String> {
    resolve_addr(
        explicit,
        &[
            "CREG_STAKING_ADDR",
            "STAKING_CONTRACT_ADDR",
            "TESTNET_STAKING_ADDR",
        ],
    )
    .map_err(|_| {
        anyhow::anyhow!(
            "staking contract not configured.\n  \
             Pass --staking-addr, or set CREG_STAKING_ADDR to `contracts.staking` from the \
             signed chain spec of the network you are joining.\n  \
             There is no default: a stale one would stake into a retired network."
        )
    })
}

/// Resolve the token contract: explicit flag > env vars. No default (see above).
pub fn resolve_token_addr(explicit: Option<&str>) -> Result<String> {
    resolve_addr(explicit, &["CREG_TOKEN_ADDR", "TESTNET_TOKEN_ADDR"]).map_err(|_| {
        anyhow::anyhow!(
            "token contract not configured.\n  \
             Pass --token-addr, or set CREG_TOKEN_ADDR to `contracts.creg_token` from the \
             signed chain spec of the network you are joining."
        )
    })
}

fn resolve_addr(explicit: Option<&str>, env_keys: &[&str]) -> Result<String> {
    fn usable(addr: &str) -> bool {
        !addr.trim().is_empty() && addr.trim() != "0x0000000000000000000000000000000000000000"
    }
    if let Some(addr) = explicit {
        if usable(addr) {
            return Ok(addr.trim().to_string());
        }
    }
    for key in env_keys {
        if let Ok(val) = std::env::var(key) {
            if usable(&val) {
                return Ok(val.trim().to_string());
            }
        }
    }
    bail!("contract address not provided")
}

/// Stake `amount_wei` for `role`. With `print_commands`, prints the
/// equivalent `cast` invocations and sends nothing. Otherwise a
/// resolved `key` is required — there is no silent dry-run (F-08).
#[allow(clippy::too_many_arguments)]
pub async fn run(
    amount_wei: u128,
    role: StakeRole,
    key: Option<String>,
    rpc_url: Option<&str>,
    staking_addr: Option<&str>,
    token_addr: Option<&str>,
    print_commands: bool,
) -> Result<()> {
    if amount_wei == 0 {
        bail!("Stake amount must be greater than 0");
    }
    if amount_wei < role.min_wei() {
        bail!(
            "Minimum stake for {role:?} is {} CREG (you specified {} CREG)",
            role.min_tokens(),
            crate::secret_input::format_wei(amount_wei)
        );
    }

    // The key is a precondition for sending. Check it before resolving the
    // network so a forgotten key reports that, rather than a missing address.
    let key = if print_commands {
        None
    } else {
        let key = key.context(
            "a staking key is required: pass --key-file <path> or --key-ref env:VAR|file:PATH, or --print-commands to print the cast commands without sending",
        )?;
        if crate::keygen::is_stored_creg_secret(&key, &crate::profile::creg_dir()) {
            crate::keygen::print_ed25519_derived_eth_warning();
            bail!(
                "The key is a CREG identity key from `creg keygen`. Staking needs a standard Ethereum wallet private key (32-byte secp256k1), not your Ed25519 validator/publisher key. Fund and use a separate EOA. See docs/WALLET_KEY_DERIVATION.md."
            );
        }
        Some(key)
    };
    let rpc = resolve_rpc_url(rpc_url);
    let staking = resolve_staking_addr(staking_addr)?;
    let token = resolve_token_addr(token_addr)?;
    let wei = amount_wei.to_string();
    let stake_sig = match role {
        StakeRole::Publisher => "stakeAsPublisher(uint256)",
        StakeRole::Validator => "applyToBeValidator(uint256)",
    };

    println!(
        "\n  Staking {} CREG as {:?}",
        crate::secret_input::format_wei(amount_wei),
        role
    );
    println!("  Token:     {}", token);
    println!("  Staking:   {}", staking);
    println!("  Network:   {}", rpc);
    println!(
        "  Flow:      preflight (chain, code, balance, allowance, minimum); approve if needed; then {}",
        stake_sig
    );

    if print_commands {
        println!("\n  # 1. Approve the staking contract to pull your CREG");
        println!(
            "  cast send {} \"approve(address,uint256)\" {} {} \\",
            token, staking, wei
        );
        println!("    --private-key $YOUR_EOA_KEY --rpc-url {}\n", rpc);
        println!("  # 2. Stake");
        println!("  cast send {} \"{}\" {} \\", staking, stake_sig, wei);
        println!("    --private-key $YOUR_EOA_KEY --rpc-url {}", rpc);
        return Ok(());
    }

    let key = key.expect("a key is resolved above whenever commands are actually sent");

    println!("  [1/2] Checking RPC chain, contract code, token balance, and allowance...");
    let result = execute_stake(
        &key,
        &rpc,
        &token,
        &staking,
        amount_wei,
        role,
        |step, tx_hash| println!("        Sent {step} transaction: {tx_hash}"),
    )
    .await
    .context("staking preflight or transactions failed")?;
    println!(
        "        EOA: {} | chain {} | token balance: {} | allowance: {} | current stake: {} | minimum: {}",
        result.owner,
        result.chain_id,
        format_creg_amount(result.token_balance),
        format_creg_amount(result.allowance_before),
        format_creg_amount(result.current_stake_before),
        format_creg_amount(result.min_stake),
    );
    match result.approve_tx_hash {
        Some(approve_hash) => {
            println!("        Approve confirmed: {approve_hash}");
        }
        None => {
            println!("        Existing allowance covers this stake; approve transaction skipped");
        }
    }
    println!("  [2/2] Stake confirmed:   {}", result.stake_tx_hash);
    println!("\n  ✓ {}", next_step(role));
    Ok(())
}

/// What to do after the stake transaction is confirmed.
fn next_step(role: StakeRole) -> &'static str {
    match role {
        StakeRole::Publisher => "You can now publish packages with: creg publish <tarball>",
        StakeRole::Validator => {
            "Validator application submitted. It does not make your node a validator yet.\n    \
             A quorum of the current validators must certify your membership first.\n    \
             Until then, run the node as a candidate with CREG_IS_VALIDATOR=false and\n    \
             CREG_ADMISSION_AUTO_ACTIVATE=true, as described in docs/VALIDATOR_ONBOARDING_R9.md."
        }
    }
}

mod l1 {
    use alloy::sol;

    sol! {
        interface IERC20Approve {
            function approve(address spender, uint256 amount) external returns (bool);
        }
        #[sol(rpc)]
        interface IERC20View {
            function balanceOf(address account) external view returns (uint256);
            function allowance(address owner, address spender) external view returns (uint256);
        }
        interface IStakingStake {
            function stakeAsPublisher(uint256 amount) external;
            function applyToBeValidator(uint256 amount) external;
        }
        #[sol(rpc)]
        interface IStakingView {
            function stakedBalance(address publisher) external view returns (uint256);
            function minPublisherStake() external view returns (uint256);
            function minValidatorStake() external view returns (uint256);
            function cregToken() external view returns (address);
        }
    }

    pub use IERC20Approve::approveCall;
    pub use IStakingStake::{applyToBeValidatorCall, stakeAsPublisherCall};
}

/// Outcome of an on-chain stake preflight and execution.
#[derive(Debug, Clone)]
pub struct StakeExecution {
    pub owner: String,
    pub chain_id: u64,
    pub token_balance: U256,
    pub allowance_before: U256,
    pub current_stake_before: U256,
    pub min_stake: U256,
    pub approve_tx_hash: Option<String>,
    pub stake_tx_hash: String,
}

/// Outcome of the read-only publisher stake preflight used by `creg publish`.
#[derive(Debug, Clone)]
pub struct PublisherStakeStatus {
    pub chain_id: u64,
    pub staked: U256,
    pub minimum: U256,
}

/// Format an 18-decimal ERC-20 base-unit amount for human-readable CLI output.
pub fn format_creg_amount(wei: U256) -> String {
    let unit = U256::from(1_000_000_000_000_000_000u128);
    let whole = wei / unit;
    let fraction = wei % unit;
    if fraction == U256::ZERO {
        return format!("{whole} tCREG");
    }
    let mut digits = fraction.to_string();
    if digits.len() < 18 {
        digits = format!("{}{}", "0".repeat(18 - digits.len()), digits);
    }
    let trimmed = digits.trim_end_matches('0');
    format!("{whole}.{trimmed} tCREG")
}

/// Validate the token balance and staking minimum before sending any transaction.
/// Returns `true` when an ERC-20 `approve` transaction is still needed.
fn preflight_stake_decision(
    owner: &str,
    token_balance: U256,
    allowance: U256,
    amount: U256,
    minimum: U256,
) -> Result<bool> {
    if token_balance < amount {
        bail!(
            "Insufficient token balance for {owner}: balance is {}, but this stake needs {}. \
             Fund the EOA with the staking token before staking.",
            format_creg_amount(token_balance),
            format_creg_amount(amount)
        );
    }
    if amount < minimum {
        bail!(
            "Stake amount {} is below the staking contract minimum {} on this network.",
            format_creg_amount(amount),
            format_creg_amount(minimum)
        );
    }
    Ok(allowance < amount)
}

/// Read-only preflight used by `creg publish` before uploading anything to IPFS.
/// Fails when the RPC cannot be read, the staking address has no contract code,
/// or the publisher has less than the contract minimum stake.
pub async fn preflight_publisher_stake(
    publisher_address: &str,
    staking_addr: &str,
    rpc_url: &str,
) -> Result<PublisherStakeStatus> {
    use alloy::{
        primitives::Address,
        providers::{Provider, ProviderBuilder},
    };

    let publisher: Address = publisher_address
        .trim()
        .parse()
        .with_context(|| format!("invalid publisher address {publisher_address:?}"))?;
    let staking: Address = staking_addr
        .trim()
        .parse()
        .with_context(|| format!("invalid staking contract address {staking_addr:?}"))?;
    let rpc: reqwest::Url = rpc_url
        .trim()
        .parse()
        .with_context(|| format!("invalid RPC URL {rpc_url:?}"))?;

    let provider = ProviderBuilder::new().on_http(rpc);
    let chain_id = provider
        .get_chain_id()
        .await
        .context("read chain id from RPC for publisher stake preflight")?;
    let staking_code = provider
        .get_code_at(staking)
        .await
        .context("read staking contract code for publisher stake preflight")?;
    if staking_code.is_empty() {
        bail!(
            "No contract code at staking address {staking} on chain {chain_id}. \
             Check CREG_STAKING_ADDR and --staking-addr against the signed chain spec, \
             and confirm the RPC URL points to the same network."
        );
    }

    let view = l1::IStakingView::new(staking, &provider);
    let staked = view
        .stakedBalance(publisher)
        .call()
        .await
        .context("read publisher stake (stakedBalance)")?
        ._0;
    let minimum = view
        .minPublisherStake()
        .call()
        .await
        .context("read minPublisherStake from staking contract")?
        ._0;
    if staked == U256::ZERO || staked < minimum {
        bail!(
            "Publisher {publisher} has {} staked at {staking} on chain {chain_id}, \
             below the contract minimum {}. Node admission rejects unstaked publishers. \
             Stake first with `creg stake 1 --role publisher --key-file <EOA_KEY> \
             --rpc-url <rpc> --staking-addr {staking} --token-addr <token>` using the same EOA.",
            format_creg_amount(staked),
            format_creg_amount(minimum)
        );
    }
    Ok(PublisherStakeStatus {
        chain_id,
        staked,
        minimum,
    })
}

/// Send the approve (when needed) and stake transactions in-process and wait
/// for the receipts. Shared by `creg stake` and `creg testnet stake-*`.
///
/// `on_sent(step, tx_hash)` runs as soon as the RPC accepts each transaction, so
/// the operator can look it up even if a later step fails or times out.
pub async fn execute_stake(
    private_key_hex: &str,
    rpc_url: &str,
    token_addr: &str,
    staking_addr: &str,
    amount_wei: u128,
    role: StakeRole,
    mut on_sent: impl FnMut(&str, &str),
) -> Result<StakeExecution> {
    use alloy::{
        network::{EthereumWallet, TransactionBuilder},
        primitives::Address,
        providers::{Provider, ProviderBuilder},
        rpc::types::TransactionRequest,
        signers::local::PrivateKeySigner,
        sol_types::SolCall,
    };

    let key = private_key_hex.trim();
    let key = if key.starts_with("0x") || key.starts_with("0X") {
        key.to_string()
    } else {
        format!("0x{key}")
    };
    let signer: PrivateKeySigner = key
        .parse()
        .context("staking key is not a valid secp256k1 private key (expected 32-byte hex)")?;
    drop(key);

    let token: Address = token_addr
        .trim()
        .parse()
        .with_context(|| format!("invalid token contract address {token_addr:?}"))?;
    let staking: Address = staking_addr
        .trim()
        .parse()
        .with_context(|| format!("invalid staking contract address {staking_addr:?}"))?;
    let rpc: reqwest::Url = rpc_url
        .trim()
        .parse()
        .with_context(|| format!("invalid RPC URL {rpc_url:?}"))?;

    let owner = signer.address();
    let owner_string = owner.to_string();
    let provider = ProviderBuilder::new()
        .with_recommended_fillers()
        .wallet(EthereumWallet::from(signer))
        .on_http(rpc);
    let amount = U256::from(amount_wei);

    // Read-only preflight: never send approve or stake unless the RPC chain
    // actually hosts both contracts and the EOA holds enough token.
    let chain_id = provider
        .get_chain_id()
        .await
        .context("read chain id from RPC for staking preflight")?;
    let token_code = provider
        .get_code_at(token)
        .await
        .context("read token contract code for staking preflight")?;
    if token_code.is_empty() {
        bail!(
            "No contract code at token address {token} on chain {chain_id}. \
             Check --token-addr / CREG_TOKEN_ADDR against the signed chain spec, \
             and confirm --rpc-url points to the same network."
        );
    }
    let staking_code = provider
        .get_code_at(staking)
        .await
        .context("read staking contract code for staking preflight")?;
    if staking_code.is_empty() {
        bail!(
            "No contract code at staking address {staking} on chain {chain_id}. \
             Check --staking-addr / CREG_STAKING_ADDR against the signed chain spec, \
             and confirm --rpc-url points to the same network."
        );
    }

    let staking_view = l1::IStakingView::new(staking, &provider);
    let onchain_asset = staking_view
        .cregToken()
        .call()
        .await
        .context("read cregToken() from staking contract")?
        ._0;
    if onchain_asset != token {
        bail!(
            "Configured ERC-20 contract {token} does not match the staking contract's cregToken() {onchain_asset} at {staking} on chain {chain_id}. Refusing to approve the wrong asset."
        );
    }
    let token_view = l1::IERC20View::new(token, &provider);
    let token_balance = token_view
        .balanceOf(owner)
        .call()
        .await
        .context("read token balanceOf(staker)")?
        ._0;
    let allowance_before = token_view
        .allowance(owner, staking)
        .call()
        .await
        .context("read token allowance(staker, staking)")?
        ._0;
    let min_stake = match role {
        StakeRole::Publisher => {
            staking_view
                .minPublisherStake()
                .call()
                .await
                .context("read minPublisherStake")?
                ._0
        }
        StakeRole::Validator => {
            staking_view
                .minValidatorStake()
                .call()
                .await
                .context("read minValidatorStake")?
                ._0
        }
    };
    let current_stake_before = match role {
        StakeRole::Publisher => {
            staking_view
                .stakedBalance(owner)
                .call()
                .await
                .context("read publisher stakedBalance(staker)")?
                ._0
        }
        // Validator applications are recorded separately from publisher stake;
        // node admission supplies the validator-specific status after mining.
        StakeRole::Validator => U256::ZERO,
    };
    let approve_needed = preflight_stake_decision(
        &owner_string,
        token_balance,
        allowance_before,
        amount,
        min_stake,
    )?;

    let mut send = async |step: &str, to: Address, calldata: Vec<u8>| {
        let tx = TransactionRequest::default()
            .with_to(to)
            .with_input(calldata);
        let pending = provider
            .send_transaction(tx)
            .await
            .context("broadcast transaction")?;
        on_sent(step, &format!("{:#x}", pending.tx_hash()));
        let receipt = pending
            .get_receipt()
            .await
            .context("wait for transaction receipt")?;
        if !receipt.status() {
            bail!("transaction {} reverted on-chain", receipt.transaction_hash);
        }
        Ok::<String, anyhow::Error>(format!("{:#x}", receipt.transaction_hash))
    };

    let approve_hash = if approve_needed {
        Some(
            send(
                "approve",
                token,
                l1::approveCall {
                    spender: staking,
                    amount,
                }
                .abi_encode(),
            )
            .await
            .context("ERC-20 approve failed")?,
        )
    } else {
        None
    };

    let stake_calldata = match role {
        StakeRole::Publisher => l1::stakeAsPublisherCall { amount }.abi_encode(),
        StakeRole::Validator => l1::applyToBeValidatorCall { amount }.abi_encode(),
    };
    let stake_hash = send("stake", staking, stake_calldata)
        .await
        .with_context(|| match &approve_hash {
            Some(hash) => format!(
                "stake transaction failed. Your approve transaction {hash} is confirmed, so the \
                 staking contract may still pull {} CREG; a retry of the same amount skips approve",
                format_creg_amount(amount)
            ),
            None => "stake transaction failed".to_string(),
        })?;

    Ok(StakeExecution {
        owner: owner_string,
        chain_id,
        token_balance,
        allowance_before,
        current_stake_before,
        min_stake,
        approve_tx_hash: approve_hash,
        stake_tx_hash: stake_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_addresses_match_signed_r7_chain_spec() {
        let spec_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testnet/phase-c/r7/chain-spec.json");
        let raw = std::fs::read_to_string(&spec_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", spec_path.display()));
        let spec: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let contracts = spec.get("contracts").expect("contracts object");
        assert_eq!(
            contracts["staking"].as_str().unwrap().to_lowercase(),
            R7_STAKING_ADDR.to_lowercase(),
            "R7_STAKING_ADDR drifted from the signed chain spec"
        );
        assert_eq!(
            contracts["creg_token"].as_str().unwrap().to_lowercase(),
            R7_TOKEN_ADDR.to_lowercase(),
            "R7_TOKEN_ADDR drifted from the signed chain spec"
        );
    }

    #[test]
    fn below_minimum_stake_is_refused_before_any_network_use() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let err = runtime
            .block_on(run(1, StakeRole::Publisher, None, None, None, None, false))
            .unwrap_err();
        assert!(err.to_string().contains("Minimum stake"), "{err:#}");
    }

    #[test]
    fn missing_key_without_print_commands_is_an_error_not_a_dry_run() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let amount = crate::secret_input::parse_token_amount_wei("1").unwrap();
        let err = runtime
            .block_on(run(
                amount,
                StakeRole::Publisher,
                None,
                None,
                None,
                None,
                false,
            ))
            .unwrap_err();
        assert!(
            err.to_string().contains("staking key is required"),
            "{err:#}"
        );
    }

    #[test]
    fn print_commands_needs_no_key() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let amount = crate::secret_input::parse_token_amount_wei("100").unwrap();
        runtime
            .block_on(run(
                amount,
                StakeRole::Validator,
                None,
                None,
                // Printing a real transaction needs a real target: with no
                // address configured the command must fail, not print R7's.
                Some(R7_STAKING_ADDR),
                Some(R7_TOKEN_ADDR),
                true,
            ))
            .unwrap();
    }

    #[test]
    fn invalid_rpc_and_addresses_error_before_sending() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        // Anvil account #0 key — public test key, never funded on Sepolia.
        let key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
        let err = runtime
            .block_on(execute_stake(
                key,
                "not a url",
                R7_TOKEN_ADDR,
                R7_STAKING_ADDR,
                1,
                StakeRole::Publisher,
                |_, _| {},
            ))
            .unwrap_err();
        assert!(err.to_string().contains("invalid RPC URL"), "{err:#}");
    }

    /// Anvil account #0 key: public test key, never funded on Sepolia.
    const TEST_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const APPROVE_TX: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const STAKE_TX: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";

    /// A JSON-RPC endpoint with a funded account and no allowance. With
    /// `refuse_application`, the validator application reverts.
    async fn serve_rpc(refuse_application: bool) -> String {
        use alloy::sol_types::SolCall;
        use axum::{routing::post, Json, Router};
        use serde_json::{json, Value};

        let word = |value: U256| format!("0x{value:064x}");
        let answer = move |request: &Value, sent: &std::sync::atomic::AtomicUsize| -> Value {
            let params = &request["params"];
            let calldata = |call: &Value| {
                let field = call["input"].as_str().or(call["data"].as_str());
                field.unwrap_or_default().to_string()
            };
            let selector = |bytes: [u8; 4]| format!("0x{}", hex::encode(bytes));
            let result = match request["method"].as_str().unwrap() {
                "eth_chainId" => json!("0xaa36a7"),
                "eth_blockNumber" => json!("0x10"),
                "eth_getCode" => json!("0x01"),
                "eth_getTransactionCount" => json!("0x0"),
                "eth_call" => {
                    let data = calldata(&params[0]);
                    if data == selector(l1::IStakingView::cregTokenCall::SELECTOR) {
                        json!(format!("0x{:0>64}", &R7_TOKEN_ADDR[2..]))
                    } else if data == selector(l1::IStakingView::minValidatorStakeCall::SELECTOR) {
                        json!(word(U256::from(1u8)))
                    } else if data.starts_with(&selector(l1::IERC20View::allowanceCall::SELECTOR)) {
                        json!(word(U256::ZERO))
                    } else {
                        json!(word(U256::from(10u8).pow(U256::from(21u8))))
                    }
                }
                "eth_feeHistory" => json!({
                    "oldestBlock": "0xf",
                    "baseFeePerGas": ["0x1", "0x1"],
                    "gasUsedRatio": [0.5],
                    "reward": [["0x1"]]
                }),
                "eth_estimateGas"
                    if refuse_application
                        && calldata(&params[0])
                            .starts_with(&selector(l1::applyToBeValidatorCall::SELECTOR)) =>
                {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": request["id"],
                        "error": { "code": 3, "message": "execution reverted: AlreadyApplied" }
                    });
                }
                "eth_estimateGas" => json!("0xc350"),
                "eth_sendRawTransaction" => {
                    let nth = sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    json!([APPROVE_TX, STAKE_TX][nth])
                }
                "eth_getTransactionReceipt" => json!({
                    "transactionHash": params[0],
                    "transactionIndex": "0x0",
                    "blockHash": format!("0x{}", "33".repeat(32)),
                    "blockNumber": "0x10",
                    "from": R7_STAKING_ADDR,
                    "to": R7_TOKEN_ADDR,
                    "cumulativeGasUsed": "0xc350",
                    "gasUsed": "0xc350",
                    "effectiveGasPrice": "0x1",
                    "contractAddress": null,
                    "logs": [],
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "status": "0x1",
                    "type": "0x2"
                }),
                _ => Value::Null,
            };
            json!({ "jsonrpc": "2.0", "id": request["id"], "result": result })
        };
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rpc = Router::new().route(
            "/",
            post(move |Json(request): Json<Value>| {
                let reply = answer(&request, &sent);
                async move { Json(reply) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, rpc).await.unwrap() });
        url
    }

    async fn apply_as_validator(rpc: &str) -> (Result<StakeExecution>, Vec<(String, String)>) {
        let mut sent = Vec::new();
        let result = execute_stake(
            TEST_KEY,
            rpc,
            R7_TOKEN_ADDR,
            R7_STAKING_ADDR,
            100,
            StakeRole::Validator,
            |step, tx_hash| sent.push((step.to_string(), tx_hash.to_string())),
        )
        .await;
        (result, sent)
    }

    #[tokio::test]
    async fn stake_sends_both_transactions_and_reports_each_hash() {
        let (result, sent) = apply_as_validator(&serve_rpc(false).await).await;
        let result = result.expect("both transactions are accepted");
        assert_eq!(result.approve_tx_hash.as_deref(), Some(APPROVE_TX));
        assert_eq!(result.stake_tx_hash, STAKE_TX);
        assert_eq!(
            sent,
            [
                ("approve".to_string(), APPROVE_TX.to_string()),
                ("stake".to_string(), STAKE_TX.to_string())
            ]
        );
    }

    #[tokio::test]
    async fn a_failed_stake_still_reports_the_confirmed_approve() {
        let (result, sent) = apply_as_validator(&serve_rpc(true).await).await;
        let error = format!("{:#}", result.expect_err("the application reverts"));
        assert!(error.contains("AlreadyApplied"), "{error}");
        assert_eq!(sent, [("approve".to_string(), APPROVE_TX.to_string())]);
        assert!(error.contains(APPROVE_TX), "{error}");
    }

    #[tokio::test]
    async fn a_standard_wallet_key_is_accepted() {
        // Every Ethereum private key is 64 hex characters, like an Ed25519 seed.
        let rpc = serve_rpc(false).await;
        run(
            StakeRole::Validator.min_wei(),
            StakeRole::Validator,
            Some(TEST_KEY.to_string()),
            Some(&rpc),
            Some(R7_STAKING_ADDR),
            Some(R7_TOKEN_ADDR),
            false,
        )
        .await
        .expect("a funded wallet key can stake");
    }

    #[test]
    fn validator_next_step_does_not_promise_voting() {
        // R9.1 admits a validator only through a quorum-certified transition.
        let text = next_step(StakeRole::Validator);
        assert!(!text.contains("CREG_IS_VALIDATOR=true"), "{text}");
        assert!(text.contains("CREG_ADMISSION_AUTO_ACTIVATE=true"), "{text}");
        assert!(text.contains("VALIDATOR_ONBOARDING_R9.md"), "{text}");
    }

    #[test]
    fn formats_token_amounts_without_losing_precision() {
        let one = U256::from(1_000_000_000_000_000_000u128);
        assert_eq!(format_creg_amount(U256::ZERO), "0 tCREG");
        assert_eq!(format_creg_amount(one), "1 tCREG");
        assert_eq!(
            format_creg_amount(one * U256::from(3) / U256::from(2)),
            "1.5 tCREG"
        );
        assert_eq!(
            format_creg_amount(U256::from(1u128)),
            "0.000000000000000001 tCREG"
        );
    }

    #[test]
    fn stake_decision_requires_balance_minimum_and_only_approves_when_short() {
        let one = U256::from(1_000_000_000_000_000_000u128);
        let owner = "test-owner";

        assert!(
            preflight_stake_decision(owner, one / U256::from(2), U256::ZERO, one, one)
                .unwrap_err()
                .to_string()
                .contains("Insufficient token balance")
        );
        assert!(
            preflight_stake_decision(owner, one, one, one / U256::from(2), one)
                .unwrap_err()
                .to_string()
                .contains("below the staking contract minimum")
        );
        assert!(preflight_stake_decision(owner, one, U256::ZERO, one, one).unwrap());
        assert!(!preflight_stake_decision(owner, one, one, one, one).unwrap());
        assert!(!preflight_stake_decision(owner, one, one * U256::from(2), one, one).unwrap());
    }

    #[test]
    #[ignore = "hits live R9.1 testnet (signed spec, public API, Sepolia RPC); run with -- --ignored"]
    fn live_r9_publisher_stake_preflight_checks_real_deployed_contract() {
        use alloy::providers::{Provider, ProviderBuilder};
        use std::time::Duration;

        const SPEC_URL: &str = "https://spec.testnet.cregnet.dev/r9/chain-spec.json";
        const API_URL: &str = "https://api.testnet.cregnet.dev";

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("live test runtime");
        runtime.block_on(async {
            let client = reqwest::Client::builder()
                .user_agent("creg-live-stake-verification/1")
                .timeout(Duration::from_secs(45))
                .build()
                .expect("HTTP client");

            let spec: serde_json::Value = client
                .get(SPEC_URL)
                .send()
                .await
                .expect("fetch signed R9 chain spec")
                .error_for_status()
                .expect("signed R9 chain spec HTTP status")
                .json()
                .await
                .expect("parse signed R9 chain spec");
            let chain_name = spec["chain_id"].as_str().expect("signed spec chain_id");
            assert!(
                chain_name.starts_with("creg-r9-testnet-"),
                "unexpected live chain {chain_name}"
            );
            let l1_chain_id = spec["l1"]["chain_id"]
                .as_u64()
                .expect("signed spec l1.chain_id");
            let staking = spec["contracts"]["staking"]
                .as_str()
                .expect("signed spec contracts.staking");
            let token = spec["contracts"]["creg_token"]
                .as_str()
                .expect("signed spec contracts.creg_token");

            let block: serde_json::Value = client
                .get(format!("{API_URL}/v1/public/blocks/1"))
                .send()
                .await
                .expect("fetch live block 1")
                .error_for_status()
                .expect("live block 1 HTTP status")
                .json()
                .await
                .expect("parse live block 1");
            let publisher = block["transactions"]
                .as_array()
                .and_then(|txs| {
                    txs.iter().find_map(|tx| {
                        tx.get("authorization")
                            .and_then(|auth| auth.get("publisher_address"))
                            .and_then(|address| address.as_str())
                            .map(str::to_string)
                    })
                })
                .expect("live block 1 must contain a publisher transaction with an EVM address");

            let rpc_url =
                std::env::var("CREG_LIVE_RPC_URL").unwrap_or_else(|_| DEFAULT_RPC_URL.to_string());
            let status = preflight_publisher_stake(&publisher, staking, &rpc_url)
                .await
                .expect("live R9 publisher stake preflight");
            assert_eq!(status.chain_id, l1_chain_id);
            assert!(
                status.minimum > U256::ZERO,
                "contract minimum must be nonzero"
            );
            assert!(
                status.staked >= status.minimum,
                "real publisher must meet the contract minimum"
            );

            let rpc: reqwest::Url = rpc_url.parse().expect("parse RPC URL");
            let provider = ProviderBuilder::new().on_http(rpc);
            let staking_address: alloy::primitives::Address =
                staking.parse().expect("parse staking address");
            let view = l1::IStakingView::new(staking_address, &provider);
            let onchain_asset = view
                .cregToken()
                .call()
                .await
                .expect("read cregToken() from live staking contract")
                ._0;
            let expected_asset: alloy::primitives::Address =
                token.parse().expect("parse signed spec token");
            assert_eq!(
                onchain_asset, expected_asset,
                "signed spec token must match the live staking contract"
            );
            let asset_code = provider
                .get_code_at(expected_asset)
                .await
                .expect("read live token bytecode");
            assert!(!asset_code.is_empty(), "live token must host contract code");

            println!(
                "live R9 verification: chain={} l1_chain={} publisher={} staked={} minimum={}",
                chain_name,
                status.chain_id,
                publisher,
                format_creg_amount(status.staked),
                format_creg_amount(status.minimum)
            );
        });
    }
}
