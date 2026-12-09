// crates/cli/src/stake.rs
// `creg stake` — stakes tokens on the Staking contract so a publisher
// can submit packages or a validator can join the consensus set.
//
// The Staking contract custodies **ERC-20 CREG**, not native ETH, so
// this runs the two-step flow used on Sepolia: `approve(staking,
// amount)` on the token contract, then `stakeAsPublisher(uint256)` /
// `applyToBeValidator(uint256)` on the staking contract. Transactions
// are signed and sent in-process (alloy) — no Foundry `cast`
// dependency and the private key never appears on a child process's
// argv (F-08). Amounts are exact integer wei; the secp256k1 EOA key
// arrives via file/`env:` reference (see `secret_input.rs`), NOT an
// Ed25519 `creg keygen` key.

use anyhow::{bail, Context, Result};

/// R7 testnet staking contract (Sepolia). Kept honest by the golden
/// test below, which compares these constants against the signed
/// `chain-registry/testnet/phase-c/r7/chain-spec.json`.
#[allow(dead_code)] // test-only pin: the CLI no longer defaults to these
pub const R7_STAKING_ADDR: &str = "0x61c00EBe7C46f0bcE63942F7E15Bcc434DFC9B7C";
/// R7 testnet CREG token contract (Sepolia).
#[allow(dead_code)] // test-only pin: the CLI no longer defaults to these
pub const R7_TOKEN_ADDR: &str = "0xbC2a72107C6765364D0A822a88A6e6C61f30EAa6";
/// Default Sepolia RPC used when no flag/env overrides it.
pub const DEFAULT_RPC_URL: &str = "https://explorer.testnet.cregnet.dev/rpc";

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
        if crate::keygen::looks_like_creg_ed25519_secret_hex(key.trim()) {
            crate::keygen::print_ed25519_derived_eth_warning();
            bail!(
                "The key looks like a CREG Ed25519 secret from `creg keygen`. Staking needs a standard Ethereum wallet private key (32-byte secp256k1), not your Ed25519 validator/publisher key. Fund and use a separate EOA. See docs/WALLET_KEY_DERIVATION.md."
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
        "  Flow:      approve({}, {}) then {}",
        staking, wei, stake_sig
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

    println!("\n  [1/2] Approving token spend...");
    let (approve_hash, stake_hash) = execute_stake(&key, &rpc, &token, &staking, amount_wei, role)
        .await
        .context("staking transactions failed")?;
    println!("  [1/2] Approve confirmed: {approve_hash}");
    println!("  [2/2] Stake confirmed:   {stake_hash}");
    match role {
        StakeRole::Publisher => {
            println!("\n  ✓ You can now publish packages with: creg publish <tarball>");
        }
        StakeRole::Validator => {
            println!(
                "\n  ✓ Validator application submitted; pending operator/consensus admission.\n\
                 Set CREG_IS_VALIDATOR=true and start creg-node to join consensus."
            );
        }
    }
    Ok(())
}

mod l1 {
    use alloy::sol;

    sol! {
        interface IERC20Approve {
            function approve(address spender, uint256 amount) external returns (bool);
        }
        interface IStakingStake {
            function stakeAsPublisher(uint256 amount) external;
            function applyToBeValidator(uint256 amount) external;
        }
    }

    pub use IERC20Approve::approveCall;
    pub use IStakingStake::{applyToBeValidatorCall, stakeAsPublisherCall};
}

/// Send the approve + stake transactions in-process and wait for both
/// receipts. Returns `(approve_tx_hash, stake_tx_hash)` as `0x…` hex.
/// Shared by `creg stake` and `creg testnet stake-*`.
pub async fn execute_stake(
    private_key_hex: &str,
    rpc_url: &str,
    token_addr: &str,
    staking_addr: &str,
    amount_wei: u128,
    role: StakeRole,
) -> Result<(String, String)> {
    use alloy::{
        network::{EthereumWallet, TransactionBuilder},
        primitives::{Address, U256},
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

    let provider = ProviderBuilder::new()
        .wallet(EthereumWallet::from(signer))
        .on_http(rpc);
    let amount = U256::from(amount_wei);

    let send = |to: Address, calldata: Vec<u8>| {
        let provider = provider.clone();
        async move {
            let tx = TransactionRequest::default()
                .with_to(to)
                .with_input(calldata);
            let receipt = provider
                .send_transaction(tx)
                .await
                .context("broadcast transaction")?
                .get_receipt()
                .await
                .context("wait for transaction receipt")?;
            if !receipt.status() {
                bail!("transaction {} reverted on-chain", receipt.transaction_hash);
            }
            Ok::<String, anyhow::Error>(format!("{:#x}", receipt.transaction_hash))
        }
    };

    let approve_hash = send(
        token,
        l1::approveCall {
            spender: staking,
            amount,
        }
        .abi_encode(),
    )
    .await
    .context("ERC-20 approve failed")?;

    let stake_calldata = match role {
        StakeRole::Publisher => l1::stakeAsPublisherCall { amount }.abi_encode(),
        StakeRole::Validator => l1::applyToBeValidatorCall { amount }.abi_encode(),
    };
    let stake_hash = send(staking, stake_calldata)
        .await
        .context("stake transaction failed")?;

    Ok((approve_hash, stake_hash))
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
            ))
            .unwrap_err();
        assert!(err.to_string().contains("invalid RPC URL"), "{err:#}");
    }
}
