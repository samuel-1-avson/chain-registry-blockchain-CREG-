// crates/cli/src/doctor.rs
// `creg doctor` — checks local prerequisites and can probe the full bootstrap testnet.

use anyhow::{Context, Result};
use colored::Colorize;
use rand::RngCore;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const DOCTOR_HTTP_TIMEOUT_SECS: u64 = 10;
const FAUCET_DRIP_TIMEOUT_SECS: u64 = 60;

pub struct DoctorOptions<'a> {
    pub node_url: Option<&'a str>,
    pub json: bool,
    pub testnet: bool,
    pub faucet_url: Option<&'a str>,
    pub eth_rpc_url: Option<&'a str>,
    pub explorer_url: Option<&'a str>,
    pub skip_explorer: bool,
    pub skip_drip: bool,
    pub recipient: Option<&'a str>,
}

#[derive(Serialize)]
struct DoctorReport {
    mode: &'static str,
    ok: bool,
    node_url: String,
    ipfs_url: String,
    faucet_url: Option<String>,
    eth_rpc_url: Option<String>,
    explorer_url: Option<String>,
    checks: Vec<DoctorCheck>,
}

#[derive(Serialize)]
struct DoctorCheck {
    name: String,
    required: bool,
    status: &'static str,
    message: String,
}

impl DoctorCheck {
    fn pass(name: impl Into<String>, required: bool, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            required,
            status: "pass",
            message: message.into(),
        }
    }

    fn fail(name: impl Into<String>, required: bool, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            required,
            status: "fail",
            message: message.into(),
        }
    }

    fn skipped(name: impl Into<String>, required: bool, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            required,
            status: "skipped",
            message: message.into(),
        }
    }

    fn is_failure(&self) -> bool {
        self.required && self.status == "fail"
    }
}

#[derive(Deserialize)]
struct NodeHealthResponse {
    status: String,
    version: Option<String>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct ChainStatsResponse {
    tip_height: Option<u64>,
    block_count: Option<u64>,
    package_count: Option<u64>,
    validator_count: Option<u64>,
    total_stake: Option<u64>,
    peer_count: Option<u64>,
    bridge_status: Option<String>,
    l1_block: Option<u64>,
}

#[derive(Deserialize)]
struct RuntimeConfigResponse {
    is_testnet: bool,
    registry_address: Option<String>,
    token_contract: Option<String>,
    staking_contract: Option<String>,
    validator_registration_mode: Option<String>,
}

#[derive(Deserialize)]
struct FaucetHealthResponse {
    status: String,
    mode: Option<String>,
    faucet_balance: Option<String>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct FaucetNetworkResponse {
    chain_id: u64,
    rpc_url: String,
    token_contract: String,
    explorer_url: String,
}

#[derive(Deserialize)]
struct FaucetChallengeResponse {
    challenge: String,
    difficulty: u8,
}

#[derive(Deserialize)]
struct FaucetDripResponse {
    success: bool,
    message: String,
    tx_hash: Option<String>,
    amount: Option<String>,
}

#[derive(Deserialize)]
struct FaucetBalanceResponse {
    balance: String,
}

#[derive(Debug, Clone)]
pub struct FaucetDripOutcome {
    pub recipient: String,
    pub amount: Option<String>,
    pub tx_hash: Option<String>,
    pub balance_before: u128,
    pub balance_after: u128,
}

const MAX_YARA_WALK_DEPTH: usize = 4;

fn has_yara_rules_in_dir(dir: &std::path::Path, depth: usize) -> bool {
    if depth > MAX_YARA_WALK_DEPTH || !dir.is_dir() {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if ft.is_file() {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara") {
                    return true;
                }
            }
        } else if ft.is_dir() && has_yara_rules_in_dir(&path, depth + 1) {
            return true;
        }
    }
    false
}

/// Mirrors the scanner's fallback when `CREG_YARA_RULES_DIR` is unset.
const DEFAULT_YARA_RULES_DIR: &str = "rules";

/// Builds the "YARA rules directory" check. `configured` is the raw
/// `CREG_YARA_RULES_DIR` value (`None` when unset). A relative path is
/// resolved against `cwd`, the same way the scanner reads it, so the message
/// names the directory that was actually inspected and where it came from.
fn yara_rules_check(
    configured: Option<&str>,
    cwd: Option<&std::path::Path>,
    required: bool,
) -> DoctorCheck {
    let raw = configured.unwrap_or(DEFAULT_YARA_RULES_DIR);
    let relative = std::path::Path::new(raw).is_relative();
    let resolved = match cwd {
        Some(cwd) if relative => cwd.join(raw),
        _ => std::path::PathBuf::from(raw),
    };
    let origin = match configured {
        None => format!(
            "CREG_YARA_RULES_DIR unset; default \"{DEFAULT_YARA_RULES_DIR}\" read from the current directory"
        ),
        Some(value) if relative => {
            format!("CREG_YARA_RULES_DIR={value} read from the current directory")
        }
        Some(_) => "from CREG_YARA_RULES_DIR".to_string(),
    };

    if has_yara_rules_in_dir(&resolved, 0) {
        return DoctorCheck::pass(
            "YARA rules directory",
            false,
            format!(
                "{} has .yar/.yara rules ({origin}; use `creg validator doctor` for engine runtime verification)",
                resolved.display()
            ),
        );
    }

    let problem = if resolved.is_dir() {
        "has no .yar/.yara rules"
    } else if resolved.exists() {
        "is not a directory"
    } else {
        "does not exist"
    };
    let hint = if relative {
        "; set CREG_YARA_RULES_DIR to an absolute path"
    } else {
        ""
    };
    DoctorCheck::fail(
        "YARA rules directory",
        required,
        format!(
            "{} {problem} ({origin}) — votes would be degraded-yara-missing{hint}",
            resolved.display()
        ),
    )
}

fn append_fleet_consensus_checks(checks: &mut Vec<DoctorCheck>) {
    let configured = std::env::var("CREG_YARA_RULES_DIR").ok();
    let cwd = std::env::current_dir().ok();
    checks.push(yara_rules_check(
        configured.as_deref(),
        cwd.as_deref(),
        is_validator_host(),
    ));

    let osv_epoch = std::env::var("CREG_OSV_SNAPSHOT_EPOCH")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "osv-off".to_string());
    let osv_path = std::env::var("CREG_OSV_SNAPSHOT_PATH")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    match osv_path {
        Some(path) => {
            if std::path::Path::new(&path).is_file() {
                checks.push(DoctorCheck::pass(
                    "OSV snapshot profile",
                    false,
                    format!(
                        "osv_epoch={osv_epoch} snapshot={path} (deep scanner profile verified by `creg validator doctor`)"
                    ),
                ));
            } else {
                checks.push(DoctorCheck::fail(
                    "OSV snapshot profile",
                    is_validator_host(),
                    format!("CREG_OSV_SNAPSHOT_PATH='{path}' does not exist"),
                ));
            }
        }
        None => checks.push(DoctorCheck::pass(
            "OSV snapshot profile",
            false,
            format!(
                "osv_epoch={osv_epoch} (use `creg validator doctor` on a validator host to probe runtime analysis bundles)"
            ),
        )),
    }

    let llm_enabled = std::env::var("CREG_LLM_ENABLED")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    checks.push(if llm_enabled {
        DoctorCheck::fail(
            "LLM advisory lane",
            false,
            "CREG_LLM_ENABLED=true can produce non-deterministic evidence across fleet nodes",
        )
    } else {
        DoctorCheck::pass("LLM advisory lane", false, "disabled or unset")
    });

    if let Ok(raw) = std::env::var("CREG_VOTE_TIMEOUT_SECS") {
        match raw.parse::<u64>() {
            Ok(secs) if secs >= 5 => checks.push(DoctorCheck::pass(
                "Vote timeout",
                false,
                format!("CREG_VOTE_TIMEOUT_SECS={secs}"),
            )),
            Ok(secs) => checks.push(DoctorCheck::fail(
                "Vote timeout",
                false,
                format!("CREG_VOTE_TIMEOUT_SECS={secs} is very low for multi-validator quorum"),
            )),
            Err(_) => checks.push(DoctorCheck::fail(
                "Vote timeout",
                false,
                format!("CREG_VOTE_TIMEOUT_SECS={raw} is not a valid integer"),
            )),
        }
    } else {
        checks.push(DoctorCheck::pass(
            "Vote timeout",
            false,
            "unset (floors chain-spec vote_timeout_ms to at least 120s to match sandbox duration)",
        ));
    }
}

pub async fn run(options: DoctorOptions<'_>) -> Result<()> {
    if options.testnet {
        run_testnet(options).await
    } else {
        run_basic(options).await
    }
}

async fn run_basic(options: DoctorOptions<'_>) -> Result<()> {
    let node = resolve_node_url(options.node_url);
    let ipfs = resolve_ipfs_url();

    let mut checks = Vec::new();

    let (node_ok, node_msg) = check_node(&node).await;
    checks.push(if node_ok {
        DoctorCheck::pass("Chain node", true, node_msg)
    } else {
        DoctorCheck::fail("Chain node", true, node_msg)
    });

    let (sync_ok, sync_msg) = check_chain_sync(&node).await;
    checks.push(if sync_ok {
        DoctorCheck::pass("Chain sync", false, sync_msg)
    } else {
        DoctorCheck::fail("Chain sync", false, sync_msg)
    });

    let (ipfs_ok, ipfs_msg) = check_ipfs(&ipfs).await;
    checks.push(if ipfs_ok {
        DoctorCheck::pass("IPFS daemon", true, ipfs_msg)
    } else {
        DoctorCheck::fail("IPFS daemon", true, ipfs_msg)
    });

    append_remote_node_local_ipfs_warning(&mut checks, &node, &ipfs);

    let (_prof_ok, prof_msg) = check_authenticated_profile();
    checks.push(DoctorCheck::pass("Authenticated profile", false, prof_msg));

    let (key_ok, key_msg) = check_publisher_key();
    checks.push(if key_ok {
        DoctorCheck::pass("Publisher key", false, key_msg)
    } else {
        DoctorCheck::fail("Publisher key", false, key_msg)
    });

    let stake_rpc = publisher_stake_rpc_url(&options);
    checks.push(publisher_stake_check(stake_rpc.as_deref()).await);

    let (cfg_ok, cfg_msg) = check_config_file();
    checks.push(if cfg_ok {
        DoctorCheck::pass("Config file", false, cfg_msg)
    } else {
        DoctorCheck::fail("Config file", false, cfg_msg)
    });

    let (gpg_ok, gpg_msg) = check_gpg();
    checks.push(if gpg_ok {
        DoctorCheck::pass("GnuPG", false, gpg_msg)
    } else {
        DoctorCheck::fail("GnuPG", false, gpg_msg)
    });

    let sandbox_required = is_validator_host();
    let (sandbox_ok, sandbox_msg) = check_isolated_sandbox();
    checks.push(if sandbox_ok {
        DoctorCheck::pass("Isolated sandbox", sandbox_required, sandbox_msg)
    } else {
        DoctorCheck::fail("Isolated sandbox", sandbox_required, sandbox_msg)
    });

    let dev_sandbox = std::env::var("CREG_DEV_SANDBOX").as_deref() == Ok("true");
    checks.push(if dev_sandbox {
        DoctorCheck::fail(
            "Dev sandbox bypass",
            false,
            "CREG_DEV_SANDBOX=true — nsjail bypassed (dev only!)",
        )
    } else {
        DoctorCheck::pass("Dev sandbox bypass", false, "not set (production mode)")
    });

    let small_cluster_quorum =
        std::env::var("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM").as_deref() == Ok("true");
    checks.push(if small_cluster_quorum {
        DoctorCheck::fail(
            "PBFT small-cluster quorum",
            false,
            "CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM=true — relaxed quorum (dev/single-node only)",
        )
    } else {
        DoctorCheck::pass(
            "PBFT small-cluster quorum",
            false,
            "not set (standard ⌊2n/3⌋+1 quorum)",
        )
    });

    let testnet_mode = std::env::var("CREG_TESTNET").as_deref() == Ok("true");
    if !testnet_mode && (dev_sandbox || small_cluster_quorum) {
        checks.push(DoctorCheck::fail(
            "Production safety",
            false,
            "CREG_TESTNET=false with dev bypass env vars — node startup will refuse this combination",
        ));
    } else if !testnet_mode {
        checks.push(DoctorCheck::pass(
            "Production safety",
            false,
            "CREG_TESTNET=false and no dev bypass env vars detected",
        ));
    } else {
        checks.push(DoctorCheck::skipped(
            "Production safety",
            false,
            "CREG_TESTNET=true (testnet mode)",
        ));
    }

    append_fleet_consensus_checks(&mut checks);

    let report = DoctorReport {
        mode: "basic",
        ok: !checks.iter().any(DoctorCheck::is_failure),
        node_url: node,
        ipfs_url: ipfs,
        faucet_url: None,
        eth_rpc_url: None,
        explorer_url: None,
        checks,
    };

    finish_report("creg doctor — system health check", report, options.json)
}

async fn run_testnet(options: DoctorOptions<'_>) -> Result<()> {
    let node = resolve_node_url(options.node_url);
    let ipfs = resolve_ipfs_url();
    let faucet = options
        .faucet_url
        .map(str::to_string)
        .or_else(|| std::env::var("CREG_FAUCET_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8082".to_string());
    let eth_rpc = options
        .eth_rpc_url
        .map(str::to_string)
        .or_else(|| std::env::var("CREG_ETH_RPC").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8545".to_string());
    let explorer = options
        .explorer_url
        .map(str::to_string)
        .or_else(|| std::env::var("CREG_EXPLORER_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:3007".to_string());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(DOCTOR_HTTP_TIMEOUT_SECS))
        .build()?;

    let mut checks = Vec::new();

    let node_health_url = format!("{}/v1/health", node.trim_end_matches('/'));
    let node_health = match get_json::<NodeHealthResponse>(&client, &node_health_url).await {
        Ok(health) if health.status.eq_ignore_ascii_case("ok") => {
            let version = health
                .version
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            checks.push(DoctorCheck::pass(
                "Node health",
                true,
                format!("{} — status=ok version={}", node, version),
            ));
            Some(health)
        }
        Ok(health) => {
            checks.push(DoctorCheck::fail(
                "Node health",
                true,
                format!("{} returned status={}.", node, health.status),
            ));
            Some(health)
        }
        Err(error) => {
            checks.push(DoctorCheck::fail(
                "Node health",
                true,
                format!("Could not reach {}: {}", node, error),
            ));
            None
        }
    };

    let chain_stats_url = format!("{}/v1/chain/stats", node.trim_end_matches('/'));
    let chain_stats = match get_json::<ChainStatsResponse>(&client, &chain_stats_url).await {
        Ok(stats) => {
            let validator_count = stats.validator_count.unwrap_or(0);
            let ok = stats.tip_height.is_some() && validator_count > 0;
            let message = format!(
                "tip_height={} block_count={} validator_count={} total_stake={} peer_count={} packages={} bridge_status={} l1_block={}",
                stats.tip_height.unwrap_or(0),
                stats.block_count.unwrap_or(0),
                validator_count,
                stats.total_stake.unwrap_or(0),
                stats.peer_count.unwrap_or(0),
                stats.package_count.unwrap_or(0),
                stats.bridge_status.clone().unwrap_or_else(|| "unknown".to_string()),
                stats.l1_block.unwrap_or(0)
            );
            checks.push(if ok {
                DoctorCheck::pass("Chain stats", true, message)
            } else {
                DoctorCheck::fail("Chain stats", true, message)
            });
            Some(stats)
        }
        Err(error) => {
            checks.push(DoctorCheck::fail(
                "Chain stats",
                true,
                format!("Could not read chain stats: {}", error),
            ));
            None
        }
    };

    let runtime_config_url = format!("{}/v1/runtime/config", node.trim_end_matches('/'));
    let runtime_config = match get_json::<RuntimeConfigResponse>(&client, &runtime_config_url).await
    {
        Ok(config) => {
            let token = config.token_contract.clone().unwrap_or_default();
            let staking = config.staking_contract.clone().unwrap_or_default();
            let registry = config.registry_address.clone().unwrap_or_default();
            let ok = config.is_testnet
                && !is_zero_like_address(&token)
                && !is_zero_like_address(&staking)
                && !is_zero_like_address(&registry);
            let message = format!(
                "is_testnet={} token={} staking={} registry={} mode={}",
                config.is_testnet,
                display_address(&token),
                display_address(&staking),
                display_address(&registry),
                config
                    .validator_registration_mode
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string())
            );
            checks.push(if ok {
                DoctorCheck::pass("Runtime config", true, message)
            } else {
                DoctorCheck::fail("Runtime config", true, message)
            });
            Some(config)
        }
        Err(error) => {
            checks.push(DoctorCheck::fail(
                "Runtime config",
                true,
                format!("Could not read runtime config: {}", error),
            ));
            None
        }
    };

    let eth_chain_id =
        match rpc_hex_u64(&client, &eth_rpc, "eth_chainId", serde_json::json!([])).await {
            Ok(chain_id) => {
                let block_number =
                    rpc_hex_u64(&client, &eth_rpc, "eth_blockNumber", serde_json::json!([]))
                        .await
                        .unwrap_or(0);
                checks.push(DoctorCheck::pass(
                    "Ethereum RPC",
                    true,
                    format!("{} — chain_id={} block={}", eth_rpc, chain_id, block_number),
                ));
                Some(chain_id)
            }
            Err(error) => {
                checks.push(DoctorCheck::fail(
                    "Ethereum RPC",
                    true,
                    format!("Could not query {}: {}", eth_rpc, error),
                ));
                None
            }
        };

    if let Some(config) = &runtime_config {
        let mut contract_failures = Vec::new();
        for (label, address) in [
            ("token", config.token_contract.as_deref()),
            ("staking", config.staking_contract.as_deref()),
            ("registry", config.registry_address.as_deref()),
        ] {
            let Some(address) = address else {
                contract_failures.push(format!("{}=missing", label));
                continue;
            };
            if is_zero_like_address(address) {
                contract_failures.push(format!("{}=zero-address", label));
                continue;
            }
            match rpc_get_code(&client, &eth_rpc, address).await {
                Ok(code) if code != "0x" && code != "0x0" => {}
                Ok(_) => contract_failures.push(format!("{}={} has no bytecode", label, address)),
                Err(error) => contract_failures
                    .push(format!("{}={} lookup failed: {}", label, address, error)),
            }
        }

        checks.push(if contract_failures.is_empty() {
            DoctorCheck::pass(
                "Contract bytecode",
                true,
                "token/staking/registry bytecode present",
            )
        } else {
            DoctorCheck::fail("Contract bytecode", true, contract_failures.join("; "))
        });
    } else {
        checks.push(DoctorCheck::fail(
            "Contract bytecode",
            true,
            "Skipped because runtime config did not load",
        ));
    }

    checks.push(publisher_stake_check(Some(&eth_rpc)).await);

    // TX-014: CREG_TESTNET flag check — running multiple nodes on the same machine
    // requires PID-lock to be disabled via CREG_TESTNET=true (docker compose sets this).
    {
        let creg_testnet = std::env::var("CREG_TESTNET").as_deref() == Ok("true");
        checks.push(if creg_testnet {
            DoctorCheck::pass(
                "CREG_TESTNET flag",
                true,
                "CREG_TESTNET=true — PID lock disabled, multiple nodes can share this machine",
            )
        } else {
            DoctorCheck::fail(
                "CREG_TESTNET flag",
                true,
                "CREG_TESTNET not set — starting two nodes on the same machine will fail with a \
                 PID lock error. Set CREG_TESTNET=true or use docker compose (which sets it \
                 automatically).",
            )
        });
    }

    let faucet_health_url = format!("{}/health", faucet.trim_end_matches('/'));
    let faucet_health = match get_json::<FaucetHealthResponse>(&client, &faucet_health_url).await {
        Ok(health) => {
            let ok = health.status.eq_ignore_ascii_case("healthy");
            let message = format!(
                "status={} mode={} faucet_balance={}",
                health.status,
                health.mode.clone().unwrap_or_else(|| "unknown".to_string()),
                health
                    .faucet_balance
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string())
            );
            checks.push(if ok {
                DoctorCheck::pass("Faucet health", true, message)
            } else {
                DoctorCheck::fail("Faucet health", true, message)
            });
            Some(health)
        }
        Err(error) => {
            checks.push(DoctorCheck::fail(
                "Faucet health",
                true,
                format!("Could not reach {}: {}", faucet, error),
            ));
            None
        }
    };

    let faucet_network_url = format!("{}/api/network", faucet.trim_end_matches('/'));
    let faucet_network = match get_json::<FaucetNetworkResponse>(&client, &faucet_network_url).await
    {
        Ok(network) => {
            let message = format!(
                "chain_id={} rpc_url={} token={} explorer={}",
                network.chain_id,
                network.rpc_url,
                display_address(&network.token_contract),
                network.explorer_url
            );
            checks.push(DoctorCheck::pass("Faucet network", true, message));
            Some(network)
        }
        Err(error) => {
            checks.push(DoctorCheck::fail(
                "Faucet network",
                true,
                format!("Could not read faucet network config: {}", error),
            ));
            None
        }
    };

    if let (Some(network), Some(chain_id), Some(config)) =
        (&faucet_network, eth_chain_id, &runtime_config)
    {
        let token_matches = normalize_address(config.token_contract.as_deref().unwrap_or_default())
            == normalize_address(&network.token_contract);
        let chain_matches = network.chain_id == chain_id;
        let ok = token_matches && chain_matches;
        let message = format!(
            "faucet_token={} node_token={} faucet_chain_id={} rpc_chain_id={}",
            display_address(&network.token_contract),
            display_address(config.token_contract.as_deref().unwrap_or_default()),
            network.chain_id,
            chain_id
        );
        checks.push(if ok {
            DoctorCheck::pass("Address consistency", true, message)
        } else {
            DoctorCheck::fail("Address consistency", true, message)
        });
    } else {
        checks.push(DoctorCheck::fail(
            "Address consistency",
            true,
            "Could not compare faucet and runtime addresses because a prerequisite check failed",
        ));
    }

    let (ipfs_ok, ipfs_msg) = check_ipfs(&ipfs).await;
    checks.push(if ipfs_ok {
        DoctorCheck::pass("IPFS daemon", true, ipfs_msg)
    } else {
        DoctorCheck::fail("IPFS daemon", true, ipfs_msg)
    });

    append_remote_node_local_ipfs_warning(&mut checks, &node, &ipfs);

    if options.skip_explorer {
        checks.push(DoctorCheck::skipped(
            "Explorer",
            false,
            "Skipped by --skip-explorer",
        ));
    } else {
        let explorer_url = explorer.trim_end_matches('/').to_string();
        match client.get(&explorer_url).send().await {
            Ok(response) if response.status().is_success() => checks.push(DoctorCheck::pass(
                "Explorer",
                true,
                format!("{} — HTTP {}", explorer_url, response.status()),
            )),
            Ok(response) => checks.push(DoctorCheck::fail(
                "Explorer",
                true,
                format!("{} returned HTTP {}", explorer_url, response.status()),
            )),
            Err(error) => checks.push(DoctorCheck::fail(
                "Explorer",
                true,
                format!("Could not reach {}: {}", explorer_url, error),
            )),
        }
    }

    if options.skip_drip {
        checks.push(DoctorCheck::skipped(
            "Faucet drip probe",
            false,
            "Skipped by --skip-drip",
        ));
    } else {
        let recipient = options
            .recipient
            .map(str::to_string)
            .unwrap_or_else(random_ethereum_address);
        match run_faucet_drip_probe(&client, &faucet, &recipient).await {
            Ok(outcome) => checks.push(DoctorCheck::pass(
                "Faucet drip probe",
                true,
                format_drip_outcome(&outcome),
            )),
            Err(error) => checks.push(DoctorCheck::fail(
                "Faucet drip probe",
                true,
                format!("{}", error),
            )),
        }
    }

    let report = DoctorReport {
        mode: "testnet",
        ok: !checks.iter().any(DoctorCheck::is_failure),
        node_url: node,
        ipfs_url: ipfs,
        faucet_url: Some(faucet),
        eth_rpc_url: Some(eth_rpc),
        explorer_url: if options.skip_explorer {
            None
        } else {
            Some(explorer)
        },
        checks,
    };

    let _ = node_health;
    let _ = chain_stats;
    let _ = faucet_health;

    finish_report(
        "creg doctor — testnet end-to-end check",
        report,
        options.json,
    )
}

fn check_category(name: &str) -> &'static str {
    match name {
        "Chain node" | "Chain sync" | "IPFS daemon" | "Fleet IPFS" | "Local IPFS"
        | "Node health" | "Chain stats" => "Core Connectivity",
        "Authenticated profile" | "Publisher key" | "Config file" | "GnuPG" => {
            "Identity & Credentials"
        }
        "Isolated sandbox"
        | "Dev sandbox bypass"
        | "Production safety"
        | "YARA rules directory"
        | "Scanner profile bundles"
        | "LLM advisory lane" => "Security & Sandbox",
        "PBFT small-cluster quorum"
        | "Vote timeout"
        | "Bootstrap contracts"
        | "Publisher stake"
        | "Faucet health"
        | "Faucet reserve"
        | "Explorer frontend"
        | "Faucet drip" => "Consensus & Network",
        _ => "Diagnostics",
    }
}

fn finish_report(title: &str, report: DoctorReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("\n{}", title.bold().cyan());
        println!("{}", "═".repeat(60).dimmed());

        let categories = [
            "Core Connectivity",
            "Identity & Credentials",
            "Security & Sandbox",
            "Consensus & Network",
            "Diagnostics",
        ];

        for cat in &categories {
            let cat_checks: Vec<_> = report
                .checks
                .iter()
                .filter(|c| check_category(&c.name) == *cat)
                .collect();
            if cat_checks.is_empty() {
                continue;
            }

            println!("\n{}", format!("[{}]", cat).bold());
            for check in cat_checks {
                let icon = match check.status {
                    "pass" => "✓".green().bold(),
                    "skipped" => "•".yellow(),
                    _ => "✗".red().bold(),
                };

                let note = if !check.required && check.status == "fail" {
                    " (advisory)".yellow().to_string()
                } else {
                    String::new()
                };

                println!("  {} {:<25} {}{}", icon, check.name, check.message, note);
            }
        }

        println!("\n{}", "═".repeat(60).dimmed());
        if report.ok {
            println!("{} All checks passed.\n", "✓".green().bold());
        } else {
            println!(
                "{} Some required checks failed. See above for details.\n",
                "⚠".yellow().bold()
            );
        }
    }

    if !report.ok {
        std::process::exit(1);
    }

    Ok(())
}

fn resolve_node_url(node_url: Option<&str>) -> String {
    crate::config_file::effective_node_url(node_url)
}

fn resolve_ipfs_url() -> String {
    crate::config_file::effective_ipfs_url(None)
}

fn append_remote_node_local_ipfs_warning(checks: &mut Vec<DoctorCheck>, node: &str, ipfs: &str) {
    if crate::config_file::is_remote_node_url(node)
        && crate::config_file::is_local_service_url(ipfs)
    {
        checks.push(DoctorCheck::fail(
            "Fleet IPFS",
            false,
            format!(
                "CREG_NODE_URL is remote ({node}) but CREG_IPFS_URL is local ({ipfs}). \
                 Public testnet admission cannot fetch localhost-only CIDs — set \
                 CREG_IPFS_URL to an IPFS API that node can reach before publish — there is no public R9 gateway yet, so publish from a host running Kubo beside the node."
            ),
        ));
    } else if crate::config_file::is_remote_node_url(node) {
        checks.push(DoctorCheck::pass(
            "Fleet IPFS",
            false,
            format!("remote node with non-local IPFS API ({ipfs})"),
        ));
    }
}

fn is_zero_like_address(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
}

fn normalize_address(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn display_address(value: &str) -> String {
    if is_zero_like_address(value) {
        "<unset>".to_string()
    } else {
        value.to_string()
    }
}

async fn get_json<T: DeserializeOwned>(client: &reqwest::Client, url: &str) -> Result<T> {
    let mut req = client.get(url);
    if let Ok(key) = std::env::var("CREG_OPERATOR_API_KEY") {
        if !key.trim().is_empty() {
            req = req.header("x-operator-key", key.trim());
        }
    }
    req.send()
        .await
        .with_context(|| format!("GET {} failed", url))?
        .error_for_status()
        .with_context(|| format!("GET {} returned an error status", url))?
        .json::<T>()
        .await
        .with_context(|| format!("Could not decode JSON from {}", url))
}

async fn rpc_hex_u64(
    client: &reqwest::Client,
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<u64> {
    let value = rpc_call(client, rpc_url, method, params).await?;
    let hex_value = value
        .as_str()
        .with_context(|| format!("{} did not return a hex string", method))?;
    u64::from_str_radix(hex_value.trim_start_matches("0x"), 16)
        .with_context(|| format!("Could not parse {} response: {}", method, hex_value))
}

async fn rpc_get_code(client: &reqwest::Client, rpc_url: &str, address: &str) -> Result<String> {
    let value = rpc_call(
        client,
        rpc_url,
        "eth_getCode",
        serde_json::json!([address, "latest"]),
    )
    .await?;
    value
        .as_str()
        .map(str::to_string)
        .context("eth_getCode did not return a string")
}

async fn rpc_call(
    client: &reqwest::Client,
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let response = client
        .post(rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1,
        }))
        .send()
        .await
        .with_context(|| format!("RPC {} call to {} failed", method, rpc_url))?
        .error_for_status()
        .with_context(|| {
            format!(
                "RPC {} call to {} returned an error status",
                method, rpc_url
            )
        })?
        .json::<serde_json::Value>()
        .await
        .with_context(|| format!("Could not decode RPC {} response", method))?;

    if let Some(error) = response.get("error") {
        anyhow::bail!("RPC {} returned error: {}", method, error);
    }

    response
        .get("result")
        .cloned()
        .context("RPC response missing result field")
}

fn random_ethereum_address() -> String {
    let mut bytes = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    if bytes.iter().all(|byte| *byte == 0) {
        bytes[0] = 1;
    }
    format!("0x{}", hex::encode(bytes))
}

pub fn default_faucet_url() -> String {
    std::env::var("CREG_FAUCET_URL").unwrap_or_else(|_| "http://127.0.0.1:8082".to_string())
}

pub async fn faucet_drip_probe(
    faucet_url: &str,
    recipient: Option<&str>,
) -> Result<FaucetDripOutcome> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(FAUCET_DRIP_TIMEOUT_SECS))
        .build()?;
    let recipient = recipient
        .map(str::to_string)
        .unwrap_or_else(random_ethereum_address);
    run_faucet_drip_probe(&client, faucet_url, &recipient).await
}

pub fn format_drip_outcome(outcome: &FaucetDripOutcome) -> String {
    format!(
        "recipient={} amount={} tx_hash={} balance_before={} balance_after={}",
        outcome.recipient,
        outcome
            .amount
            .clone()
            .unwrap_or_else(|| "unknown".to_string()),
        outcome
            .tx_hash
            .clone()
            .unwrap_or_else(|| "unknown".to_string()),
        outcome.balance_before,
        outcome.balance_after
    )
}

async fn run_faucet_drip_probe(
    client: &reqwest::Client,
    faucet_url: &str,
    recipient: &str,
) -> Result<FaucetDripOutcome> {
    let before = faucet_balance(client, faucet_url, recipient)
        .await
        .unwrap_or(0);
    let challenge: FaucetChallengeResponse = get_json(
        client,
        &format!("{}/api/challenge", faucet_url.trim_end_matches('/')),
    )
    .await?;
    let nonce = solve_pow(&challenge.challenge, challenge.difficulty);

    let drip_url = format!("{}/api/drip", faucet_url.trim_end_matches('/'));
    let response = client
        .post(&drip_url)
        .timeout(Duration::from_secs(FAUCET_DRIP_TIMEOUT_SECS))
        .json(&serde_json::json!({
            "address": recipient,
            "challenge": challenge.challenge,
            "nonce": nonce,
        }))
        .send()
        .await
        .with_context(|| {
            format!(
                "Faucet drip request failed for {} via {} after {}s",
                recipient, drip_url, FAUCET_DRIP_TIMEOUT_SECS
            )
        })?;

    let status = response.status();
    let body = response
        .text()
        .await
        .with_context(|| format!("Could not read faucet drip response body from {}", drip_url))?;
    let response = serde_json::from_str::<FaucetDripResponse>(&body).with_context(|| {
        format!(
            "Could not decode faucet drip response from {} (status {}): {}",
            drip_url, status, body
        )
    })?;

    if !response.success {
        anyhow::bail!(
            "faucet drip failed for {} (status {}): {}",
            recipient,
            status,
            response.message
        );
    }

    let after = faucet_balance(client, faucet_url, recipient).await?;
    if after <= before {
        anyhow::bail!(
            "faucet drip did not increase balance for {} (before={}, after={})",
            recipient,
            before,
            after
        );
    }

    Ok(FaucetDripOutcome {
        recipient: recipient.to_string(),
        amount: response.amount,
        tx_hash: response.tx_hash,
        balance_before: before,
        balance_after: after,
    })
}

async fn faucet_balance(client: &reqwest::Client, faucet_url: &str, address: &str) -> Result<u128> {
    let response: FaucetBalanceResponse = get_json(
        client,
        &format!(
            "{}/api/balance/{}",
            faucet_url.trim_end_matches('/'),
            address
        ),
    )
    .await?;
    response
        .balance
        .parse::<u128>()
        .with_context(|| format!("Could not parse faucet balance for {}", address))
}

fn solve_pow(challenge: &str, difficulty: u8) -> String {
    let mut nonce = 0u64;
    loop {
        let nonce_str = nonce.to_string();
        let mut hasher = Sha256::new();
        hasher.update(challenge.as_bytes());
        hasher.update(nonce_str.as_bytes());
        let hash = hasher.finalize();

        let mut leading_zeros = 0u8;
        for byte in hash {
            if byte == 0 {
                leading_zeros += 8;
            } else {
                leading_zeros += byte.leading_zeros() as u8;
                break;
            }
            if leading_zeros >= difficulty {
                break;
            }
        }

        if leading_zeros >= difficulty {
            return nonce_str;
        }

        nonce = nonce.saturating_add(1);
    }
}

async fn check_node(node: &str) -> (bool, String) {
    let url = format!("{}/v1/health", node.trim_end_matches('/'));
    let start = Instant::now();

    match reqwest::Client::new()
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let latency = start.elapsed().as_millis();
            (true, format!("{} — {}ms", node, latency))
        }
        Ok(r) => (false, format!("{} returned HTTP {}", node, r.status())),
        Err(e) => (false, format!("Cannot reach {} — {}", node, e)),
    }
}

async fn check_chain_sync(node: &str) -> (bool, String) {
    let url = format!("{}/v1/chain/stats", node.trim_end_matches('/'));
    match reqwest::Client::new()
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>().await {
            Ok(v) => {
                let height = v.get("tip_height").and_then(|h| h.as_u64()).unwrap_or(0);
                let pkgs = v.get("package_count").and_then(|p| p.as_u64()).unwrap_or(0);
                (true, format!("height={} packages={}", height, pkgs))
            }
            Err(_) => (false, "Could not parse chain stats response".into()),
        },
        _ => (false, "Could not reach chain stats endpoint".into()),
    }
}

async fn check_ipfs(ipfs: &str) -> (bool, String) {
    let url = format!("{}/api/v0/id", ipfs.trim_end_matches('/'));
    match reqwest::Client::new()
        .post(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>().await {
            Ok(v) => {
                let id = v.get("ID").and_then(|i| i.as_str()).unwrap_or("unknown");
                (true, format!("{} — peer {}", ipfs, &id[..id.len().min(12)]))
            }
            Err(_) => (true, format!("{} — reachable", ipfs)),
        },
        Ok(r) => (false, format!("{} returned HTTP {}", ipfs, r.status())),
        Err(e) => (
            false,
            format!(
                "IPFS daemon not running at {} — start with 'ipfs daemon'. Error: {}",
                ipfs, e
            ),
        ),
    }
}

fn publisher_stake_rpc_url(options: &DoctorOptions<'_>) -> Option<String> {
    options
        .eth_rpc_url
        .map(str::to_string)
        .or_else(|| std::env::var("SEPOLIA_RPC_URL").ok())
        .or_else(|| std::env::var("CREG_ETH_RPC").ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Optional publisher-readiness check: only active when the operator sets
/// `CREG_PUBLISHER_ADDRESS`, then fails closed on missing config or low stake.
async fn publisher_stake_check(rpc_url: Option<&str>) -> DoctorCheck {
    let raw = std::env::var("CREG_PUBLISHER_ADDRESS")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let Some(raw) = raw else {
        return DoctorCheck::skipped(
            "Publisher stake",
            false,
            "CREG_PUBLISHER_ADDRESS not set; set it (plus CREG_STAKING_ADDR and \
             SEPOLIA_RPC_URL or --eth-rpc-url) to verify on-chain publisher stake",
        );
    };
    let publisher = match crate::publish::canonicalize_publisher_address(&raw) {
        Ok(address) => address,
        Err(error) => {
            return DoctorCheck::fail(
                "Publisher stake",
                true,
                format!("CREG_PUBLISHER_ADDRESS is invalid: {error:#}"),
            );
        }
    };
    let staking = match crate::stake::resolve_staking_addr(None) {
        Ok(address) => address,
        Err(error) => {
            return DoctorCheck::fail("Publisher stake", true, format!("{error:#}"));
        }
    };
    let Some(rpc) = rpc_url.map(str::trim).filter(|value| !value.is_empty()) else {
        return DoctorCheck::fail(
            "Publisher stake",
            true,
            "No RPC URL for the publisher stake check. Pass --eth-rpc-url or set \
             SEPOLIA_RPC_URL (or CREG_ETH_RPC).",
        );
    };
    match crate::stake::preflight_publisher_stake(&publisher, &staking, rpc).await {
        Ok(status) => DoctorCheck::pass(
            "Publisher stake",
            true,
            format!(
                "publisher {publisher} has {} staked (contract minimum {}) at {staking} on chain {}",
                crate::stake::format_creg_amount(status.staked),
                crate::stake::format_creg_amount(status.minimum),
                status.chain_id,
            ),
        ),
        Err(error) => DoctorCheck::fail("Publisher stake", true, format!("{error:#}")),
    }
}

fn check_publisher_key() -> (bool, String) {
    // Check env var first, then config file default location.
    if let Ok(path) = std::env::var("CREG_PUBLISHER_KEY") {
        let p = std::path::Path::new(&path);
        if p.exists() {
            return (true, format!("found at {}", path));
        }
        return (
            false,
            format!("CREG_PUBLISHER_KEY set but file not found: {}", path),
        );
    }

    // Config default: ~/.creg/publisher.key
    let default = dirs::home_dir()
        .unwrap_or_default()
        .join(".creg")
        .join("publisher.key");

    if default.exists() {
        return (true, format!("found at {}", default.display()));
    }

    (
        false,
        "No publisher key found. Run: creg login (or creg keygen)".into(),
    )
}

fn check_authenticated_profile() -> (bool, String) {
    match crate::profile::load_active_profile() {
        Ok(Some(prof)) => {
            let key_path = std::path::Path::new(&prof.key_path);
            let key_exists = key_path.exists();
            let status = if key_exists {
                "key verified"
            } else {
                "key file missing"
            };
            (
                key_exists,
                format!(
                    "EVM {} | Ed25519 {} ({})",
                    prof.wallet_address,
                    &prof.ed25519_pubkey[..std::cmp::min(16, prof.ed25519_pubkey.len())],
                    status
                ),
            )
        }
        Ok(None) => (false, "No active profile. Run: creg login".into()),
        Err(e) => (false, format!("Error reading profile: {e}")),
    }
}

fn is_validator_host() -> bool {
    matches!(
        std::env::var("CREG_IS_VALIDATOR").as_deref(),
        Ok("true") | Ok("1") | Ok("TRUE")
    )
}

fn check_isolated_sandbox() -> (bool, String) {
    let nsjail = which::which("nsjail");
    let docker = which::which("docker");
    let is_validator = is_validator_host();

    if let Ok(path) = nsjail {
        return (true, format!("nsjail at {}", path.display()));
    }
    if let Ok(path) = docker {
        return (
            true,
            format!(
                "docker at {} (OCI fallback — packages receive SB010 unless nsjail is installed)",
                path.display()
            ),
        );
    }

    if is_validator {
        if cfg!(windows) {
            return (
                false,
                "CREG_IS_VALIDATOR=true on native Windows has no isolated engine — \
                 package votes abstain. Run Linux with nsjail or Dockerfile (--target secure-node)."
                    .into(),
            );
        }
        return (
            false,
            "CREG_IS_VALIDATOR=true requires nsjail or Docker — \
             run ./scripts/install-nsjail.sh or use Dockerfile (--target secure-node)"
                .into(),
        );
    }

    if cfg!(windows) {
        return (
            true,
            "observer on Windows — nsjail not required (this host cannot produce counting votes)"
                .into(),
        );
    }
    (
        false,
        "nsjail not in PATH — run ./scripts/install-nsjail.sh (Linux) or use Dockerfile (--target secure-node)"
            .into(),
    )
}

fn check_gpg() -> (bool, String) {
    let pgp_configured = std::env::var("CREG_PGP_PRIVATE_KEY_PATH")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .is_some()
        || std::env::var("CREG_PGP_SIG")
            .ok()
            .filter(|p| !p.trim().is_empty())
            .is_some();
    match which::which("gpg") {
        Ok(p) => {
            // Get gpg version
            let ver = std::process::Command::new("gpg")
                .arg("--version")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| s.lines().next().map(String::from))
                .unwrap_or_else(|| "unknown version".into());
            (true, format!("{} — {}", p.display(), ver.trim()))
        }
        Err(_) if !pgp_configured => (
            true,
            "not configured — optional unless CREG_PGP_PRIVATE_KEY_PATH is set".into(),
        ),
        Err(_) => (false, "gpg not in PATH — PGP signing unavailable".into()),
    }
}

fn check_config_file() -> (bool, String) {
    let cfg_path = dirs::home_dir()
        .unwrap_or_default()
        .join(".creg")
        .join("config.toml");

    if cfg_path.exists() {
        (true, format!("found at {}", cfg_path.display()))
    } else {
        (
            false,
            format!(
                "not found at {} — run: creg config init",
                cfg_path.display()
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn has_yara_rules_detects_yar_and_yara_within_depth() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_yara_rules_in_dir(dir.path(), 0));

        let nested = dir.path().join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("sample.yar"), b"rule x { condition: false }").unwrap();
        assert!(has_yara_rules_in_dir(dir.path(), 0));
    }

    #[test]
    fn yara_check_names_resolved_default_path_when_env_unset() {
        let cwd = tempfile::tempdir().unwrap();
        let check = yara_rules_check(None, Some(cwd.path()), false);

        assert_eq!(check.status, "fail");
        assert!(!check.required);
        let expected = cwd.path().join(DEFAULT_YARA_RULES_DIR);
        assert!(
            check.message.contains(&expected.display().to_string()),
            "{}",
            check.message
        );
        assert!(check.message.contains("CREG_YARA_RULES_DIR unset"));
        assert!(check.message.contains("does not exist"));
        assert!(check
            .message
            .contains("set CREG_YARA_RULES_DIR to an absolute path"));
    }

    #[test]
    fn yara_check_resolves_relative_env_value_against_cwd() {
        let cwd = tempfile::tempdir().unwrap();
        let rules = cwd.path().join("my-rules");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(rules.join("x.yar"), b"rule x { condition: false }").unwrap();

        let check = yara_rules_check(Some("my-rules"), Some(cwd.path()), true);

        assert_eq!(check.status, "pass");
        assert!(
            check.message.contains(&rules.display().to_string()),
            "{}",
            check.message
        );
        assert!(check
            .message
            .contains("CREG_YARA_RULES_DIR=my-rules read from the current directory"));
    }

    #[test]
    fn yara_check_reports_empty_absolute_dir_without_relative_hint() {
        let dir = tempfile::tempdir().unwrap();
        let configured = dir.path().display().to_string();
        let unrelated_cwd = tempfile::tempdir().unwrap();

        let check = yara_rules_check(Some(&configured), Some(unrelated_cwd.path()), true);

        assert_eq!(check.status, "fail");
        assert!(check.required);
        assert!(check.message.starts_with(&configured), "{}", check.message);
        assert!(check.message.contains("has no .yar/.yara rules"));
        assert!(check.message.contains("from CREG_YARA_RULES_DIR"));
        assert!(!check.message.contains("current directory"));
        assert!(!check.message.contains("absolute path"));
    }

    #[test]
    fn publisher_stake_check_is_skipped_without_publisher_address() {
        let _guard = ENV_LOCK.lock().unwrap();
        let previous = std::env::var("CREG_PUBLISHER_ADDRESS").ok();
        std::env::remove_var("CREG_PUBLISHER_ADDRESS");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let check = runtime.block_on(publisher_stake_check(Some("http://127.0.0.1:1")));

        match previous {
            Some(value) => std::env::set_var("CREG_PUBLISHER_ADDRESS", value),
            None => std::env::remove_var("CREG_PUBLISHER_ADDRESS"),
        }
        assert_eq!(check.status, "skipped");
        assert!(!check.required);
        assert!(check.message.contains("CREG_PUBLISHER_ADDRESS"));
    }

    #[test]
    fn publisher_stake_check_rejects_invalid_publisher_address() {
        let _guard = ENV_LOCK.lock().unwrap();
        let previous = std::env::var("CREG_PUBLISHER_ADDRESS").ok();
        std::env::set_var("CREG_PUBLISHER_ADDRESS", "not-an-address");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let check = runtime.block_on(publisher_stake_check(Some("http://127.0.0.1:1")));

        match previous {
            Some(value) => std::env::set_var("CREG_PUBLISHER_ADDRESS", value),
            None => std::env::remove_var("CREG_PUBLISHER_ADDRESS"),
        }
        assert_eq!(check.status, "fail");
        assert!(check.required);
        assert!(check.message.contains("CREG_PUBLISHER_ADDRESS is invalid"));
    }

    #[test]
    fn lightweight_fleet_checks_report_yara_and_osv_snapshot_without_validator_crates() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("test.yara"), b"rule t { condition: true }").unwrap();
        let snap = dir.path().join("osv.json");
        std::fs::write(&snap, b"{}").unwrap();

        std::env::set_var("CREG_YARA_RULES_DIR", dir.path());
        std::env::set_var("CREG_OSV_SNAPSHOT_EPOCH", "osv-2026-11-24");
        std::env::set_var("CREG_OSV_SNAPSHOT_PATH", &snap);

        let mut checks = Vec::new();
        append_fleet_consensus_checks(&mut checks);

        std::env::remove_var("CREG_YARA_RULES_DIR");
        std::env::remove_var("CREG_OSV_SNAPSHOT_EPOCH");
        std::env::remove_var("CREG_OSV_SNAPSHOT_PATH");

        let yara = checks
            .iter()
            .find(|c| c.name == "YARA rules directory")
            .unwrap();
        assert_eq!(yara.status, "pass");
        let osv = checks
            .iter()
            .find(|c| c.name == "OSV snapshot profile")
            .unwrap();
        assert_eq!(osv.status, "pass");
        assert!(osv.message.contains("osv-2026-11-24"));
    }
}
