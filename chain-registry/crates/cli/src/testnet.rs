// crates/cli/src/testnet.rs
// Testnet utilities and commands

use crate::doctor;
use anyhow::{bail, Context, Result};
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Testnet configuration
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestnetConfig {
    pub network: String,
    pub chain_id: u64,
    pub rpc_url: String,
    pub token_contract: String,
    pub staking_contract: String,
    pub faucet_url: String,
    pub node_url: String,
}

impl Default for TestnetConfig {
    fn default() -> Self {
        Self {
            network: "testnet".to_string(),
            chain_id: 31337,
            rpc_url: "http://localhost:8545".to_string(),
            token_contract: std::env::var("TESTNET_TOKEN_ADDR").unwrap_or_default(),
            staking_contract: std::env::var("TESTNET_STAKING_ADDR").unwrap_or_default(),
            faucet_url: "http://localhost:8082".to_string(),
            node_url: "http://localhost:8080".to_string(),
        }
    }
}

/// Request test tokens from faucet
pub async fn drip(address: &str, faucet_url: Option<&str>) -> Result<()> {
    let url = faucet_url
        .map(str::to_string)
        .unwrap_or_else(doctor::default_faucet_url);

    // Validate address
    if !address.starts_with("0x") || address.len() != 42 {
        bail!("Invalid Ethereum address format. Expected: 0x... (42 chars)");
    }

    println!(
        "{} Requesting test tokens for {}",
        "💧".cyan(),
        address.cyan()
    );
    println!("  Faucet: {}", url);

    let outcome = doctor::faucet_drip_probe(&url, Some(address))
        .await
        .with_context(|| format!("Failed to request test tokens from {}", url))?;

    println!("\n{} Test tokens received!", "✓".green().bold());
    if let Some(amount) = &outcome.amount {
        println!("  Amount: {}", amount.yellow());
    }
    if let Some(tx_hash) = &outcome.tx_hash {
        println!("  Transaction: {}", tx_hash.dimmed());
    }
    println!(
        "  Balance delta: {} -> {}",
        outcome.balance_before.to_string().dimmed(),
        outcome.balance_after.to_string().green()
    );
    println!(
        "\n{} You can now stake tokens and use the testnet.",
        "💡".yellow()
    );
    println!("  Stake as publisher: creg testnet stake-publisher 1 --key-file ~/.creg/eth.key");
    println!("  Stake as validator: creg testnet stake-validator 100 --key-ref env:CREG_ETH_KEY");

    Ok(())
}

/// Check testnet status
pub async fn status(node_url: Option<&str>) -> Result<()> {
    let url = node_url.unwrap_or("http://localhost:8080");
    let client = reqwest::Client::new();

    println!("{}", "Chain Registry Testnet Status".bold().underline());
    println!();

    // Check node
    let mut node_online = false;
    match client.get(format!("{}/v1/health", url)).send().await {
        Ok(resp) if resp.status().is_success() => {
            node_online = true;
            println!("{} Node: {}", "●".green(), "Online".green());

            // Try to get chain info
            if let Ok(info) = client.get(format!("{}/v1/chain/stats", url)).send().await {
                if let Ok(data) = info.json::<serde_json::Value>().await {
                    if let Some(tip) = data["tip_height"].as_u64() {
                        println!("  Chain tip: {}", tip.to_string().cyan());
                    }
                }
            }
            // Try to get admission summary
            if let Ok(adm_resp) = client
                .get(format!("{}/v1/public/validator/admission-status", url))
                .send()
                .await
            {
                if adm_resp.status().is_success() {
                    if let Ok(report) = adm_resp
                        .json::<crate::validator_onboarding::AdmissionStatusReport>()
                        .await
                    {
                        if let Some(issue) = report.authority_issue() {
                            println!("  Admission: {}", issue.yellow());
                        } else {
                            println!(
                                "  Admission: {} active validator(s) | L1 quorum {}/epoch {:?} | {} applicant(s)",
                                report.network.active_validators,
                                report.network.required_l1_approvals,
                                report.network.validator_set_epoch,
                                report.applicants.len()
                            );
                            if let Some(issue) = &report.local_node.admission_signer_issue {
                                println!("  Signer issue: {}", issue.yellow());
                            }
                            for app in report.applicants.iter().take(5) {
                                println!(
                                    "    - {} [{}]: L1 {}/{} | tx={} | act={:?} | vote={:?} — {}",
                                    app.node_id,
                                    app.stage,
                                    app.l1_approvals_collected,
                                    app.l1_approvals_required,
                                    app.l1_tx_status,
                                    app.voting_activation_height,
                                    app.first_finalized_vote_height,
                                    app.stage_reason
                                );
                            }
                        }
                    }
                } else if adm_resp.status() == reqwest::StatusCode::NOT_FOUND {
                    println!(
                        "  Admission: {}",
                        "telemetry endpoint /v1/public/validator/admission-status not yet deployed (HTTP 404)"
                            .yellow()
                    );
                }
            }
        }
        _ => println!("{} Node: {}", "●".red(), "Offline".red()),
    }

    // Check faucet
    match client.get("http://localhost:8082/health").send().await {
        Ok(resp) if resp.status().is_success() => {
            println!("{} Faucet: {}", "●".green(), "Online".green());

            // Get faucet stats
            if let Ok(stats) = client.get("http://localhost:8082/api/stats").send().await {
                if let Ok(data) = stats.json::<serde_json::Value>().await {
                    if let Some(amount) = data["drip_amount"].as_str() {
                        let amt = amount.parse::<u128>().unwrap_or(0) / 10u128.pow(18);
                        println!("  Drip amount: {} tCREG", amt.to_string().cyan());
                    }
                    if let Some(cd) = data["cooldown_seconds"].as_u64() {
                        println!("  Cooldown: {} seconds", cd.to_string().cyan());
                    }
                }
            }
        }
        _ => println!("{} Faucet: {}", "●".red(), "Offline".red()),
    }

    // Check explorer (check Docker testnet port 3007 and Vite dev port 3000)
    let (explorer_online, explorer_url) = if client
        .get("http://localhost:3007")
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
    {
        (true, "http://localhost:3007")
    } else if client
        .get("http://localhost:3000")
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
    {
        (true, "http://localhost:3000")
    } else {
        (false, "http://localhost:3007")
    };

    if explorer_online {
        println!(
            "{} Explorer: {} ({})",
            "●".green(),
            "Online".green(),
            explorer_url.cyan()
        );
    } else {
        println!("{} Explorer: {}", "●".red(), "Offline".red());
    }

    println!();
    println!("{}", "URLs:".bold());
    println!("  Node:     {}", url);
    println!("  Faucet:   http://localhost:8082");
    println!("  Explorer: {}", explorer_url);

    // The node is this command's primary subject: offline is a
    // failure exit, not a successful report (F-04).
    if !node_online {
        bail!("testnet node at {url} is offline");
    }
    Ok(())
}

/// Stake as publisher on testnet. `amount_wei` is exact integer wei (ECA-19).
/// Sends in-process via [`crate::stake::execute_stake`] — no `cast`
/// subprocess and no private key on argv (F-08).
pub async fn stake_publisher(amount_wei: u128, key: &str, rpc_url: Option<&str>) -> Result<()> {
    let rpc = crate::stake::resolve_rpc_url(rpc_url);
    let staking = crate::stake::resolve_staking_addr(None)?;
    let token = crate::stake::resolve_token_addr(None)?;

    if amount_wei < 10u128.pow(crate::secret_input::TOKEN_DECIMALS) {
        bail!("Minimum publisher stake on testnet is 1 tCREG");
    }

    println!(
        "{} Staking {} tCREG as publisher",
        "💰".cyan(),
        crate::secret_input::format_wei(amount_wei)
    );
    println!("  Contract: {}", staking.dimmed());
    println!("  Network:  {} (Testnet)", rpc.dimmed());
    println!("\n  Approving token spend and staking...");
    let (approve_hash, stake_hash) = crate::stake::execute_stake(
        key,
        &rpc,
        &token,
        &staking,
        amount_wei,
        crate::stake::StakeRole::Publisher,
    )
    .await
    .context("publisher stake failed")?;
    println!("  Approve: {approve_hash}");
    println!("  Stake:   {stake_hash}");
    println!("\n{}", "✓ Stake successful!".green().bold());
    println!("  You can now publish packages on the testnet.");
    println!("\n{} Next steps:", "💡".yellow());
    println!("  1. Generate publisher key: creg keygen publisher");
    println!("  2. Publish a package: creg publish <tarball>");
    Ok(())
}

/// Stake as validator on testnet. `amount_wei` is exact integer wei (ECA-19).
pub async fn stake_validator(amount_wei: u128, key: &str, rpc_url: Option<&str>) -> Result<()> {
    let rpc = crate::stake::resolve_rpc_url(rpc_url);
    let staking = crate::stake::resolve_staking_addr(None)?;
    let token = crate::stake::resolve_token_addr(None)?;

    if amount_wei < 100 * 10u128.pow(crate::secret_input::TOKEN_DECIMALS) {
        bail!("Minimum validator stake on testnet is 100 tCREG");
    }

    println!(
        "{} Staking {} tCREG as validator",
        "🔐".cyan(),
        crate::secret_input::format_wei(amount_wei)
    );
    println!("  Contract: {}", staking.dimmed());
    println!("  Network:  {} (Testnet)", rpc.dimmed());
    println!("\n  Approving token spend and applying as validator...");
    let (approve_hash, stake_hash) = crate::stake::execute_stake(
        key,
        &rpc,
        &token,
        &staking,
        amount_wei,
        crate::stake::StakeRole::Validator,
    )
    .await
    .context("validator application failed")?;
    println!("  Approve: {approve_hash}");
    println!("  Apply:   {stake_hash}");
    println!("\n{}", "✓ Validator application submitted!".green().bold());
    println!("  Your stake is pending activation by the operator.");
    println!("\n{} Next steps:", "💡".yellow());
    println!("  1. Generate validator key: creg keygen validator");
    println!("  2. Start validator node:");
    println!("     CREG_IS_VALIDATOR=true CREG_VALIDATOR_KEY=<key> creg-node");
    Ok(())
}

/// Reset the local testnet cluster (delete its data directory).
///
/// Actually deletes — guarded so it cannot be aimed at an arbitrary
/// directory: the target must look like a cluster root (contain
/// `cluster.json` or `node-*` dirs), must not be live (stop first),
/// and `--yes` is required (F-07).
pub fn reset(data_dir: Option<PathBuf>, yes: bool) -> Result<()> {
    let dir = data_dir.unwrap_or_else(default_cluster_data_dir);

    if !dir.exists() {
        println!(
            "{} Nothing to reset: {} does not exist.",
            "ℹ".blue(),
            dir.display()
        );
        return Ok(());
    }
    let looks_like_cluster = dir.join("cluster.json").exists()
        || std::fs::read_dir(&dir).is_ok_and(|mut entries| {
            entries.any(|entry| {
                entry.is_ok_and(|e| e.file_name().to_string_lossy().starts_with("node-"))
            })
        });
    if !looks_like_cluster {
        bail!(
            "{} does not look like a testnet cluster directory (no cluster.json or node-* dirs) — refusing to delete it",
            dir.display()
        );
    }
    if dir.join("cluster.json").exists() {
        bail!(
            "a cluster state file exists at {} — run `creg testnet stop` first so running nodes are shut down before their data is deleted (if that state is stale, delete cluster.json manually and rerun)",
            dir.display()
        );
    }
    if !yes {
        bail!(
            "refusing to delete {} without --yes (this removes all local chain data and validator keys in it)",
            dir.display()
        );
    }

    println!("{} Testnet Reset", "⚠️".yellow().bold());
    println!("Deleting local testnet data at {} ...", dir.display());
    std::fs::remove_dir_all(&dir)
        .with_context(|| format!("delete cluster data directory {}", dir.display()))?;
    println!("  {} Deleted {}.", "✓".green(), dir.display());
    println!("Docker volumes (if any) must be reset separately:");
    println!("  docker compose --env-file .env.testnet -f docker-compose.testnet.yml down -v");
    Ok(())
}

// ── Multi-Node Cluster Orchestration ──────────────────────────────────────────

/// Metadata for a running testnet node in the local cluster
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterNodeInfo {
    pub id: String,
    pub index: usize,
    pub http_port: u16,
    pub p2p_port: u16,
    pub grpc_port: u16,
    pub data_dir: PathBuf,
    pub pid: Option<u32>,
    /// Executable the PID was spawned from — `stop` verifies a live
    /// process still matches this before signalling it.
    #[serde(default)]
    pub exe_path: Option<PathBuf>,
    #[serde(default)]
    pub started_at_unix: Option<u64>,
}

/// Cluster topology state file saved to `cluster.json`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestnetClusterState {
    pub node_count: usize,
    pub created_at: u64,
    pub nodes: Vec<ClusterNodeInfo>,
    pub faucet_port: u16,
    pub bootnode_multiaddr: String,
}

/// Resolve the default testnet cluster data directory (`~/.creg/testnet`)
pub fn default_cluster_data_dir() -> PathBuf {
    dirs::home_dir()
        .map(|h| h.join(".creg").join("testnet"))
        .unwrap_or_else(|| PathBuf::from("./.creg-testnet"))
}

/// Resolve the `creg-node` binary: `CREG_NODE_BIN` env, then a sibling
/// of the running executable, then PATH.
fn resolve_node_binary() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("CREG_NODE_BIN") {
        let path = PathBuf::from(explicit.trim());
        if path.is_file() {
            return Ok(path);
        }
        bail!("CREG_NODE_BIN={} does not exist", path.display());
    }
    let exe_name = if cfg!(windows) {
        "creg-node.exe"
    } else {
        "creg-node"
    };
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    if let Ok(found) = which::which("creg-node") {
        return Ok(found);
    }
    bail!(
        "creg-node binary not found (looked next to creg and on PATH). \
         Build it with `cargo build -p chain-registry-node --bin creg-node` \
         (needs MSVC + LLVM/libclang on Windows), install a release archive, \
         or set CREG_NODE_BIN=/path/to/creg-node."
    )
}

/// One node's generated identity for the local cluster.
struct GeneratedValidator {
    id: String,
    seed_hex: String,
    pubkey_hex: String,
    eth_address: String,
}

fn generate_validators(count: usize) -> Vec<GeneratedValidator> {
    use common::crypto::SigningKey;
    use rand::RngCore;
    let mut rng = rand::rngs::OsRng;
    (1..=count)
        .map(|i| {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            let seed_hex = hex::encode(seed);
            let signing = SigningKey::from_ed25519_seed(&seed);
            GeneratedValidator {
                id: format!("validator-node-{i}"),
                eth_address: crate::keygen::derive_eth_address(&seed_hex)
                    .unwrap_or_else(|| "0x0000000000000000000000000000000000000000".to_string()),
                pubkey_hex: signing.public_key().to_hex(),
                seed_hex,
            }
        })
        .collect()
}

fn validator_set_json(validators: &[GeneratedValidator]) -> String {
    let entries: Vec<serde_json::Value> = validators
        .iter()
        .map(|v| {
            serde_json::json!({
                "id": v.id,
                "alias": v.id,
                "pubkey": v.pubkey_hex,
                "eth_address": v.eth_address,
                "stake": 100,
                "reputation": 100,
                "status": "active",
            })
        })
        .collect();
    serde_json::json!({ "validators": entries }).to_string()
}

/// Start a multi-node local testnet cluster: spawn real `creg-node`
/// processes (legacy env-config mode, no signed spec), wait for each
/// node's `/v1/health`, and record the real PIDs (F-07).
pub async fn start_cluster(
    node_count: usize,
    port_base: u16,
    data_dir: Option<PathBuf>,
    background: bool,
) -> Result<()> {
    let nodes = node_count.max(1);
    let root_dir = data_dir.unwrap_or_else(default_cluster_data_dir);
    let state_file = root_dir.join("cluster.json");
    if state_file.exists() {
        bail!(
            "a cluster is already configured at {} — run `creg testnet stop` first (or delete cluster.json if that state is stale)",
            root_dir.display()
        );
    }
    let node_bin = resolve_node_binary()?;
    std::fs::create_dir_all(&root_dir)
        .with_context(|| format!("Failed to create cluster directory {:?}", root_dir))?;

    println!(
        "\n{}",
        "================================================================================".cyan()
    );
    println!(
        "  {}",
        format!(
            "LAUNCHING LOCAL TESTNET CLUSTER ({} VALIDATOR NODES)",
            nodes
        )
        .bold()
        .cyan()
    );
    println!(
        "{}\n",
        "================================================================================".cyan()
    );
    println!("  Node binary: {}", node_bin.display());

    let bootnode_p2p_port = port_base + 1000;
    let bootnode_addr = format!("/ip4/127.0.0.1/tcp/{}", bootnode_p2p_port);
    let faucet_port = port_base + 2;
    let validators = generate_validators(nodes);
    let validator_set = validator_set_json(&validators);

    let mut operator_key_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut operator_key_bytes);
    let operator_key = hex::encode(operator_key_bytes);
    std::fs::write(root_dir.join("operator.key"), &operator_key)?;

    let http_ports: Vec<u16> = (1..=nodes)
        .map(|i| port_base + ((i as u16 - 1) * 10))
        .collect();
    let p2p_ports: Vec<u16> = (1..=nodes)
        .map(|i| port_base + 1000 + ((i as u16 - 1) * 10))
        .collect();

    // Port preflight: an occupied HTTP port would otherwise let the
    // health check pass against someone else's node while ours died
    // on bind (observed live against a Docker-forwarded validator).
    for port in http_ports.iter().chain(p2p_ports.iter()) {
        if std::net::TcpListener::bind(("127.0.0.1", *port)).is_err() {
            bail!(
                "port {port} is already in use — choose another --port-base (ports are base+10/node, p2p at base+1000)"
            );
        }
    }

    let mut children: Vec<std::process::Child> = Vec::new();
    let mut cluster_nodes = Vec::new();
    let started_at = chrono::Utc::now().timestamp() as u64;

    for (idx, validator) in validators.iter().enumerate() {
        let i = idx + 1;
        let http_port = http_ports[idx];
        let p2p_port = p2p_ports[idx];
        let grpc_port = 50050 + i as u16;
        let node_data_dir = root_dir.join(format!("node-{i}"));
        std::fs::create_dir_all(&node_data_dir)?;

        let p2p_seeds: Vec<String> = p2p_ports
            .iter()
            .filter(|port| **port != p2p_port)
            .map(|port| format!("/ip4/127.0.0.1/tcp/{port}"))
            .collect();
        let http_peers: Vec<String> = http_ports
            .iter()
            .filter(|port| **port != http_port)
            .map(|port| format!("http://127.0.0.1:{port}"))
            .collect();

        let log_path = node_data_dir.join("node.log");
        let log_file = std::fs::File::create(&log_path)
            .with_context(|| format!("create node log {}", log_path.display()))?;
        let log_err = log_file.try_clone()?;

        let mut command = std::process::Command::new(&node_bin);
        // Strip inherited CREG_* so the operator's shell config (e.g. a
        // signed-spec URL for the public fleet) cannot leak into the
        // local cluster's boot mode.
        for (key, _) in std::env::vars() {
            if key.starts_with("CREG_") {
                command.env_remove(&key);
            }
        }
        command
            .env("CREG_TESTNET", "true")
            .env("CREG_CHAIN_ID", "creg-local-testnet")
            .env("CREG_LISTEN", format!("127.0.0.1:{http_port}"))
            .env("CREG_P2P_LISTEN", format!("/ip4/127.0.0.1/tcp/{p2p_port}"))
            .env("CREG_P2P_SEEDS", p2p_seeds.join(","))
            .env("CREG_ALLOW_EMPTY_P2P_SEEDS", "true")
            .env("CREG_PEERS", http_peers.join(","))
            .env("CREG_DATA_DIR", &node_data_dir)
            .env("CREG_NODE_ID", &validator.id)
            .env("CREG_IS_VALIDATOR", "true")
            .env("CREG_VALIDATOR_KEY", &validator.seed_hex)
            .env("CREG_VALIDATOR_SET", &validator_set)
            .env("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM", "true")
            .env("CREG_GRPC_LISTEN", format!("127.0.0.1:{grpc_port}"))
            .env("CREG_OPERATOR_API_KEY", &operator_key)
            .stdin(std::process::Stdio::null())
            .stdout(log_file)
            .stderr(log_err);
        // Own process group so a terminal Ctrl+C reaches the nodes
        // only through our explicit shutdown path, not the console's.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            command.creation_flags(CREATE_NEW_PROCESS_GROUP);
        }

        println!("  {} Starting {}...", "►".green(), validator.id.bold());
        println!(
            "    HTTP: http://127.0.0.1:{} | P2P: {} | gRPC: 127.0.0.1:{}",
            http_port.to_string().cyan(),
            p2p_port.to_string().yellow(),
            grpc_port.to_string().magenta()
        );
        println!("    Data: {:?}  Log: {:?}", node_data_dir, log_path);

        match command.spawn() {
            Ok(child) => {
                cluster_nodes.push(ClusterNodeInfo {
                    id: validator.id.clone(),
                    index: i,
                    http_port,
                    p2p_port,
                    grpc_port,
                    data_dir: node_data_dir,
                    pid: Some(child.id()),
                    exe_path: Some(node_bin.clone()),
                    started_at_unix: Some(started_at),
                });
                children.push(child);
            }
            Err(err) => {
                for mut child in children {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                return Err(err)
                    .with_context(|| format!("spawn {} for {}", node_bin.display(), validator.id));
            }
        }
    }

    // Health-wait: every node must answer /v1/health, and none may
    // have exited early. On failure, kill what we started.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let mut healthy = vec![false; nodes];
    while std::time::Instant::now() < deadline && healthy.iter().any(|h| !h) {
        for (idx, child) in children.iter_mut().enumerate() {
            if let Some(status) = child.try_wait()? {
                for mut child in children {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                bail!(
                    "{} exited early ({status}) — see {}",
                    cluster_nodes[idx].id,
                    cluster_nodes[idx].data_dir.join("node.log").display()
                );
            }
        }
        for (idx, ok) in healthy.iter_mut().enumerate() {
            if !*ok {
                let url = format!("http://127.0.0.1:{}/v1/health", http_ports[idx]);
                if let Ok(resp) = client.get(&url).send().await {
                    *ok = resp.status().is_success();
                }
            }
        }
        if healthy.iter().any(|h| !h) {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
    if healthy.iter().any(|h| !h) {
        let down: Vec<&str> = cluster_nodes
            .iter()
            .zip(&healthy)
            .filter(|(_, ok)| !**ok)
            .map(|(node, _)| node.id.as_str())
            .collect();
        for mut child in children {
            let _ = child.kill();
            let _ = child.wait();
        }
        bail!(
            "node(s) {} did not become healthy within 90s — see node.log in each data dir under {}",
            down.join(", "),
            root_dir.display()
        );
    }
    // Final liveness recheck: health answers could have come from a
    // foreign process on a colliding port while our child died on
    // bind. Every spawned child must still be running.
    for (idx, child) in children.iter_mut().enumerate() {
        if let Some(status) = child.try_wait()? {
            for mut child in children {
                let _ = child.kill();
                let _ = child.wait();
            }
            bail!(
                "{} exited ({status}) although its HTTP port answered — \
                 the port is likely owned by another process. See {}",
                cluster_nodes[idx].id,
                cluster_nodes[idx].data_dir.join("node.log").display()
            );
        }
    }

    let state = TestnetClusterState {
        node_count: nodes,
        created_at: started_at,
        nodes: cluster_nodes,
        faucet_port,
        bootnode_multiaddr: bootnode_addr.clone(),
    };
    std::fs::write(&state_file, serde_json::to_string_pretty(&state)?)?;

    println!("\n{} Local Testnet Cluster active!", "✓".green().bold());
    println!("  Bootnode: {}", bootnode_addr.green());
    println!("  API:      http://127.0.0.1:{}", http_ports[0]);
    println!("  Topology: Saved to {:?}", state_file);
    println!("  Operator key: {}/operator.key", root_dir.display());

    if background {
        // Children keep running after creg exits (dropping a Child
        // handle does not terminate it); `testnet stop` owns them now.
        std::mem::forget(children);
        return Ok(());
    }

    println!(
        "\n{} Cluster running in foreground (Press Ctrl+C to stop)",
        "●".green()
    );
    println!("  To query status in another terminal: `creg testnet status`");
    println!("  To request testnet tokens:          `creg testnet drip 0x...`\n");
    tokio::signal::ctrl_c().await?;
    println!("\nStopping cluster...");
    for mut child in children {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_file(&state_file);
    println!("  {} Cluster stopped.", "✓".green());
    Ok(())
}

/// What a recorded PID currently is, checked immediately before any
/// signal: the PID recorded at spawn, re-verified against the
/// executable it was spawned from. Anything else is never signalled.
#[derive(Debug, PartialEq)]
enum RecordedProcess {
    /// No such process — already stopped.
    Gone,
    /// Alive and still running the recorded executable.
    Ours,
    /// Alive but a different executable (PID recycled, or stale state
    /// from before F-07 recorded fake PIDs).
    NotOurs(Option<PathBuf>),
}

fn recorded_process_state(pid: u32, recorded_exe: Option<&PathBuf>) -> RecordedProcess {
    let Some(live_exe) = live_process_exe(pid) else {
        return RecordedProcess::Gone;
    };
    let matches = match recorded_exe {
        Some(expected) => {
            let live_name = live_exe
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase());
            let want_name = expected
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase());
            live_name.is_some() && live_name == want_name
        }
        // Legacy state files (pre-F-07) recorded invented PIDs with no
        // exe: only a creg-node process could plausibly be ours.
        None => live_exe
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase().starts_with("creg-node"))
            .unwrap_or(false),
    };
    if matches {
        RecordedProcess::Ours
    } else {
        RecordedProcess::NotOurs(Some(live_exe))
    }
}

#[cfg(windows)]
fn live_process_exe(pid: u32) -> Option<PathBuf> {
    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "(Get-CimInstance Win32_Process -Filter \"ProcessId={pid}\" \
                 -ErrorAction SilentlyContinue).ExecutablePath"
            ),
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(PathBuf::from(text))
    }
}

#[cfg(not(windows))]
fn live_process_exe(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(windows)]
fn terminate_recorded_pid(pid: u32, force: bool) {
    let mut cmd = std::process::Command::new("taskkill");
    cmd.args(["/PID", &pid.to_string()]);
    if force {
        cmd.arg("/F");
    }
    let _ = cmd.output();
}

#[cfg(not(windows))]
fn terminate_recorded_pid(pid: u32, force: bool) {
    let signal = if force { "-9" } else { "-TERM" };
    let _ = std::process::Command::new("kill")
        .args([signal, &pid.to_string()])
        .output();
}

/// Stop a running multi-node local testnet cluster: signal exactly
/// the PIDs recorded in `cluster.json`, each re-verified against the
/// executable it was spawned from (F-07).
pub async fn stop_cluster(data_dir: Option<PathBuf>) -> Result<()> {
    let root_dir = data_dir.unwrap_or_else(default_cluster_data_dir);
    let state_file = root_dir.join("cluster.json");

    if !state_file.exists() {
        println!(
            "{} No active testnet cluster found in {:?}",
            "ℹ".blue(),
            root_dir
        );
        return Ok(());
    }

    let content = std::fs::read_to_string(&state_file)?;
    let state: TestnetClusterState = serde_json::from_str(&content)?;

    println!(
        "{} Stopping {} validator nodes in cluster...",
        "🛑".red(),
        state.nodes.len().to_string().yellow()
    );

    let mut survivors: Vec<String> = Vec::new();
    for node in &state.nodes {
        let Some(pid) = node.pid else {
            println!("  {} {}: no PID recorded", "•".dimmed(), node.id.dimmed());
            continue;
        };
        match recorded_process_state(pid, node.exe_path.as_ref()) {
            RecordedProcess::Gone => {
                println!("  ✓ {} already stopped (pid {pid})", node.id.dimmed());
            }
            RecordedProcess::NotOurs(live) => {
                println!(
                    "  {} {}: pid {pid} now runs {} — NOT signalling it",
                    "⚠".yellow(),
                    node.id,
                    live.map(|p| p.display().to_string())
                        .unwrap_or_else(|| "another program".into())
                );
                survivors.push(format!("{} (pid {pid}, identity mismatch)", node.id));
            }
            RecordedProcess::Ours => {
                terminate_recorded_pid(pid, false);
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                match recorded_process_state(pid, node.exe_path.as_ref()) {
                    RecordedProcess::Gone => {
                        println!("  ✓ Terminated node: {} (pid {pid})", node.id.dimmed());
                    }
                    RecordedProcess::Ours => {
                        terminate_recorded_pid(pid, true);
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        if recorded_process_state(pid, node.exe_path.as_ref())
                            == RecordedProcess::Gone
                        {
                            println!(
                                "  ✓ Terminated node (forced): {} (pid {pid})",
                                node.id.dimmed()
                            );
                        } else {
                            survivors.push(format!("{} (pid {pid}, still running)", node.id));
                        }
                    }
                    RecordedProcess::NotOurs(_) => {
                        survivors.push(format!("{} (pid {pid}, identity changed)", node.id));
                    }
                }
            }
        }
    }

    if !survivors.is_empty() {
        bail!(
            "could not stop: {}. cluster.json kept at {} for inspection/retry; \
             no other processes were signalled.",
            survivors.join(", "),
            state_file.display()
        );
    }

    let _ = std::fs::remove_file(&state_file);
    println!(
        "\n{} Local testnet cluster stopped and state cleaned.",
        "✓".green().bold()
    );

    Ok(())
}

/// Show testnet documentation
pub fn docs() {
    println!(
        "{}",
        r#"
╔══════════════════════════════════════════════════════════════════════════╗
║                     Chain Registry Testnet Guide                         ║
╚══════════════════════════════════════════════════════════════════════════╝

QUICK START
───────────
1. Start the 4-node testnet cluster:
    creg testnet start --nodes 4

2. Check live status:
    creg testnet status

3. Get test tokens:
    creg testnet drip 0xYourAddress

4. Stake and participate:
    creg testnet stake-publisher 1 --key-file ~/.creg/eth.key
    creg testnet stake-validator 100 --key-ref env:CREG_ETH_KEY

5. Stop the cluster:
    creg testnet stop
"#
        .cyan()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_validators_and_set_json_are_well_formed() {
        let validators = generate_validators(3);
        assert_eq!(validators.len(), 3);
        let mut ids = std::collections::HashSet::new();
        for v in &validators {
            assert!(ids.insert(v.id.clone()));
            assert_eq!(v.seed_hex.len(), 64);
            assert_eq!(v.pubkey_hex.len(), 64);
            assert!(v.eth_address.starts_with("0x") && v.eth_address.len() == 42);
            // The recorded pubkey must be the key for the recorded seed.
            let seed = hex::decode(&v.seed_hex).unwrap();
            let signing =
                common::crypto::SigningKey::from_ed25519_seed(seed.as_slice().try_into().unwrap());
            assert_eq!(signing.public_key().to_hex(), v.pubkey_hex);
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&validator_set_json(&validators)).unwrap();
        let entries = parsed["validators"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["status"], "active");
        assert_eq!(entries[0]["pubkey"], validators[0].pubkey_hex);
        // And it must deserialize as the node's ValidatorSet shape.
        let set: common::ValidatorSet =
            serde_json::from_str(&validator_set_json(&validators)).unwrap();
        assert_eq!(set.validators.len(), 3);
    }

    #[test]
    fn recorded_process_identity_distinguishes_self_gone_and_foreign() {
        let me = std::process::id();
        let my_exe = std::env::current_exe().unwrap();
        assert_eq!(
            recorded_process_state(me, Some(&my_exe)),
            RecordedProcess::Ours
        );
        let foreign = PathBuf::from(if cfg!(windows) {
            "creg-node.exe"
        } else {
            "creg-node"
        });
        assert!(matches!(
            recorded_process_state(me, Some(&foreign)),
            RecordedProcess::NotOurs(_)
        ));
        assert_eq!(
            recorded_process_state(u32::MAX - 7, None),
            RecordedProcess::Gone
        );
    }

    #[test]
    fn reset_refuses_non_cluster_live_and_unconfirmed_dirs() {
        let dir = tempfile::tempdir().unwrap();
        // Not a cluster dir.
        assert!(reset(Some(dir.path().to_path_buf()), true).is_err());
        // Cluster-shaped but no --yes.
        std::fs::create_dir_all(dir.path().join("node-1")).unwrap();
        assert!(reset(Some(dir.path().to_path_buf()), false).is_err());
        assert!(dir.path().exists());
        // Live state file blocks reset even with --yes.
        std::fs::write(dir.path().join("cluster.json"), "{}").unwrap();
        assert!(reset(Some(dir.path().to_path_buf()), true).is_err());
        // Stopped + confirmed deletes.
        std::fs::remove_file(dir.path().join("cluster.json")).unwrap();
        reset(Some(dir.path().to_path_buf()), true).unwrap();
        assert!(!dir.path().exists());
    }
}
