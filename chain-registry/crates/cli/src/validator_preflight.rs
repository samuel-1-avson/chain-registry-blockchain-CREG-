//! Network and workstation checks for the coordinated R9.1 join.
pub(crate) mod host_checks;
use anyhow::{ensure, Context, Result};
use common::ChainSpec;
use serde::{Deserialize, Serialize};
use std::{process::Stdio, time::Duration};

const API: &str = "https://api.testnet.cregnet.dev";
pub(crate) const SPEC: &str = "https://spec.testnet.cregnet.dev/r9/chain-spec.json";
const SIGNATURE: &str = "https://spec.testnet.cregnet.dev/r9/chain-spec.json.sig";
pub(crate) const CHAIN_ID: &str = "creg-r9-testnet-2026-12-21";
const SPEC_SIGNER: &str = "3fe87833177b04b0a18600eace041692a35fb2b85f6e14e6734d894a0fd61c01";
pub(crate) const SPEC_GENESIS: &str =
    "0xc17ee2114b73bfa74f66a92383cd9227df6e1b68b9c377a9f7a2b9bae14925ad";
// `/v1/public/chain/stats` reports the canonical block-0 hash, NOT the signed
// spec's genesis commitment. These are deliberately separate trust anchors.
pub(crate) const API_BLOCK_ZERO: &str =
    "9fe6f1c48c96919552ccb96bd8e56b78e8d364ae06281cb8f900688a3b64a2ed";
const SEPOLIA_CHAIN_ID: u64 = 11155111;
const RUNBOOK: &str = "https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-/blob/main/docs/VALIDATOR_ONBOARDING_R9.md";
const PREREQUISITES: &[&str] = &[
    "Obtain operator-approved P2P seeds, HTTP sync peers and scanner configuration; the signed spec has no bootstrap peers.",
    "On Linux x86_64, verify the pinned node image, scanner isolation, private Kubo and Sepolia access, and persistent storage before booting a non-voting candidate.",
    "Confirm eligibility and any staking requirement with incumbent operators. A prior-set quorum must certify your membership; staking alone does not activate voting.",
];

#[derive(Deserialize)]
pub(crate) struct NetworkStats {
    chain_id: String,
    genesis_hash: Option<String>,
    spec_signature_verified: bool,
    tip_height: u64,
    finalized_height: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum HostCheck {
    LinuxEngineReachable,
    DockerEngineUnavailable,
    UseSeparateLinuxHost,
}

impl HostCheck {
    fn description(&self) -> &'static str {
        match self {
            Self::LinuxEngineReachable => "Linux x86_64; Docker reports a reachable Linux engine (runtime readiness not tested)",
            Self::DockerEngineUnavailable => "Linux x86_64; Linux Docker engine not reachable (check installation, context and permissions)",
            Self::UseSeparateLinuxHost => "This workstation is not the supported Linux x86_64 host; use it as a console only",
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Report {
    chain_id: &'static str,
    public_api: &'static str,
    public_api_stats_evidence: &'static str,
    tip_height: u64,
    finalized_height: u64,
    host_check: HostCheck,
    prerequisites_not_checked: &'static [&'static str],
    runbook: &'static str,
}

impl Report {
    pub(crate) fn summary(&self) -> String {
        // The explorer displays this in a single 52-character toast line.
        let host = match self.host_check {
            HostCheck::LinuxEngineReachable => "Docker reachable",
            HostCheck::DockerEngineUnavailable => "Docker unavailable",
            HostCheck::UseSeparateLinuxHost => "use a Linux host",
        };
        format!("R9.1 spec OK; API matches; {host}")
    }

    fn print(&self) {
        println!("R9.1 candidate preflight (read-only)");
        println!("Signed chain spec verified: {}", self.chain_id);
        println!(
            "Public API reports the expected chain ID and block-0 hash: {} (tip {}, finalized {})",
            self.public_api, self.tip_height, self.finalized_height
        );
        println!(
            "Public API stats are self-reported over HTTPS, not a signed chain or finality proof."
        );
        println!("Workstation: {}.", self.host_check.description());
        println!("Still required (not checked by this preflight):");
        for step in self.prerequisites_not_checked {
            println!("- {step}");
        }
        println!("Runbook: {}", self.runbook);
    }
}

pub(crate) fn verify_spec(spec: &ChainSpec, signature: &str) -> Result<()> {
    ensure!(
        spec.chain_id == CHAIN_ID && spec.genesis_hash == SPEC_GENESIS,
        "The chain spec does not match the pinned R9.1 chain ID and genesis commitment"
    );
    ensure!(
        spec.signing.signing_key_pubkey_hex == SPEC_SIGNER
            && spec.signing.detached_signature_url == SIGNATURE,
        "The chain spec does not match the pinned R9.1 signer and signature URL"
    );
    spec.verify_signature(signature.trim(), SPEC_SIGNER)
        .context("R9.1 Ed25519 chain-spec signature could not be verified")?;
    ensure!(
        spec.l1.chain_id == SEPOLIA_CHAIN_ID
            && spec.contract("staking").is_some()
            && spec.contract("creg_token").is_some(),
        "The signed R9.1 spec is missing Sepolia contract configuration"
    );
    Ok(())
}

// Compare the HTTPS endpoint's claims to local pins, not to a finality proof.
pub(crate) fn check_api_stats(stats: &NetworkStats) -> Result<()> {
    ensure!(
        stats.chain_id == CHAIN_ID
            && stats.genesis_hash.as_deref() == Some(API_BLOCK_ZERO)
            && stats.spec_signature_verified,
        "The public API did not report the pinned R9.1 network and block-0 hash"
    );
    ensure!(
        stats.finalized_height <= stats.tip_height,
        "The R9.1 public API reported inconsistent heights"
    );
    Ok(())
}

async fn check_host() -> HostCheck {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return HostCheck::UseSeparateLinuxHost;
    }
    let mut docker = tokio::process::Command::new("docker");
    docker
        .args(["info", "--format", "{{.OSType}}"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(3), docker.output()).await {
        Ok(Ok(output)) if output.status.success() && output.stdout.trim_ascii() == b"linux" => {
            HostCheck::LinuxEngineReachable
        }
        _ => HostCheck::DockerEngineUnavailable,
    }
}

async fn get(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let mut response = client.get(url).send().await?.error_for_status()?;
    ensure!(
        response.status().is_success(),
        "Unexpected HTTP status {}",
        response.status()
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            body.len().saturating_add(chunk.len()) <= 256 * 1024,
            "Oversized R9.1 preflight response"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub(crate) async fn check(node_url: Option<&str>) -> Result<Report> {
    let (_, stats) = check_network(node_url).await?;
    Ok(Report {
        chain_id: CHAIN_ID,
        public_api: API,
        public_api_stats_evidence: "self_reported_https",
        tip_height: stats.tip_height,
        finalized_height: stats.finalized_height,
        host_check: check_host().await,
        prerequisites_not_checked: PREREQUISITES,
        runbook: RUNBOOK,
    })
}

fn valid_node_url(node_url: Option<&str>) -> bool {
    node_url.is_none_or(|url| url == API || url.strip_suffix('/') == Some(API))
}

async fn check_network(node_url: Option<&str>) -> Result<(ChainSpec, NetworkStats)> {
    ensure!(
        valid_node_url(node_url),
        "R9.1 onboarding uses the pinned R9.1 public API ({API}); unset CREG_NODE_URL or remove the custom --node-url"
    );
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()?;
    let stats_url = format!("{API}/v1/public/chain/stats");
    let (spec, signature, stats) = tokio::try_join!(
        async {
            get(&client, SPEC)
                .await
                .context("R9.1 chain spec unavailable")
        },
        async {
            get(&client, SIGNATURE)
                .await
                .context("R9.1 detached signature unavailable")
        },
        async {
            get(&client, &stats_url)
                .await
                .context("R9.1 public API unavailable")
        },
    )?;
    let spec = serde_json::from_slice(&spec)?;
    verify_spec(&spec, std::str::from_utf8(&signature)?)?;
    let stats = serde_json::from_slice(&stats).context("Invalid R9.1 chain stats")?;
    check_api_stats(&stats)?;
    Ok((spec, stats))
}

pub(crate) async fn run(node_url: Option<&str>, json: bool) -> Result<()> {
    let report = check(node_url).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        report.print();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_wrong_or_missing_block_zero_even_when_chain_id_matches() {
        let mut stats = NetworkStats {
            chain_id: CHAIN_ID.into(),
            genesis_hash: Some(API_BLOCK_ZERO.into()),
            spec_signature_verified: true,
            tip_height: 5,
            finalized_height: 5,
        };
        assert!(check_api_stats(&stats).is_ok());
        stats.genesis_hash = Some(SPEC_GENESIS.into());
        assert!(check_api_stats(&stats).is_err());
        stats.genesis_hash = None;
        assert!(check_api_stats(&stats).is_err());
        stats.genesis_hash = Some(API_BLOCK_ZERO.into());
        stats.spec_signature_verified = false;
        assert!(check_api_stats(&stats).is_err());
    }

    #[test]
    fn rejects_the_bundled_legacy_spec_even_with_the_same_signer() {
        let spec =
            serde_json::from_str(include_str!("../../../testnet/phase-c/r7/chain-spec.json"))
                .unwrap();
        let signature = include_str!("../../../testnet/phase-c/r7/chain-spec.json.sig");
        assert!(verify_spec(&spec, signature)
            .unwrap_err()
            .to_string()
            .contains("pinned R9.1 chain ID"));
    }
}
