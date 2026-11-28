use anyhow::{bail, Context, Result};
use clap::Subcommand;
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum ChainSpecCommands {
    /// Validate a local chain-spec.json file (JSON schema, genesis hash, optional signature).
    Validate {
        #[arg(value_name = "FILE")]
        path: String,
        /// Detached Ed25519 signature file (hex). Defaults to `<FILE>.sig` when present.
        #[arg(long, short = 's', value_name = "FILE")]
        signature: Option<String>,
        /// Signing pubkey (hex). Defaults to `signing.signing_key_pubkey_hex` in the spec.
        #[arg(long, value_name = "HEX")]
        pubkey: Option<String>,
        /// Fail if no signature file is found (strict mode for CI / release checks).
        #[arg(long)]
        require_signature: bool,
        /// Skip signature verification even when a `.sig` file exists.
        #[arg(long)]
        skip_signature: bool,
    },
    /// Compute and print the genesis hash for a spec file.
    ComputeGenesisHash {
        #[arg(value_name = "FILE")]
        path: String,
    },
    /// Diff the live spec against your cached copy.
    Diff,
    /// Write an unsigned spec that schedules hybrid Ed25519 + ML-DSA-44
    /// signatures on a running chain (ADR-017 decision 6).
    ///
    /// Refuses unless the node's chain matches FILE, the spec schedules no
    /// activation yet, HEIGHT is more than MIN_LEAD blocks above the live tip,
    /// and at least 2f+1 active validators have an enrolled ML-DSA-44 key.
    /// Sign the output with the chain-spec signing key, then roll it out to
    /// every node before the tip reaches HEIGHT.
    ScheduleHybridActivation {
        /// The current signed chain-spec.json.
        #[arg(value_name = "FILE")]
        path: String,
        /// First height whose consensus signatures are hybrid.
        #[arg(long)]
        height: u64,
        /// Node API used to read the live tip and enrolment (defaults to the
        /// configured node URL).
        #[arg(long, value_name = "URL")]
        node_url: Option<String>,
        /// Minimum blocks between the live tip and HEIGHT, to leave time to
        /// roll the signed spec out to every node.
        #[arg(long, default_value_t = DEFAULT_ACTIVATION_LEAD_BLOCKS)]
        min_lead: u64,
        /// Where to write the unsigned spec.
        #[arg(long, value_name = "FILE")]
        out: String,
    },
}

/// Default lead for `schedule-hybrid-activation`: one hour at 5 s blocks.
pub const DEFAULT_ACTIVATION_LEAD_BLOCKS: u64 = 720;

pub async fn run(cmd: ChainSpecCommands) -> Result<()> {
    match cmd {
        ChainSpecCommands::Validate {
            path,
            signature,
            pubkey,
            require_signature,
            skip_signature,
        } => validate_spec(
            &path,
            signature.as_deref(),
            pubkey.as_deref(),
            require_signature,
            skip_signature,
        ),
        ChainSpecCommands::ComputeGenesisHash { path } => {
            let spec = load_spec(&path)?;
            let hash = spec.compute_genesis_hash()?;
            println!("{}", hash);
            Ok(())
        }
        ChainSpecCommands::Diff => {
            let cache_dir = dirs::cache_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
            let cache_path = cache_dir.join("creg").join("chain-spec.cached.json");
            if !cache_path.exists() {
                anyhow::bail!("No cached spec found at {}", cache_path.display());
            }
            let cached = std::fs::read_to_string(&cache_path)?;
            let spec: common::ChainSpec = serde_json::from_str(&cached)?;
            let hash = spec.compute_genesis_hash()?;
            println!("Cached spec: {} (genesis_hash: {})", spec.chain_id, hash);
            // TODO: fetch live spec and diff
            Ok(())
        }
        ChainSpecCommands::ScheduleHybridActivation {
            path,
            height,
            node_url,
            min_lead,
            out,
        } => schedule_hybrid_activation(&path, height, node_url.as_deref(), min_lead, &out).await,
    }
}

async fn schedule_hybrid_activation(
    path: &str,
    height: u64,
    node_url: Option<&str>,
    min_lead: u64,
    out: &str,
) -> Result<()> {
    let spec = load_spec(path)?;
    let api_base = crate::config_file::effective_node_url(node_url)
        .trim_end_matches('/')
        .to_string();
    let readiness: common::validator_signature::HybridActivationReadinessV1 =
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()?
            .get(format!("{api_base}/v1/public/consensus/hybrid-activation"))
            .send()
            .await
            .context("fetch hybrid activation readiness")?
            .error_for_status()
            .context("hybrid activation readiness request failed")?
            .json()
            .await
            .context("hybrid activation readiness response is not valid")?;
    let scheduled = plan_hybrid_activation(&spec, height, min_lead, &readiness)?;
    let mut json = serde_json::to_string_pretty(&scheduled)?;
    json.push('\n');
    std::fs::write(out, json).with_context(|| format!("write {out}"))?;
    println!("✓ Wrote unsigned spec to {out}");
    println!("  chain_id:          {}", scheduled.chain_id);
    println!(
        "  genesis_hash:      {} (unchanged)",
        scheduled.genesis_hash
    );
    println!(
        "  activation height: {height} (live tip {}, lead {})",
        readiness.tip_height,
        height - readiness.tip_height
    );
    println!(
        "  enrolled:          {}/{} active validators (2f+1 = {})",
        readiness.enrolled_validators, readiness.active_validators, readiness.required_validators
    );
    if !readiness.not_enrolled.is_empty() {
        println!("  not enrolled:      {}", readiness.not_enrolled.join(", "));
    }
    println!("Next: sign it with the chain-spec key, publish the spec and signature, and restart every node before the tip reaches {height}.");
    Ok(())
}

/// The spec that schedules hybrid activation at `height`, or why the chain
/// is not ready for it (ADR-017 §10.6).
pub fn plan_hybrid_activation(
    spec: &common::ChainSpec,
    height: u64,
    min_lead: u64,
    readiness: &common::validator_signature::HybridActivationReadinessV1,
) -> Result<common::ChainSpec> {
    spec.validate_consensus_identity_for_client()
        .context("the current chain spec is not valid")?;
    if readiness.schema != common::validator_signature::HYBRID_ACTIVATION_READINESS_SCHEMA {
        bail!(
            "node returned readiness schema {:?}, expected {:?}",
            readiness.schema,
            common::validator_signature::HYBRID_ACTIVATION_READINESS_SCHEMA
        );
    }
    let genesis = normalize_hash(&spec.compute_genesis_hash()?);
    if readiness.chain_id != spec.chain_id || normalize_hash(&readiness.genesis_hash) != genesis {
        bail!(
            "the node runs chain {} (genesis {}), not the spec's chain {} (genesis {genesis})",
            readiness.chain_id,
            readiness.genesis_hash,
            spec.chain_id
        );
    }
    if let Some((scheduled, source)) = spec.hybrid_activation() {
        bail!("the spec already schedules hybrid activation at height {scheduled} ({source:?})");
    }
    if let Some(scheduled) = readiness.activation_height {
        bail!("the node already runs with hybrid activation scheduled at height {scheduled}");
    }
    let earliest = readiness
        .tip_height
        .checked_add(min_lead)
        .and_then(|height| height.checked_add(1))
        .context("live tip plus lead overflows")?;
    if height < earliest {
        bail!(
            "activation height {height} is too close: the live tip is {} and the minimum lead is {min_lead} blocks, so the earliest height is {earliest}",
            readiness.tip_height
        );
    }
    if !readiness.ready {
        bail!(
            "only {}/{} active validators have an enrolled ML-DSA-44 key; activation needs {} (2f+1) or PBFT halts at the activation height. Not enrolled: {}",
            readiness.enrolled_validators,
            readiness.active_validators,
            readiness.required_validators,
            readiness.not_enrolled.join(", ")
        );
    }
    let mut scheduled = spec.clone();
    scheduled
        .consensus_upgrades
        .hybrid_signature_activation_height = Some(height);
    scheduled.validate_consensus_identity_for_client()?;
    Ok(scheduled)
}

fn load_spec(path: &str) -> Result<common::ChainSpec> {
    let json = std::fs::read_to_string(path).with_context(|| format!("read spec file {}", path))?;
    serde_json::from_str(&json).map_err(|e| anyhow::anyhow!("Invalid spec JSON in {}: {}", path, e))
}

fn normalize_hash(hex: &str) -> String {
    hex.trim().trim_start_matches("0x").to_lowercase()
}

fn default_signature_path(spec_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.sig", spec_path.display()))
}

fn resolve_signature_path(spec_path: &str, signature: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = signature {
        return Some(PathBuf::from(p));
    }
    let sibling = default_signature_path(Path::new(spec_path));
    if sibling.is_file() {
        Some(sibling)
    } else {
        None
    }
}

/// Structural validation used by `creg chain-spec validate` (SEC-203).
pub fn validate_spec(
    path: &str,
    signature: Option<&str>,
    pubkey: Option<&str>,
    require_signature: bool,
    skip_signature: bool,
) -> Result<()> {
    let spec = load_spec(path)?;

    if spec.spec_version != common::CURRENT_SPEC_VERSION {
        bail!(
            "Unknown spec_version {} (this binary supports {})",
            spec.spec_version,
            common::CURRENT_SPEC_VERSION
        );
    }

    if spec.chain_id.trim().is_empty() {
        bail!("chain_id must not be empty");
    }

    if spec.signing.signing_key_pubkey_hex.trim().is_empty() {
        bail!("signing.signing_key_pubkey_hex must not be empty");
    }

    let computed = spec.compute_genesis_hash()?;
    let embedded = spec.genesis_hash.trim();
    if !embedded.is_empty() && normalize_hash(embedded) != normalize_hash(&computed) {
        bail!(
            "genesis_hash mismatch: spec declares {} but compute_genesis_hash() yields {}",
            embedded,
            computed
        );
    }
    spec.validate_consensus_identity()?;

    let sig_path = resolve_signature_path(path, signature);
    match (&sig_path, require_signature, skip_signature) {
        (_, true, true) => {
            bail!("--require-signature and --skip-signature cannot be used together")
        }
        (None, true, _) => {
            bail!(
                "signature required but no file found (use --signature or place {} next to the spec)",
                default_signature_path(Path::new(path)).display()
            );
        }
        (Some(p), _, false) => {
            let sig_hex = std::fs::read_to_string(p)
                .with_context(|| format!("read signature file {}", p.display()))?
                .trim()
                .to_string();
            let pubkey_hex = pubkey
                .map(str::to_string)
                .unwrap_or_else(|| spec.signing.signing_key_pubkey_hex.clone());
            spec.verify_signature(&sig_hex, &pubkey_hex)
                .with_context(|| format!("signature verification failed ({})", p.display()))?;
            println!("✓ Ed25519 signature valid ({})", p.display());
        }
        _ => {}
    }

    println!("✓ Spec is valid");
    println!("  chain_id:      {}", spec.chain_id);
    println!("  network:       {:?}", spec.network);
    println!("  genesis_hash:  {}", computed);
    println!(
        "  block_zero:    {}",
        spec.canonical_genesis_block()?.hash()
    );
    println!(
        "  encoding:      {:?}",
        spec.consensus_params.consensus_encoding
    );
    match spec.hybrid_activation() {
        Some((height, source)) => println!("  hybrid from:   {height} ({source:?})"),
        None => println!("  hybrid from:   not scheduled"),
    }
    println!("  validators:    {}", spec.validator_set.validators.len());
    println!("  l1.chain_id:   {}", spec.l1.chain_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn minimal_unsigned_spec_json() -> String {
        r#"{
  "spec_version": 1,
  "chain_id": "test-1",
  "network": "testnet",
  "phase": "alpha",
  "genesis_time": "2026-01-01T00:00:00Z",
  "genesis_hash": "",
  "consensus_params": {
    "block_time_seconds": 5,
    "vote_timeout_ms": 10000,
    "quorum_percentage": 67,
    "min_validator_stake_wei": "100000000000000000000",
    "min_publisher_stake_wei": "1000000000000000000",
    "unbonding_period_seconds": 86400,
    "slash_penalty_low_bp": 200,
    "slash_penalty_medium_bp": 1000,
    "slash_penalty_critical_bp": 3000,
    "max_validators": 50
  },
  "feature_flags": {
    "zk_validation": false,
    "ml_validation": false,
    "wasm_sandbox": true,
    "private_registries": false,
    "cross_chain": false,
    "insurance": false,
    "threshold_encryption": false
  },
  "l1": {
    "name": "sepolia",
    "chain_id": 11155111,
    "block_explorer": "https://sepolia.etherscan.io",
    "min_finality_blocks": 6
  },
  "contracts": {
    "registry": "0x0000000000000000000000000000000000000001"
  },
  "bootnodes": [],
  "validator_set": {
    "version": 1,
    "last_updated": "2026-01-01T00:00:00Z",
    "epoch_block_height": 0,
    "validators": [
      {
        "id": "v1",
        "alias": "v1",
        "pubkey": "0437e4adac481519cd6ae66907294c40cfcbf0bdeadd47806f6233be4bd5f82d",
        "eth_address": "0x38371A715Bd36142766EB026e61de061b45C9b00",
        "stake": 100,
        "reputation": 100,
        "status": "active"
      }
    ]
  },
  "services": {
    "ipfs_gateway": "https://example.com",
    "ipfs_api": "https://example.com",
    "faucet": "https://example.com",
    "explorer": "https://example.com",
    "metrics": "https://example.com"
  },
  "signing": {
    "signature_algorithm": "ed25519",
    "signing_key_pubkey_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "detached_signature_url": "https://example.com/chain-spec.json.sig"
  }
}"#
        .to_string()
    }

    #[test]
    fn validate_rejects_genesis_hash_mismatch() {
        let mut file = NamedTempFile::new().unwrap();
        let mut json = minimal_unsigned_spec_json();
        json = json.replace("\"genesis_hash\": \"\"", "\"genesis_hash\": \"0xdeadbeef\"");
        file.write_all(json.as_bytes()).unwrap();
        let err =
            validate_spec(file.path().to_str().unwrap(), None, None, false, true).unwrap_err();
        assert!(err.to_string().contains("genesis_hash mismatch"));
    }

    #[test]
    fn validate_passes_without_signature_when_not_required() {
        let mut file = NamedTempFile::new().unwrap();
        let json = minimal_unsigned_spec_json();
        file.write_all(json.as_bytes()).unwrap();
        let spec = load_spec(file.path().to_str().unwrap()).unwrap();
        let hash = spec.compute_genesis_hash().unwrap();
        let mut file2 = NamedTempFile::new().unwrap();
        let json2 = minimal_unsigned_spec_json().replace(
            "\"genesis_hash\": \"\"",
            &format!("\"genesis_hash\": \"{}\"", hash),
        );
        file2.write_all(json2.as_bytes()).unwrap();
        validate_spec(file2.path().to_str().unwrap(), None, None, false, true).unwrap();
    }

    fn ready_report(
        spec: &common::ChainSpec,
        tip: u64,
    ) -> common::validator_signature::HybridActivationReadinessV1 {
        common::validator_signature::HybridActivationReadinessV1 {
            schema: common::validator_signature::HYBRID_ACTIVATION_READINESS_SCHEMA.into(),
            chain_id: spec.chain_id.clone(),
            genesis_hash: spec.compute_genesis_hash().unwrap(),
            tip_height: tip,
            activation_height: None,
            activation_source: None,
            authority_height: tip + 1,
            active_validators: 4,
            enrolled_validators: 3,
            required_validators: 3,
            ready: true,
            not_enrolled: vec!["v4".into()],
        }
    }

    #[test]
    fn schedule_hybrid_activation_refuses_unless_the_chain_is_ready() {
        let mut spec: common::ChainSpec =
            serde_json::from_str(&minimal_unsigned_spec_json()).unwrap();
        spec.genesis_hash = spec.compute_genesis_hash().unwrap();
        let ready = ready_report(&spec, 100);
        let refusal =
            |spec: &common::ChainSpec,
             height: u64,
             report: &common::validator_signature::HybridActivationReadinessV1| {
                plan_hybrid_activation(spec, height, 720, report)
                    .unwrap_err()
                    .to_string()
            };

        // tip 100 + lead 720: the earliest height is 821.
        let scheduled = plan_hybrid_activation(&spec, 821, 720, &ready).unwrap();
        assert_eq!(
            scheduled.hybrid_activation(),
            Some((821, common::ActivationSource::Upgrade))
        );
        assert_eq!(
            scheduled.compute_genesis_hash().unwrap(),
            spec.genesis_hash,
            "scheduling keeps the chain identity"
        );
        assert!(refusal(&spec, 820, &ready).contains("too close"));

        let mut short = ready.clone();
        short.enrolled_validators = 2;
        short.ready = false;
        short.not_enrolled = vec!["v3".into(), "v4".into()];
        let err = refusal(&spec, 900, &short);
        assert!(err.contains("2f+1") && err.contains("v3, v4"), "{err}");

        let mut other_chain = ready.clone();
        other_chain.chain_id = "other-1".into();
        assert!(refusal(&spec, 900, &other_chain).contains("not the spec's chain"));
        let mut other_genesis = ready.clone();
        other_genesis.genesis_hash = "00".repeat(32);
        assert!(refusal(&spec, 900, &other_genesis).contains("not the spec's chain"));

        let mut node_scheduled = ready.clone();
        node_scheduled.activation_height = Some(5_000);
        assert!(refusal(&spec, 900, &node_scheduled).contains("already runs"));
        assert!(refusal(&scheduled, 900, &ready).contains("already schedules"));

        let mut old_schema = ready.clone();
        old_schema.schema = "v0".into();
        assert!(refusal(&spec, 900, &old_schema).contains("schema"));
    }
}
