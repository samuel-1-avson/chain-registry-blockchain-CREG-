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
        /// Detached hybrid Ed25519 + ML-DSA-44 signature (ADR-017). Defaults
        /// to `<FILE>.hybrid.sig` when present.
        #[arg(long, value_name = "FILE")]
        hybrid_signature: Option<String>,
        /// The pinned hybrid chain-spec key (1,344 bytes, hex). The spec does
        /// not name it, so it must come from here or the environment.
        #[arg(long, value_name = "HEX", env = "CREG_SPEC_HYBRID_SIGNING_PUBKEY")]
        hybrid_pubkey: Option<String>,
        /// Fail if no hybrid signature is found.
        #[arg(long)]
        require_hybrid_signature: bool,
    },
    /// Sign a chain spec with the hybrid chain-spec key (ADR-017 §10.10).
    ///
    /// Writes the detached `<FILE>.hybrid.sig`, next to the Ed25519 `.sig`,
    /// and prints the hybrid public key that release builds pin as
    /// CREG_SPEC_HYBRID_SIGNING_PUBKEY. Run it in the key ceremony on the
    /// machine that holds the key (docs/CHAIN_SPEC_HYBRID_KEY_CEREMONY.md).
    SignHybrid {
        /// The chain-spec.json to sign. It must already carry its final bytes.
        #[arg(value_name = "FILE")]
        path: String,
        /// The v2 hybrid key file from `creg keygen spec-signer --scheme hybrid`
        /// (default ~/.creg/spec-signer.hybrid.key). An encrypted file reads
        /// its passphrase from CREG_SPEC_SIGNER_PASSPHRASE or a prompt.
        #[arg(long, value_name = "FILE")]
        key_path: Option<PathBuf>,
        /// Where to write the signature (default `<FILE>.hybrid.sig`). An
        /// existing file is never overwritten.
        #[arg(long, value_name = "FILE")]
        out: Option<String>,
    },
    /// Compute and print the genesis hash for a spec file.
    ComputeGenesisHash {
        #[arg(value_name = "FILE")]
        path: String,
    },
    /// Diff the live signed spec against the last verified spec this
    /// machine cached (written whenever a spec verifies). Prints
    /// differences and exits 1 when the live spec has changed; with
    /// no prior cache, establishes the baseline and exits 0.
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
    /// Report how far namespace controllers and delegates have moved to
    /// hybrid Ed25519 + ML-DSA-44 keys (ADR-017 §10.11).
    ///
    /// Run it before choosing a `publisher_ed25519_sunset_height`: from that
    /// signed height, publisher, controller and revocation signatures must be
    /// hybrid. The sunset itself is a separate signed spec change.
    PublisherSunsetReadiness {
        /// Node API to read the report from (defaults to the configured node
        /// URL).
        #[arg(long, value_name = "URL")]
        node_url: Option<String>,
        /// Print the node's JSON report instead of a summary.
        #[arg(long)]
        json: bool,
        /// Exit with an error unless hybrid signing is scheduled and every
        /// controller and live delegate has a bound ML-DSA-44 key.
        #[arg(long)]
        require_ready: bool,
    },
}

/// Default lead for `schedule-hybrid-activation`: one hour at 5 s blocks.
pub const DEFAULT_ACTIVATION_LEAD_BLOCKS: u64 = 720;

/// Map an HTTP response from a capability route to an actionable
/// error: a 404 here almost always means the node/fleet is older
/// than this CLI (the route exists in current source), not that the
/// requested object is missing (F-19).
async fn capability_or_error(
    response: reqwest::Response,
    api_base: &str,
    route: &str,
) -> Result<reqwest::Response> {
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        bail!(
            "node at {api_base} does not implement {route} (HTTP 404) — \
             it is running an older build than this CLI expects. \
             Upgrade the node/fleet, or use a CLI release from the same era."
        );
    }
    response
        .error_for_status()
        .with_context(|| format!("request to {route} failed"))
}

pub async fn run(cmd: ChainSpecCommands) -> Result<()> {
    match cmd {
        ChainSpecCommands::Validate {
            path,
            signature,
            pubkey,
            require_signature,
            skip_signature,
            hybrid_signature,
            hybrid_pubkey,
            require_hybrid_signature,
        } => validate_spec(
            &path,
            signature.as_deref(),
            pubkey.as_deref(),
            require_signature,
            skip_signature,
            &HybridSignatureCheck {
                signature: hybrid_signature,
                pubkey: hybrid_pubkey,
                required: require_hybrid_signature,
            },
        ),
        ChainSpecCommands::SignHybrid {
            path,
            key_path,
            out,
        } => sign_hybrid(&path, key_path, out),
        ChainSpecCommands::ComputeGenesisHash { path } => {
            let spec = load_spec(&path)?;
            let hash = spec.compute_genesis_hash()?;
            println!("{}", hash);
            Ok(())
        }
        ChainSpecCommands::Diff => diff_cached_vs_live().await,
        ChainSpecCommands::ScheduleHybridActivation {
            path,
            height,
            node_url,
            min_lead,
            out,
        } => schedule_hybrid_activation(&path, height, node_url.as_deref(), min_lead, &out).await,
        ChainSpecCommands::PublisherSunsetReadiness {
            node_url,
            json,
            require_ready,
        } => publisher_sunset_readiness(node_url.as_deref(), json, require_ready).await,
    }
}

/// `creg chain-spec diff`: compare the last verified spec this
/// machine cached against the currently published signed spec.
/// Loading the live spec refreshes the cache, so the prior copy is
/// read first. With no prior cache this establishes the baseline.
/// Differences are printed and the process exits 1 (like `diff`).
async fn diff_cached_vs_live() -> Result<()> {
    let cache_path = resolver::light_client::cached_spec_path()
        .context("cannot determine the cache directory on this platform")?;
    let prior: Option<common::ChainSpec> = if cache_path.is_file() {
        let raw = std::fs::read_to_string(&cache_path)
            .with_context(|| format!("read cached spec {}", cache_path.display()))?;
        Some(
            serde_json::from_str(&raw)
                .with_context(|| format!("cached spec at {} is not valid", cache_path.display()))?,
        )
    } else {
        None
    };

    // Verifies signature + pin; as a side effect refreshes the cache.
    let live = resolver::light_client::load_verified_chain_spec().await?;

    let Some(prior) = prior else {
        println!(
            "No prior cached spec. Baseline established at {}:",
            cache_path.display()
        );
        println!("  chain_id:     {}", live.chain_id);
        println!("  genesis_hash: {}", live.genesis_hash);
        println!("Rerun later to diff future spec revisions against this baseline.");
        return Ok(());
    };

    println!(
        "Cached spec: {} (genesis_hash: {})",
        prior.chain_id, prior.genesis_hash
    );
    println!(
        "Live spec:   {} (genesis_hash: {})",
        live.chain_id, live.genesis_hash
    );
    let lines = spec_diff_lines(&prior, &live)?;
    if lines.is_empty() {
        println!("✓ No differences.");
        return Ok(());
    }
    println!("\nDifferences (cached → live):");
    for line in &lines {
        println!("  {line}");
    }
    println!("\nThe cache now holds the live revision; rerun to confirm no further changes.");
    std::process::exit(1);
}

/// Field-level differences between two specs, as display lines.
/// Pure — unit-tested below.
pub fn spec_diff_lines(prior: &common::ChainSpec, live: &common::ChainSpec) -> Result<Vec<String>> {
    let prior_v = serde_json::to_value(prior)?;
    let live_v = serde_json::to_value(live)?;
    let (Some(prior_obj), Some(live_obj)) = (prior_v.as_object(), live_v.as_object()) else {
        return Ok(vec!["specs differ (non-object serialization)".into()]);
    };
    let mut keys: Vec<&str> = prior_obj
        .keys()
        .chain(live_obj.keys())
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys.dedup();

    let mut lines = Vec::new();
    for key in keys {
        let old = prior_obj.get(key);
        let new = live_obj.get(key);
        if old == new {
            continue;
        }
        match key {
            "validator_set" => lines.extend(validator_set_diff_lines(old, new)),
            "contracts" | "feature_flags" | "consensus_params" | "consensus_upgrades"
            | "services" | "signing" => {
                lines.extend(object_diff_lines(key, old, new));
            }
            _ => lines.push(format!(
                "{key}: {} → {}",
                short_value(old),
                short_value(new)
            )),
        }
    }
    Ok(lines)
}

fn short_value(value: Option<&serde_json::Value>) -> String {
    let text = match value {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => "(absent)".to_string(),
    };
    if text.chars().count() > 72 {
        let truncated: String = text.chars().take(69).collect();
        format!("{truncated}...")
    } else {
        text
    }
}

fn object_diff_lines(
    section: &str,
    old: Option<&serde_json::Value>,
    new: Option<&serde_json::Value>,
) -> Vec<String> {
    let empty = serde_json::Map::new();
    let old_obj = old.and_then(|v| v.as_object()).unwrap_or(&empty);
    let new_obj = new.and_then(|v| v.as_object()).unwrap_or(&empty);
    let mut keys: Vec<&str> = old_obj
        .keys()
        .chain(new_obj.keys())
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    let mut lines = Vec::new();
    for key in keys {
        let (o, n) = (old_obj.get(key), new_obj.get(key));
        if o != n {
            lines.push(format!(
                "{section}.{key}: {} → {}",
                short_value(o),
                short_value(n)
            ));
        }
    }
    if lines.is_empty() {
        lines.push(format!("{section}: changed"));
    }
    lines
}

fn validator_ids(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(|v| v.get("validators"))
        .and_then(|v| v.as_array())
        .map(|validators| {
            validators
                .iter()
                .filter_map(|v| v.get("id").and_then(|id| id.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn validator_set_diff_lines(
    old: Option<&serde_json::Value>,
    new: Option<&serde_json::Value>,
) -> Vec<String> {
    let mut lines = Vec::new();
    for field in ["version", "epoch_block_height", "last_updated"] {
        let (o, n) = (
            old.and_then(|v| v.get(field)),
            new.and_then(|v| v.get(field)),
        );
        if o != n {
            lines.push(format!(
                "validator_set.{field}: {} → {}",
                short_value(o),
                short_value(n)
            ));
        }
    }
    let old_ids = validator_ids(old);
    let new_ids = validator_ids(new);
    for id in &new_ids {
        if !old_ids.contains(id) {
            lines.push(format!("validator added: {id}"));
        }
    }
    for id in &old_ids {
        if !new_ids.contains(id) {
            lines.push(format!("validator removed: {id}"));
        }
    }
    if old.and_then(|v| v.get("validators")) != new.and_then(|v| v.get("validators"))
        && old_ids == new_ids
    {
        lines.push("validator entries changed (same ids; keys/stake/status differ)".into());
    }
    if lines.is_empty() {
        lines.push("validator_set: changed".into());
    }
    lines
}

async fn publisher_sunset_readiness(
    node_url: Option<&str>,
    json: bool,
    require_ready: bool,
) -> Result<()> {
    let api_base = crate::config_file::effective_node_url(node_url)
        .trim_end_matches('/')
        .to_string();
    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?
        .get(format!("{api_base}/v1/public/consensus/publisher-sunset"))
        .send()
        .await
        .context("fetch publisher sunset readiness")?;
    let report: common::publisher_signature::PublisherSunsetReadinessV1 =
        capability_or_error(response, &api_base, "/v1/public/consensus/publisher-sunset")
            .await?
            .json()
            .await
            .context("publisher sunset readiness response is not valid")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", publisher_sunset_summary(&report)?);
    }
    if require_ready && !report.ready {
        bail!("not every namespace controller and live delegate has a hybrid key yet");
    }
    Ok(())
}

/// Human-readable summary of a publisher sunset readiness report.
pub fn publisher_sunset_summary(
    report: &common::publisher_signature::PublisherSunsetReadinessV1,
) -> Result<String> {
    use std::fmt::Write as _;
    if report.schema != common::publisher_signature::PUBLISHER_SUNSET_READINESS_SCHEMA {
        bail!(
            "node returned readiness schema {:?}, expected {:?}",
            report.schema,
            common::publisher_signature::PUBLISHER_SUNSET_READINESS_SCHEMA
        );
    }
    let height = |value: Option<u64>| value.map_or_else(|| "unset".to_owned(), |h| h.to_string());
    let mut out = String::new();
    writeln!(out, "Publisher Ed25519 sunset readiness (ADR-017 §10.11)")?;
    writeln!(
        out,
        "  chain:              {} (genesis {})",
        report.chain_id, report.genesis_hash
    )?;
    writeln!(out, "  tip:                {}", report.tip_height)?;
    writeln!(
        out,
        "  hybrid activation:  {}",
        height(report.hybrid_activation_height)
    )?;
    writeln!(
        out,
        "  sunset:             {}",
        height(report.publisher_ed25519_sunset_height)
    )?;
    writeln!(out, "  next block policy:  {}", report.next_block_policy)?;
    writeln!(
        out,
        "  controllers:        {}/{} hybrid",
        report.hybrid_controllers, report.controllers
    )?;
    writeln!(
        out,
        "  live delegates:     {}/{} hybrid",
        report.hybrid_delegations, report.live_delegations
    )?;
    if !report.classical_namespaces.is_empty() {
        writeln!(
            out,
            "  Ed25519-only:       {}{}",
            report.classical_namespaces.join(", "),
            if report.classical_namespaces_truncated {
                ", ..."
            } else {
                ""
            }
        )?;
    }
    writeln!(
        out,
        "  ready:              {}",
        if report.ready {
            "yes"
        } else if report.hybrid_activation_height.is_none() {
            "no (hybrid signing is not scheduled)"
        } else {
            "no"
        }
    )?;
    Ok(out)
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
    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?
        .get(format!("{api_base}/v1/public/consensus/hybrid-activation"))
        .send()
        .await
        .context("fetch hybrid activation readiness")?;
    let readiness: common::validator_signature::HybridActivationReadinessV1 = capability_or_error(
        response,
        &api_base,
        "/v1/public/consensus/hybrid-activation",
    )
    .await?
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

/// What `creg chain-spec validate` checks of the ADR-017 hybrid signature.
#[derive(Debug, Default)]
pub struct HybridSignatureCheck {
    /// The `.hybrid.sig` file; defaults to the sibling of the spec.
    pub signature: Option<String>,
    /// The pinned hybrid chain-spec key.
    pub pubkey: Option<String>,
    /// Fail when no hybrid signature is found.
    pub required: bool,
}

fn default_hybrid_signature_path(spec_path: &Path) -> PathBuf {
    PathBuf::from(common::hybrid_spec_signature_location(
        &default_signature_path(spec_path).to_string_lossy(),
    ))
}

/// Verify the hybrid signature if one is present (or required). Returns
/// whether one was verified.
fn check_hybrid_signature(
    spec: &common::ChainSpec,
    path: &str,
    check: &HybridSignatureCheck,
    skip_signature: bool,
) -> Result<bool> {
    let sibling = default_hybrid_signature_path(Path::new(path));
    let signature_path = check
        .signature
        .as_deref()
        .map(PathBuf::from)
        .or_else(|| sibling.is_file().then_some(sibling.clone()));
    match (signature_path, check.required, skip_signature) {
        (_, true, true) => {
            bail!("--require-hybrid-signature and --skip-signature cannot be used together")
        }
        (None, true, _) => bail!(
            "hybrid signature required but no file found (use --hybrid-signature or place {} next to the spec)",
            sibling.display()
        ),
        (Some(signature_path), _, false) => {
            let pubkey = check.pubkey.as_deref().map(str::trim).filter(|key| !key.is_empty()).context(
                "a hybrid signature is present but no hybrid chain-spec key is pinned; pass --hybrid-pubkey or set CREG_SPEC_HYBRID_SIGNING_PUBKEY",
            )?;
            let signature = std::fs::read_to_string(&signature_path)
                .with_context(|| format!("read hybrid signature file {}", signature_path.display()))?;
            spec.verify_hybrid_signature(signature.trim(), pubkey)
                .with_context(|| {
                    format!(
                        "hybrid signature verification failed ({})",
                        signature_path.display()
                    )
                })?;
            println!(
                "✓ Hybrid Ed25519 + ML-DSA-44 signature valid ({})",
                signature_path.display()
            );
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// `creg chain-spec sign-hybrid`: sign with the ceremony's hybrid key.
fn sign_hybrid(path: &str, key_path: Option<PathBuf>, out: Option<String>) -> Result<()> {
    let spec = load_spec(path)?;
    spec.validate_consensus_identity_for_client()
        .context("refusing to sign a chain spec this build cannot interpret")?;
    let key_path = key_path.unwrap_or_else(|| {
        crate::keygen::default_key_path_for_scheme(
            "spec-signer",
            common::crypto::SignatureScheme::HybridEd25519MlDsa44V1,
        )
    });
    let content = std::fs::read_to_string(&key_path)
        .with_context(|| format!("cannot read hybrid spec key {}", key_path.display()))?;
    let secret = if content.starts_with("CREG-ENC-V1") {
        let passphrase = match std::env::var("CREG_SPEC_SIGNER_PASSPHRASE") {
            Ok(passphrase) => passphrase,
            Err(_) => dialoguer::Password::new()
                .with_prompt("Passphrase for the hybrid chain-spec key")
                .interact()
                .context("failed to read the passphrase")?,
        };
        crate::keygen::decrypt_key_file(&key_path, &passphrase)?
    } else {
        content.trim().to_string()
    };
    let key = common::keyfile::KeyFileV2::parse_json(secret.trim())
        .map_err(|error| {
            anyhow::anyhow!(
                "{} is not a v2 hybrid key file ({error}); create one with `creg keygen spec-signer --scheme hybrid`",
                key_path.display()
            )
        })?
        .to_signing_key();
    let signature = spec.sign_hybrid(&key)?;

    let out = out
        .map(PathBuf::from)
        .unwrap_or_else(|| default_hybrid_signature_path(Path::new(path)));
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out)
        .with_context(|| {
            format!(
                "cannot create {} (an existing file is never overwritten)",
                out.display()
            )
        })?;
    writeln!(file, "{signature}").with_context(|| format!("write {}", out.display()))?;

    println!(
        "✓ Wrote the hybrid chain-spec signature to {}",
        out.display()
    );
    println!("  chain_id:      {}", spec.chain_id);
    println!("  genesis_hash:  {}", spec.compute_genesis_hash()?);
    println!("  key id:        {}", key.key_id());
    println!("  Pin this public key in release builds as CREG_SPEC_HYBRID_SIGNING_PUBKEY:");
    println!("  {}", key.public_key().to_hex());
    Ok(())
}

/// Structural validation used by `creg chain-spec validate` (SEC-203).
pub fn validate_spec(
    path: &str,
    signature: Option<&str>,
    pubkey: Option<&str>,
    require_signature: bool,
    skip_signature: bool,
    hybrid: &HybridSignatureCheck,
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
    // The CLI is a standalone client: use the ECA-08 client variant so
    // validating a Phase C spec does not require this build to have
    // `common/phase-c-canonical-transactions` compiled in (F-02).
    spec.validate_consensus_identity_for_client()?;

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
    check_hybrid_signature(&spec, path, hybrid, skip_signature)?;

    println!("✓ Spec is valid");
    println!("  chain_id:      {}", spec.chain_id);
    println!("  network:       {:?}", spec.network);
    println!("  genesis_hash:  {}", computed);
    println!(
        "  block_zero:    {}",
        spec.canonical_genesis_block_for_client()?.hash()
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

    #[test]
    fn the_publisher_sunset_summary_names_ed25519_only_namespaces() {
        let report = common::publisher_signature::PublisherSunsetReadinessV1::evaluate(
            "creg-test",
            "ab",
            10,
            Some(5),
            None,
            [("npm:a@", true), ("npm:b@", false)],
            [true],
        );
        let summary = publisher_sunset_summary(&report).unwrap();
        assert!(
            summary.contains("controllers:        1/2 hybrid"),
            "{summary}"
        );
        assert!(
            summary.contains("live delegates:     1/1 hybrid"),
            "{summary}"
        );
        assert!(
            summary.contains("Ed25519-only:       npm:b@\n"),
            "{summary}"
        );
        assert!(summary.contains("sunset:             unset"), "{summary}");
        assert!(summary.contains("ready:              no\n"), "{summary}");

        let mut foreign = report;
        foreign.schema = "something-else".into();
        assert!(publisher_sunset_summary(&foreign).is_err());
    }

    #[test]
    fn spec_diff_reports_contract_flag_and_validator_changes() {
        let prior: common::ChainSpec = serde_json::from_str(&minimal_unsigned_spec_json()).unwrap();
        let mut live = prior.clone();
        assert!(spec_diff_lines(&prior, &live).unwrap().is_empty());

        live.contracts.insert(
            "staking".into(),
            "0x000000000000000000000000000000000000dEaD".into(),
        );
        live.feature_flags.ml_validation = !live.feature_flags.ml_validation;
        if let Some(first) = live.validator_set.validators.first().cloned() {
            let mut added = first;
            added.id = "validator-added".into();
            live.validator_set.validators.push(added);
        }
        let lines = spec_diff_lines(&prior, &live).unwrap();
        assert!(
            lines.iter().any(|l| l.starts_with("contracts.staking:")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("feature_flags.ml_validation:")),
            "{lines:?}"
        );
        if !prior.validator_set.validators.is_empty() {
            assert!(
                lines
                    .iter()
                    .any(|l| l == "validator added: validator-added"),
                "{lines:?}"
            );
        }
    }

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
        let err = validate_spec(
            file.path().to_str().unwrap(),
            None,
            None,
            false,
            true,
            &HybridSignatureCheck::default(),
        )
        .unwrap_err();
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
        validate_spec(
            file2.path().to_str().unwrap(),
            None,
            None,
            false,
            true,
            &HybridSignatureCheck::default(),
        )
        .unwrap();
    }

    /// ADR-017 §10.10: `validate` checks the `.hybrid.sig` next to the spec
    /// under the pinned hybrid key, and `--require-hybrid-signature` fails
    /// without one.
    #[test]
    fn validate_checks_the_hybrid_signature_next_to_the_spec() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain-spec.json");
        let mut spec: common::ChainSpec =
            serde_json::from_str(&minimal_unsigned_spec_json()).unwrap();
        spec.genesis_hash = spec.compute_genesis_hash().unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();
        let path = path.to_str().unwrap().to_owned();
        let key = common::crypto::SigningKey::hybrid_from_seeds(&[0x31; 32], &[0x32; 32]);
        let pin = key.public_key().to_hex();
        let pinned = |required| HybridSignatureCheck {
            signature: None,
            pubkey: Some(pin.clone()),
            required,
        };

        // Required but absent.
        let error = validate_spec(&path, None, None, false, false, &pinned(true)).unwrap_err();
        assert!(
            error.to_string().contains("hybrid signature required"),
            "{error:#}"
        );

        std::fs::write(
            format!("{path}.hybrid.sig"),
            format!("{}\n", spec.sign_hybrid(&key).unwrap()),
        )
        .unwrap();
        assert!(check_hybrid_signature(&spec, &path, &pinned(true), false).unwrap());
        validate_spec(&path, None, None, false, false, &pinned(true)).unwrap();

        // Present without a pinned key, or under another key, fails.
        let unpinned = HybridSignatureCheck::default();
        assert!(validate_spec(&path, None, None, false, false, &unpinned).is_err());
        let other = HybridSignatureCheck {
            pubkey: Some(
                common::crypto::SigningKey::hybrid_from_seeds(&[0x41; 32], &[0x42; 32])
                    .public_key()
                    .to_hex(),
            ),
            ..HybridSignatureCheck::default()
        };
        assert!(validate_spec(&path, None, None, false, false, &other).is_err());
        // --skip-signature skips it.
        validate_spec(&path, None, None, false, true, &unpinned).unwrap();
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
