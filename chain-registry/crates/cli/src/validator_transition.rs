//! First-class CLI for quorum-certified validator-set transitions (ADR-017).
//!
//! Build, witness-sign, combine, verify, and submit an
//! `AuthenticatedValidatorSetSnapshot` without editing or re-signing the
//! bootstrap `chain-spec.json`. The prior live set is replayed from the
//! certified transition history and verified against the immutable spec trust
//! anchor before any new snapshot is produced.
//!
//! Seed files are only ever read from paths and are never printed or accepted
//! as command-line literals.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use common::crypto::SigningKey;
use common::validator_signature::{
    hybrid_signatures_required, sign_validator_message, validator_ed25519_pubkey_hex,
};
use common::{
    canonical_validator_set_hash, sha256_hex, validate_validator_identities,
    validator_set_transition_message, validator_snapshot_certificate_hash,
    validator_snapshot_witness_hash, AuthenticatedValidatorSetSnapshot, ChainSpec, Validator,
    ValidatorSet, ValidatorSetTransitionSignature, VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
};
use reqwest::{Client, StatusCode, Url};
use serde::Serialize;
use serde_json::Value;

const DEFAULT_HISTORY_TIMEOUT_SECS: u64 = 15;
const DEFAULT_SUBMIT_TIMEOUT_SECS: u64 = 30;

#[derive(Subcommand, Debug, Clone)]
pub enum ValidatorTransitionCommands {
    /// Build an unsigned next validator-set snapshot from the certified prior set.
    Build {
        /// Signed chain spec JSON; its bootstrap validator_set is the immutable trust anchor.
        #[arg(long, value_name = "FILE")]
        spec: PathBuf,
        /// Saved certified transition history JSON from /v1/public/validator-set-transitions.
        #[arg(long, value_name = "FILE", conflicts_with = "node_url")]
        history: Option<PathBuf>,
        /// Public API URL used to fetch and verify certified transition history.
        #[arg(long, value_name = "URL")]
        node_url: Option<String>,
        /// Explicit current ValidatorSet JSON (advanced; bypasses history replay).
        #[arg(long, value_name = "FILE", conflicts_with_all = ["history", "node_url"])]
        previous_set: Option<PathBuf>,
        /// Use the chain-spec bootstrap validator_set (only for a chain with no transitions).
        #[arg(long)]
        bootstrap: bool,
        /// Full Validator JSON for the member being added.
        #[arg(long, value_name = "FILE")]
        add_validator: Option<PathBuf>,
        /// Existing validator id to rotate/replace with --add-validator.
        #[arg(long, value_name = "ID", requires = "add_validator")]
        replace_validator: Option<String>,
        /// Remove this validator id from the next set.
        #[arg(long, value_name = "ID", conflicts_with_all = ["add_validator", "replace_validator"])]
        remove_validator: Option<String>,
        /// First canonical height governed by the new set (must be the current tip + 1).
        #[arg(long, value_name = "HEIGHT")]
        effective_height: u64,
        /// Hash of the final block under the prior set (the current tip hash).
        #[arg(long, value_name = "HASH")]
        previous_block_hash: String,
        /// Path for the unsigned snapshot JSON.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Sign a transition message with one prior-set validator's local seed files.
    Sign {
        /// Unsigned snapshot JSON produced by `build`.
        #[arg(long, value_name = "FILE")]
        snapshot: PathBuf,
        /// Validator id of the signer (must be in the prior set).
        #[arg(long, value_name = "ID")]
        validator_id: String,
        /// Ed25519 seed file (64 lowercase hex characters; never passed as a literal).
        #[arg(long, value_name = "FILE")]
        ed: PathBuf,
        /// ML-DSA-44 seed file (64 lowercase hex characters); omit only below hybrid activation.
        #[arg(long, value_name = "FILE")]
        pq: Option<PathBuf>,
        /// Expected Ed25519 public key (hex) to prevent signing with the wrong key.
        #[arg(long, value_name = "HEX")]
        expected_pubkey: Option<String>,
        /// Path for this signer's witness JSON.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Combine witness signatures, verify the prior-set quorum, and write the certificate.
    Combine {
        /// Unsigned snapshot JSON produced by `build`.
        #[arg(long, value_name = "FILE")]
        snapshot: PathBuf,
        /// Witness JSON from each signer; repeat once per witness.
        #[arg(long = "witness", value_name = "FILE", required = true)]
        witness: Vec<PathBuf>,
        /// Signed chain spec JSON; its bootstrap validator_set is the immutable trust anchor.
        #[arg(long, value_name = "FILE")]
        spec: PathBuf,
        /// Saved certified transition history JSON from /v1/public/validator-set-transitions.
        #[arg(long, value_name = "FILE", conflicts_with = "node_url")]
        history: Option<PathBuf>,
        /// Public API URL used to fetch and verify certified transition history.
        #[arg(long, value_name = "URL")]
        node_url: Option<String>,
        /// Explicit current ValidatorSet JSON (advanced; bypasses history replay).
        #[arg(long, value_name = "FILE", conflicts_with_all = ["history", "node_url"])]
        previous_set: Option<PathBuf>,
        /// Use the chain-spec bootstrap validator_set (only for a chain with no transitions).
        #[arg(long)]
        bootstrap: bool,
        /// Path for the certified transition certificate JSON.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Verify a certified transition offline against the certified prior set.
    Verify {
        /// Certified transition certificate JSON.
        #[arg(long, value_name = "FILE")]
        certificate: PathBuf,
        /// Signed chain spec JSON; its bootstrap validator_set is the immutable trust anchor.
        #[arg(long, value_name = "FILE")]
        spec: PathBuf,
        /// Saved certified transition history JSON from /v1/public/validator-set-transitions.
        #[arg(long, value_name = "FILE", conflicts_with = "node_url")]
        history: Option<PathBuf>,
        /// Public API URL used to fetch and verify certified transition history.
        #[arg(long, value_name = "URL")]
        node_url: Option<String>,
        /// Explicit current ValidatorSet JSON (advanced; bypasses history replay).
        #[arg(long, value_name = "FILE", conflicts_with_all = ["history", "node_url"])]
        previous_set: Option<PathBuf>,
        /// Use the chain-spec bootstrap validator_set (only for a chain with no transitions).
        #[arg(long)]
        bootstrap: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Submit a certified transition to an active validator's private API.
    Submit {
        /// Certified transition certificate JSON.
        #[arg(long, value_name = "FILE")]
        certificate: PathBuf,
        /// Validator's private API base URL (for example http://127.0.0.1:8081 through a tunnel).
        /// Never point this at a public edge API.
        #[arg(long, value_name = "URL", env = "CREG_VALIDATOR_URL")]
        validator_url: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone)]
struct PriorAuthorityArgs {
    spec: PathBuf,
    history: Option<PathBuf>,
    node_url: Option<String>,
    previous_set: Option<PathBuf>,
    bootstrap: bool,
}

#[derive(Debug, Clone)]
struct PriorAuthority {
    chain_id: String,
    set: ValidatorSet,
    hybrid_activation_height: Option<u64>,
    last_transition_height: Option<u64>,
    source: String,
}

#[derive(Debug, Clone, Copy)]
enum RosterChange<'a> {
    Add(&'a Validator),
    Replace {
        old_id: &'a str,
        replacement: &'a Validator,
    },
    Remove {
        id: &'a str,
    },
}

impl RosterChange<'_> {
    fn new_member(&self) -> Option<&Validator> {
        match self {
            RosterChange::Add(member) => Some(member),
            RosterChange::Replace { replacement, .. } => Some(replacement),
            RosterChange::Remove { .. } => None,
        }
    }
}

#[derive(Debug, Serialize)]
struct BuildReport {
    chain_id: String,
    action: String,
    prior_source: String,
    prior_members: usize,
    new_members: usize,
    quorum: usize,
    effective_from_height: u64,
    previous_block_hash: String,
    previous_validator_set_hash: String,
    validator_set_hash: String,
    hybrid_signatures: bool,
    snapshot: String,
}

#[derive(Debug, Serialize)]
struct SignReport {
    validator_id: String,
    validator_pubkey: String,
    scheme: &'static str,
    transition_message_hash: String,
    snapshot_validator_set_hash: String,
    elapsed_effective_from_height: u64,
    witness: String,
}

#[derive(Debug, Serialize)]
struct VerifyReport {
    accepted: bool,
    certificate: String,
    prior_source: String,
    prior_members: usize,
    quorum: usize,
    signers: Vec<String>,
    scheme: &'static str,
    effective_from_height: u64,
    previous_block_hash: String,
    validator_set_hash: String,
    certificate_hash: String,
    witness_hash: String,
}

/// Dispatch a `creg validator transition` subcommand.
pub async fn run(command: ValidatorTransitionCommands, global_json: bool) -> Result<()> {
    match command {
        ValidatorTransitionCommands::Build {
            spec,
            history,
            node_url,
            previous_set,
            bootstrap,
            add_validator,
            replace_validator,
            remove_validator,
            effective_height,
            previous_block_hash,
            out,
            json,
        } => {
            let prior_args = PriorAuthorityArgs {
                spec,
                history,
                node_url,
                previous_set,
                bootstrap,
            };
            run_build(
                prior_args,
                add_validator,
                replace_validator,
                remove_validator,
                effective_height,
                previous_block_hash,
                out,
                json || global_json,
            )
            .await
        }
        ValidatorTransitionCommands::Sign {
            snapshot,
            validator_id,
            ed,
            pq,
            expected_pubkey,
            out,
            json,
        } => run_sign(
            snapshot,
            validator_id,
            ed,
            pq,
            expected_pubkey,
            out,
            json || global_json,
        ),
        ValidatorTransitionCommands::Combine {
            snapshot,
            witness,
            spec,
            history,
            node_url,
            previous_set,
            bootstrap,
            out,
            json,
        } => {
            let prior_args = PriorAuthorityArgs {
                spec,
                history,
                node_url,
                previous_set,
                bootstrap,
            };
            run_combine(prior_args, snapshot, witness, out, json || global_json).await
        }
        ValidatorTransitionCommands::Verify {
            certificate,
            spec,
            history,
            node_url,
            previous_set,
            bootstrap,
            json,
        } => {
            let prior_args = PriorAuthorityArgs {
                spec,
                history,
                node_url,
                previous_set,
                bootstrap,
            };
            run_verify(prior_args, certificate, json || global_json).await
        }
        ValidatorTransitionCommands::Submit {
            certificate,
            validator_url,
            json,
        } => run_submit(certificate, validator_url, json || global_json).await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_build(
    prior_args: PriorAuthorityArgs,
    add_validator: Option<PathBuf>,
    replace_validator: Option<String>,
    remove_validator: Option<String>,
    effective_height: u64,
    previous_block_hash: String,
    out: PathBuf,
    json: bool,
) -> Result<()> {
    let prior = resolve_prior_authority(&prior_args).await?;
    let added = match add_validator.as_deref() {
        Some(path) => Some(read_validator_file(path)?),
        None => None,
    };
    let (change, action) = match (added.as_ref(), replace_validator.as_deref(), remove_validator.as_deref()) {
        (Some(member), Some(old_id), None) => (
            RosterChange::Replace {
                old_id,
                replacement: member,
            },
            format!("replace {old_id} with {}", member.id),
        ),
        (Some(member), None, None) => {
            (RosterChange::Add(member), format!("add {}", member.id))
        }
        (None, None, Some(id)) => (RosterChange::Remove { id }, format!("remove {id}")),
        (None, None, None) => bail!(
            "no roster change requested; pass --add-validator, --replace-validator with --add-validator, or --remove-validator"
        ),
        _ => bail!("invalid roster change combination"),
    };

    let snapshot = build_snapshot(&prior, change, effective_height, &previous_block_hash)?;
    write_json_file(&out, &snapshot)?;

    let hybrid = hybrid_signatures_required(prior.hybrid_activation_height, effective_height);
    let report = BuildReport {
        chain_id: prior.chain_id.clone(),
        action: action.clone(),
        prior_source: prior.source.clone(),
        prior_members: prior.set.validators.len(),
        new_members: snapshot.validators.validators.len(),
        quorum: quorum(prior.set.validators.len()),
        effective_from_height: effective_height,
        previous_block_hash: snapshot.previous_block_hash.clone(),
        previous_validator_set_hash: snapshot.previous_validator_set_hash.clone(),
        validator_set_hash: snapshot.validator_set_hash.clone(),
        hybrid_signatures: hybrid,
        snapshot: out.display().to_string(),
    };
    if json {
        print_json(&report)?;
        return Ok(());
    }

    println!(
        "Built unsigned validator-set transition snapshot: {}",
        out.display()
    );
    println!("  chain: {}", report.chain_id);
    println!(
        "  prior set: {} validators ({})",
        report.prior_members, report.prior_source
    );
    println!(
        "  change: {} -> {} validators",
        report.action, report.new_members
    );
    println!("  effective_from_height: {}", report.effective_from_height);
    println!("  previous_block_hash: {}", report.previous_block_hash);
    println!(
        "  previous_validator_set_hash: {}",
        report.previous_validator_set_hash
    );
    println!("  validator_set_hash: {}", report.validator_set_hash);
    println!(
        "  prior-set quorum required: {} of {}",
        report.quorum, report.prior_members
    );
    println!(
        "  witness scheme: {}",
        if hybrid {
            "hybrid Ed25519 + ML-DSA-44"
        } else {
            "Ed25519"
        }
    );
    println!(
        "Next: collect {} witness signatures from prior-set members without moving seeds:",
        report.quorum
    );
    println!(
        "  creg validator transition sign --snapshot {} --validator-id <id> --ed <ed.key>{} --out witness-<id>.json",
        out.display(),
        if hybrid { " --pq <pq.key>" } else { "" }
    );
    Ok(())
}

fn run_sign(
    snapshot_path: PathBuf,
    validator_id: String,
    ed_path: PathBuf,
    pq_path: Option<PathBuf>,
    expected_pubkey: Option<String>,
    out: PathBuf,
    json: bool,
) -> Result<()> {
    let snapshot = read_snapshot_file(&snapshot_path)?;
    validate_unsigned_snapshot(&snapshot)?;
    if !snapshot.transition_signatures.is_empty() {
        bail!(
            "{} already carries signatures; sign the unsigned build output instead",
            snapshot_path.display()
        );
    }
    let ed_seed = read_seed_file(&ed_path, "Ed25519 seed")?;
    let pq_seed = match pq_path.as_deref() {
        Some(path) => Some(read_seed_file(path, "ML-DSA-44 seed")?),
        None => None,
    };
    let witness = sign_snapshot(
        &snapshot,
        &validator_id,
        &ed_seed,
        pq_seed.as_ref(),
        expected_pubkey.as_deref(),
    )?;
    let hybrid = witness.pq_signature.is_some();
    write_json_file(&out, &witness)?;

    let report = SignReport {
        validator_id: witness.validator_id.clone(),
        validator_pubkey: witness.validator_pubkey.clone(),
        scheme: if hybrid {
            "hybrid Ed25519 + ML-DSA-44"
        } else {
            "Ed25519"
        },
        transition_message_hash: sha256_hex(validator_set_transition_message(&snapshot).as_bytes()),
        snapshot_validator_set_hash: snapshot.validator_set_hash.clone(),
        elapsed_effective_from_height: snapshot.effective_from_height,
        witness: out.display().to_string(),
    };
    if json {
        print_json(&report)?;
        return Ok(());
    }

    println!("Signed validator-set transition witness: {}", out.display());
    println!("  validator_id: {}", report.validator_id);
    println!("  validator_pubkey: {}", report.validator_pubkey);
    println!("  scheme: {}", report.scheme);
    println!(
        "  effective_from_height: {}",
        report.elapsed_effective_from_height
    );
    println!(
        "  snapshot_validator_set_hash: {}",
        report.snapshot_validator_set_hash
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_combine(
    prior_args: PriorAuthorityArgs,
    snapshot_path: PathBuf,
    witness_paths: Vec<PathBuf>,
    out: PathBuf,
    json: bool,
) -> Result<()> {
    let prior = resolve_prior_authority(&prior_args).await?;
    let snapshot = read_snapshot_file(&snapshot_path)?;
    validate_unsigned_snapshot(&snapshot)?;
    if !snapshot.transition_signatures.is_empty() {
        bail!(
            "{} already carries signatures; combine witnesses against the unsigned build output",
            snapshot_path.display()
        );
    }
    let mut witnesses = Vec::with_capacity(witness_paths.len());
    for path in &witness_paths {
        witnesses.push(read_witness_file(path)?);
    }
    let certificate = combine_certificate(&snapshot, &prior, witnesses)?;
    write_json_file(&out, &certificate)?;

    let report = verify_report(&certificate, &out, &prior);
    if json {
        print_json(&report)?;
        return Ok(());
    }
    print_verify_report(&report, &out, "Transition certified and verified");
    Ok(())
}

async fn run_verify(
    prior_args: PriorAuthorityArgs,
    certificate_path: PathBuf,
    json: bool,
) -> Result<()> {
    let certificate = read_snapshot_file(&certificate_path)?;
    let prior = resolve_prior_authority_for_certificate(&prior_args, &certificate).await?;

    let report = verify_report(&certificate, &certificate_path, &prior);
    if json {
        print_json(&report)?;
        return Ok(());
    }
    print_verify_report(&report, &certificate_path, "Transition verified");
    Ok(())
}

async fn run_submit(certificate_path: PathBuf, validator_url: String, json: bool) -> Result<()> {
    let certificate = read_snapshot_file(&certificate_path)?;
    certificate
        .validate_structure()
        .map_err(|error| anyhow!("certificate is structurally invalid: {error}"))?;

    let base = parse_url(&validator_url, "validator URL")?;
    if base.scheme() != "http" && base.scheme() != "https" {
        bail!("validator URL must be http or https");
    }
    let endpoint = format!(
        "{}/v1/validator/set-transitions",
        validator_url.trim_end_matches('/')
    );
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(DEFAULT_SUBMIT_TIMEOUT_SECS))
        .build()
        .context("building HTTP client")?;
    let response = client
        .post(&endpoint)
        .json(&certificate)
        .send()
        .await
        .with_context(|| format!("submitting certificate to {endpoint}"))?;
    let status = response.status();
    let body = match response.text().await {
        Ok(text) => text,
        Err(_) => "<response body unavailable>".to_string(),
    };
    if !status.is_success() {
        let snippet: String = body.trim().chars().take(2000).collect();
        bail!("validator rejected transition (HTTP {status}): {snippet}");
    }
    let parsed = serde_json::from_str::<Value>(&body).ok();
    if parsed
        .as_ref()
        .and_then(|value| value.get("accepted"))
        .and_then(Value::as_bool)
        == Some(false)
    {
        let snippet: String = body.trim().chars().take(2000).collect();
        bail!("validator did not accept transition: {snippet}");
    }
    if json {
        match parsed {
            Some(value) => print_json(&value)?,
            None => print_json(&serde_json::json!({
                "http_status": status.as_u16(),
                "body": body.trim(),
            }))?,
        }
        return Ok(());
    }
    println!(
        "Validator accepted transition (HTTP {status}): {}",
        body.trim()
    );
    if status != StatusCode::ACCEPTED {
        println!("Note: expected HTTP 202 Accepted; confirm the node persisted the certificate.");
    }
    Ok(())
}

struct PriorMaterial {
    spec: ChainSpec,
    chain_id: String,
    hybrid_activation_height: Option<u64>,
    previous_set: Option<ValidatorSet>,
    history: Vec<AuthenticatedValidatorSetSnapshot>,
    source: String,
}

async fn load_prior_material(args: &PriorAuthorityArgs) -> Result<PriorMaterial> {
    let has_explicit_prior =
        args.history.is_some() || args.node_url.is_some() || args.previous_set.is_some();
    if args.bootstrap && has_explicit_prior {
        bail!("--bootstrap cannot be combined with --history, --node-url, or --previous-set");
    }
    if !args.bootstrap && !has_explicit_prior {
        bail!(
            "select the current prior validator set source: --history <FILE>, --node-url <URL>, --previous-set <FILE>, or --bootstrap for a chain with no certified transitions"
        );
    }

    let spec = load_spec_file(&args.spec)?;
    let chain_id = spec.chain_id.clone();
    let hybrid_activation_height = spec.hybrid_signature_activation_height();

    if let Some(path) = &args.previous_set {
        let set = read_previous_set_file(path)?;
        validate_validator_identities(&set).map_err(|error| {
            anyhow!(
                "previous validator set in {} is invalid: {error}",
                path.display()
            )
        })?;
        return Ok(PriorMaterial {
            spec,
            chain_id,
            hybrid_activation_height,
            previous_set: Some(set),
            history: Vec::new(),
            source: format!("explicit previous set {}", path.display()),
        });
    }

    let genesis = spec.to_runtime_validator_set();
    validate_validator_identities(&genesis)
        .map_err(|error| anyhow!("chain spec bootstrap validator_set is invalid: {error}"))?;

    let (history, source) = if let Some(path) = &args.history {
        (
            read_history_file(path)?,
            format!("chain spec + certified history {}", path.display()),
        )
    } else if let Some(url) = &args.node_url {
        (
            fetch_history(url).await?,
            format!("chain spec + certified history fetched from {url}"),
        )
    } else {
        (
            Vec::new(),
            "chain spec bootstrap validator_set (--bootstrap)".to_string(),
        )
    };
    Ok(PriorMaterial {
        spec,
        chain_id,
        hybrid_activation_height,
        previous_set: None,
        history,
        source,
    })
}

async fn resolve_prior_authority(args: &PriorAuthorityArgs) -> Result<PriorAuthority> {
    let material = load_prior_material(args).await?;
    if let Some(set) = material.previous_set {
        return Ok(PriorAuthority {
            chain_id: material.chain_id,
            set,
            hybrid_activation_height: material.hybrid_activation_height,
            last_transition_height: None,
            source: material.source,
        });
    }
    let (set, last_transition_height) = replay_transition_history(
        &material.spec,
        &material.history,
        material.hybrid_activation_height,
    )?;
    Ok(PriorAuthority {
        chain_id: material.chain_id,
        set,
        hybrid_activation_height: material.hybrid_activation_height,
        last_transition_height,
        source: material.source,
    })
}

/// Resolve the prior set a certificate must verify against. When the supplied
/// history already contains the certificate's effective height (auditing a
/// historical transition), replay only the history before that height and
/// require the recorded transition identity to match. A certificate whose
/// height is not the recorded one is rejected as a forked/stale transition.
async fn resolve_prior_authority_for_certificate(
    args: &PriorAuthorityArgs,
    certificate: &AuthenticatedValidatorSetSnapshot,
) -> Result<PriorAuthority> {
    let material = load_prior_material(args).await?;
    if let Some(set) = material.previous_set {
        let prior = PriorAuthority {
            chain_id: material.chain_id,
            set,
            hybrid_activation_height: material.hybrid_activation_height,
            last_transition_height: None,
            source: material.source,
        };
        validate_transition_against_prior(certificate, &prior)?;
        return Ok(prior);
    }

    // Verify the entire recorded history first so a tampered tail cannot be
    // used to justify an old certificate.
    replay_transition_history(
        &material.spec,
        &material.history,
        material.hybrid_activation_height,
    )?;

    let matched = material
        .history
        .iter()
        .enumerate()
        .find(|(_, entry)| entry.effective_from_height == certificate.effective_from_height);
    let (set, last_transition_height, source) = if let Some((index, existing)) = matched {
        if validator_snapshot_certificate_hash(existing)
            != validator_snapshot_certificate_hash(certificate)
        {
            bail!(
                "certified history already records a different transition at effective height {}",
                certificate.effective_from_height
            );
        }
        let (set, _) = replay_transition_history(
            &material.spec,
            &material.history[..index],
            material.hybrid_activation_height,
        )?;
        let last = material.history[..index]
            .last()
            .map(|entry| entry.effective_from_height);
        (
            set,
            last,
            format!(
                "{}; matched recorded transition at height {}",
                material.source, certificate.effective_from_height
            ),
        )
    } else if let Some(later) = material
        .history
        .iter()
        .find(|entry| entry.effective_from_height > certificate.effective_from_height)
    {
        bail!(
            "certificate effective height {} is not the recorded transition at height {}; certified history is authoritative",
            certificate.effective_from_height,
            later.effective_from_height
        );
    } else {
        let (set, last) = replay_transition_history(
            &material.spec,
            &material.history,
            material.hybrid_activation_height,
        )?;
        (set, last, material.source)
    };
    let prior = PriorAuthority {
        chain_id: material.chain_id,
        set,
        hybrid_activation_height: material.hybrid_activation_height,
        last_transition_height,
        source,
    };
    validate_transition_against_prior(certificate, &prior)?;
    Ok(prior)
}

fn replay_transition_history(
    spec: &ChainSpec,
    history: &[AuthenticatedValidatorSetSnapshot],
    hybrid_activation_height: Option<u64>,
) -> Result<(ValidatorSet, Option<u64>)> {
    let mut current = spec.to_runtime_validator_set();
    validate_validator_identities(&current)
        .map_err(|error| anyhow!("chain spec bootstrap validator_set is invalid: {error}"))?;
    let mut last_height: Option<u64> = None;
    for (index, snapshot) in history.iter().enumerate() {
        if let Some(previous_height) = last_height {
            if snapshot.effective_from_height <= previous_height {
                bail!(
                    "certified transition history entry {} at height {} is not strictly after height {}",
                    index + 1,
                    snapshot.effective_from_height,
                    previous_height
                );
            }
        }
        snapshot.validate_against(&current, hybrid_activation_height).map_err(|error| {
            anyhow!(
                "certified transition history entry {} (height {}) failed verification against the preceding set: {error}",
                index + 1,
                snapshot.effective_from_height
            )
        })?;
        last_height = Some(snapshot.effective_from_height);
        current = snapshot.validators.clone();
    }
    Ok((current, last_height))
}

fn build_snapshot(
    prior: &PriorAuthority,
    change: RosterChange<'_>,
    effective_height: u64,
    previous_block_hash: &str,
) -> Result<AuthenticatedValidatorSetSnapshot> {
    if effective_height == 0 {
        bail!("effective height must be at least 1");
    }
    if let Some(last_height) = prior.last_transition_height {
        if effective_height <= last_height {
            bail!(
                "effective height {} must be greater than the latest certified transition height {}",
                effective_height,
                last_height
            );
        }
    }
    let previous_block_hash = normalize_block_hash(previous_block_hash)?;
    let new_set = apply_roster_change(&prior.set, change)?;
    if hybrid_signatures_required(prior.hybrid_activation_height, effective_height) {
        if let Some(member) = change.new_member() {
            if member.pq_pubkey.is_none() {
                bail!(
                    "effective height {} is at or above hybrid activation {}; {} must include a canonical ML-DSA-44 pq_pubkey",
                    effective_height,
                    prior.hybrid_activation_height.unwrap_or_default(),
                    member.id
                );
            }
        }
    }
    let snapshot = AuthenticatedValidatorSetSnapshot {
        schema_version: VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
        effective_from_height: effective_height,
        previous_block_hash,
        previous_validator_set_hash: canonical_validator_set_hash(&prior.set),
        validators: new_set,
        validator_set_hash: String::new(),
        transition_signatures: Vec::new(),
    };
    let validator_set_hash = canonical_validator_set_hash(&snapshot.validators);
    let snapshot = AuthenticatedValidatorSetSnapshot {
        validator_set_hash,
        ..snapshot
    };
    validate_unsigned_snapshot(&snapshot)?;
    Ok(snapshot)
}

fn apply_roster_change(current: &ValidatorSet, change: RosterChange<'_>) -> Result<ValidatorSet> {
    let mut next = current.clone();
    match change {
        RosterChange::Add(member) => {
            validate_new_member(member)?;
            if next
                .validators
                .iter()
                .any(|validator| validator.id == member.id)
            {
                bail!("validator id {} already exists in the prior set", member.id);
            }
            if next.validators.iter().any(|validator| {
                validator
                    .eth_address
                    .eq_ignore_ascii_case(&member.eth_address)
            }) {
                bail!(
                    "EVM address {} is already used by another validator in the set",
                    member.eth_address
                );
            }
            next.validators.push(member.clone());
        }
        RosterChange::Replace {
            old_id,
            replacement,
        } => {
            validate_new_member(replacement)?;
            let index = next
                .validators
                .iter()
                .position(|validator| validator.id == old_id)
                .ok_or_else(|| anyhow!("validator id {old_id} is not in the prior set"))?;
            if replacement.id != old_id
                && next
                    .validators
                    .iter()
                    .any(|validator| validator.id == replacement.id)
            {
                bail!(
                    "validator id {} already exists in the prior set",
                    replacement.id
                );
            }
            if next
                .validators
                .iter()
                .enumerate()
                .any(|(position, validator)| {
                    position != index
                        && validator
                            .eth_address
                            .eq_ignore_ascii_case(&replacement.eth_address)
                })
            {
                bail!(
                    "EVM address {} is already used by another validator in the set",
                    replacement.eth_address
                );
            }
            next.validators[index] = replacement.clone();
        }
        RosterChange::Remove { id } => {
            let index = next
                .validators
                .iter()
                .position(|validator| validator.id == id)
                .ok_or_else(|| anyhow!("validator id {id} is not in the prior set"))?;
            if next.validators.len() == 1 {
                bail!("cannot remove the last validator from the set");
            }
            next.validators.remove(index);
        }
    }
    validate_validator_identities(&next)
        .map_err(|error| anyhow!("resulting validator set is invalid: {error}"))?;
    Ok(next)
}

fn validate_new_member(member: &Validator) -> Result<()> {
    if member.id.trim().is_empty() || member.id.trim() != member.id {
        bail!("new validator id must be non-empty and have no surrounding whitespace");
    }
    if member.id.chars().any(char::is_whitespace) {
        bail!("new validator id must not contain whitespace");
    }
    if !is_eth_address(&member.eth_address) {
        bail!(
            "new validator {} must have a 0x-prefixed 40-hex-character EVM address",
            member.id
        );
    }
    Ok(())
}

fn sign_snapshot(
    snapshot: &AuthenticatedValidatorSetSnapshot,
    validator_id: &str,
    ed_seed: &[u8; 32],
    pq_seed: Option<&[u8; 32]>,
    expected_pubkey: Option<&str>,
) -> Result<ValidatorSetTransitionSignature> {
    validate_unsigned_snapshot(snapshot)?;
    if !snapshot.transition_signatures.is_empty() {
        bail!("snapshot already contains signatures");
    }
    if validator_id.trim().is_empty() || validator_id.trim() != validator_id {
        bail!("validator id must be non-empty and have no surrounding whitespace");
    }
    let key = match pq_seed {
        Some(pq_seed) => SigningKey::hybrid_from_seeds(ed_seed, pq_seed),
        None => SigningKey::from_ed25519_seed(ed_seed),
    };
    let public_key = validator_ed25519_pubkey_hex(&key);
    if let Some(expected) = expected_pubkey {
        let expected = expected
            .trim()
            .strip_prefix("0x")
            .unwrap_or(expected.trim())
            .to_ascii_lowercase();
        if expected != public_key {
            bail!(
                "loaded seed does not match --expected-pubkey (computed {public_key}); refusing to sign"
            );
        }
    }
    let message = validator_set_transition_message(snapshot);
    let (signature, pq_signature) = sign_validator_message(&key, message.as_bytes());
    if pq_seed.is_some() != pq_signature.is_some() {
        bail!("signer key scheme mismatch");
    }
    Ok(ValidatorSetTransitionSignature {
        validator_id: validator_id.to_string(),
        validator_pubkey: public_key,
        signature,
        pq_signature,
    })
}

fn combine_certificate(
    snapshot: &AuthenticatedValidatorSetSnapshot,
    prior: &PriorAuthority,
    witnesses: Vec<ValidatorSetTransitionSignature>,
) -> Result<AuthenticatedValidatorSetSnapshot> {
    validate_unsigned_snapshot(snapshot)?;
    if !snapshot.transition_signatures.is_empty() {
        bail!("snapshot already contains signatures");
    }
    if witnesses.is_empty() {
        bail!("at least one witness is required");
    }
    let mut certificate = snapshot.clone();
    certificate.transition_signatures = witnesses;
    validate_transition_against_prior(&certificate, prior)?;
    Ok(certificate)
}

fn validate_transition_against_prior(
    snapshot: &AuthenticatedValidatorSetSnapshot,
    prior: &PriorAuthority,
) -> Result<()> {
    if let Some(last_height) = prior.last_transition_height {
        if snapshot.effective_from_height <= last_height {
            bail!(
                "effective height {} is not after the latest certified transition height {}",
                snapshot.effective_from_height,
                last_height
            );
        }
    }
    snapshot
        .validate_against(&prior.set, prior.hybrid_activation_height)
        .map_err(|error| anyhow!("transition certificate rejected: {error}"))
}

fn validate_unsigned_snapshot(snapshot: &AuthenticatedValidatorSetSnapshot) -> Result<()> {
    if snapshot.schema_version != VALIDATOR_SNAPSHOT_SCHEMA_VERSION {
        bail!(
            "unsupported snapshot schema version {} (expected {})",
            snapshot.schema_version,
            VALIDATOR_SNAPSHOT_SCHEMA_VERSION
        );
    }
    if snapshot.effective_from_height == 0 {
        bail!("genesis is a configured trust anchor, not a signed transition");
    }
    if !is_lower_hex(&snapshot.previous_block_hash, 64) {
        bail!("snapshot lacks a canonical 64-character prior block hash");
    }
    if !is_lower_hex(&snapshot.previous_validator_set_hash, 64) {
        bail!("snapshot lacks a canonical 64-character prior validator-set hash");
    }
    validate_validator_identities(&snapshot.validators)
        .map_err(|error| anyhow!("snapshot validator_set is invalid: {error}"))?;
    let expected_hash = canonical_validator_set_hash(&snapshot.validators);
    if snapshot.validator_set_hash != expected_hash {
        bail!(
            "snapshot validator_set_hash {} does not match its validator set ({expected_hash})",
            snapshot.validator_set_hash
        );
    }
    Ok(())
}

fn verify_report(
    certificate: &AuthenticatedValidatorSetSnapshot,
    path: &Path,
    prior: &PriorAuthority,
) -> VerifyReport {
    let hybrid = certificate.witness_is_hybrid().unwrap_or(false);
    VerifyReport {
        accepted: true,
        certificate: path.display().to_string(),
        prior_source: prior.source.clone(),
        prior_members: prior.set.validators.len(),
        quorum: quorum(prior.set.validators.len()),
        signers: certificate
            .transition_signatures
            .iter()
            .map(|witness| witness.validator_id.clone())
            .collect(),
        scheme: if hybrid {
            "hybrid Ed25519 + ML-DSA-44"
        } else {
            "Ed25519"
        },
        effective_from_height: certificate.effective_from_height,
        previous_block_hash: certificate.previous_block_hash.clone(),
        validator_set_hash: certificate.validator_set_hash.clone(),
        certificate_hash: validator_snapshot_certificate_hash(certificate),
        witness_hash: validator_snapshot_witness_hash(certificate),
    }
}

fn print_verify_report(report: &VerifyReport, path: &Path, headline: &str) {
    println!("{headline}: {}", path.display());
    println!("  accepted: {}", report.accepted);
    println!(
        "  prior set: {} members ({})",
        report.prior_members, report.prior_source
    );
    println!(
        "  signatures: {} of {} required ({} total; {})",
        report.signers.len(),
        report.quorum,
        report.prior_members,
        report.scheme
    );
    println!("  signers: {}", report.signers.join(", "));
    println!("  effective_from_height: {}", report.effective_from_height);
    println!("  previous_block_hash: {}", report.previous_block_hash);
    println!("  validator_set_hash: {}", report.validator_set_hash);
    println!("  certificate_hash: {}", report.certificate_hash);
    println!("  witness_hash: {}", report.witness_hash);
}

fn load_spec_file(path: &Path) -> Result<ChainSpec> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading chain spec {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parsing chain spec {}", path.display()))
}

fn read_history_file(path: &Path) -> Result<Vec<AuthenticatedValidatorSetSnapshot>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading certified transition history {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("parsing certified transition history {}", path.display()))
}

async fn fetch_history(node_url: &str) -> Result<Vec<AuthenticatedValidatorSetSnapshot>> {
    let base = parse_url(node_url, "node URL")?;
    if base.scheme() != "http" && base.scheme() != "https" {
        bail!("node URL must be http or https");
    }
    let endpoint = format!(
        "{}/v1/public/validator-set-transitions",
        node_url.trim_end_matches('/')
    );
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(DEFAULT_HISTORY_TIMEOUT_SECS))
        .build()
        .context("building HTTP client")?;
    let response = client
        .get(&endpoint)
        .send()
        .await
        .with_context(|| format!("fetching certified transition history from {endpoint}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("{endpoint} returned HTTP {status}");
    }
    let body = response
        .bytes()
        .await
        .with_context(|| format!("reading certified transition history from {endpoint}"))?;
    serde_json::from_slice(&body)
        .with_context(|| format!("parsing certified transition history from {endpoint}"))
}

fn parse_url(raw: &str, what: &str) -> Result<Url> {
    Url::parse(raw).with_context(|| format!("invalid {what}: {raw}"))
}

fn read_snapshot_file(path: &Path) -> Result<AuthenticatedValidatorSetSnapshot> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading validator-set snapshot {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("parsing validator-set snapshot {}", path.display()))
}

fn read_witness_file(path: &Path) -> Result<ValidatorSetTransitionSignature> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("reading witness {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parsing witness {}", path.display()))
}

fn read_validator_file(path: &Path) -> Result<Validator> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading roster entry {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parsing roster entry {}", path.display()))
}

fn read_previous_set_file(path: &Path) -> Result<ValidatorSet> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading previous validator set {}", path.display()))?;
    let value: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing previous validator set {}", path.display()))?;
    if value.get("schema_version").is_some() && value.get("validators").is_some() {
        let snapshot: AuthenticatedValidatorSetSnapshot = serde_json::from_value(value)
            .with_context(|| format!("parsing snapshot {}", path.display()))?;
        validate_unsigned_snapshot(&snapshot)?;
        return Ok(snapshot.validators);
    }
    if value.get("validators").is_some_and(Value::is_array) {
        let set: ValidatorSet = serde_json::from_value(value)
            .with_context(|| format!("parsing ValidatorSet {}", path.display()))?;
        return Ok(set);
    }
    if let Some(array) = value.as_array() {
        let validators: Vec<Validator> = serde_json::from_value(Value::Array(array.clone()))
            .with_context(|| format!("parsing validator array {}", path.display()))?;
        return Ok(ValidatorSet::new(validators));
    }
    bail!(
        "{} must contain a ValidatorSet ({{ \"validators\": [...] }}), a snapshot, or an array of validators",
        path.display()
    );
}

fn read_seed_file(path: &Path, what: &str) -> Result<[u8; 32]> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {what} file"))?;
    let trimmed = raw.trim();
    let hex_seed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex_seed.len() != 64
        || !hex_seed
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!(
            "the {what} file must hold exactly 64 lowercase hex characters (optional 0x prefix); it holds {} characters",
            hex_seed.len()
        );
    }
    let bytes = hex::decode(hex_seed).with_context(|| format!("decoding {what}"))?;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn write_json_file<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
    }
    let mut text = serde_json::to_string_pretty(value).context("serializing JSON artifact")?;
    text.push('\n');
    fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).context("serializing JSON report")?
    );
    Ok(())
}

fn normalize_block_hash(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let hash = trimmed
        .strip_prefix("0x")
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if !is_lower_hex(&hash, 64) {
        bail!("--previous-block-hash must be a 64-character hex block hash");
    }
    Ok(hash)
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn is_eth_address(value: &str) -> bool {
    let Some(hex_body) = value.strip_prefix("0x") else {
        return false;
    };
    hex_body.len() == 40 && hex_body.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn quorum(members: usize) -> usize {
    2 * members / 3 + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::validator_signature::validator_mldsa44_pubkey_hex;
    use serde_json::json;
    use tempfile::tempdir;

    fn key(seed: u8) -> SigningKey {
        SigningKey::hybrid_from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32])
    }

    fn seeds(seed: u8) -> ([u8; 32], [u8; 32]) {
        ([seed; 32], [seed.wrapping_add(100); 32])
    }

    fn member(id: &str, signing_key: &SigningKey, eth_byte: u8) -> Validator {
        Validator {
            id: id.into(),
            alias: id.into(),
            pubkey: validator_ed25519_pubkey_hex(signing_key),
            eth_address: format!("0x{:040x}", u64::from(eth_byte)),
            stake: 100,
            reputation: 100,
            status: "active".into(),
            performance_score: 500,
            contribution_count: 0,
            pq_pubkey: validator_mldsa44_pubkey_hex(signing_key),
        }
    }

    fn spec_fixture(validators: &[Validator], activation: Option<u64>) -> Value {
        let mut spec: Value =
            serde_json::from_str(include_str!("../../../testnet/phase-c/r7/chain-spec.json"))
                .expect("fixture chain spec parses");
        spec["chain_id"] = json!("creg-r9-testnet-test");
        spec["consensus_params"]["hybrid_signature_activation_height"] = json!(activation);
        spec["validator_set"]["validators"] = Value::Array(
            validators
                .iter()
                .map(|validator| {
                    json!({
                        "id": validator.id,
                        "alias": validator.alias,
                        "pubkey": validator.pubkey,
                        "eth_address": validator.eth_address,
                        "stake": validator.stake,
                        "reputation": validator.reputation,
                        "status": validator.status,
                        "pq_pubkey": validator.pq_pubkey,
                    })
                })
                .collect(),
        );
        spec
    }

    fn prior_authority(set: ValidatorSet, activation: Option<u64>) -> PriorAuthority {
        PriorAuthority {
            chain_id: "creg-r9-testnet-test".into(),
            set,
            hybrid_activation_height: activation,
            last_transition_height: None,
            source: "test".into(),
        }
    }

    fn witness_for(
        snapshot: &AuthenticatedValidatorSetSnapshot,
        id: &str,
        seed: u8,
    ) -> ValidatorSetTransitionSignature {
        let (ed, pq) = seeds(seed);
        sign_snapshot(snapshot, id, &ed, Some(&pq), None).expect("signing works")
    }

    fn signed_history_transition(
        spec: &ChainSpec,
        next_set: ValidatorSet,
        signers: &[(&str, u8)],
    ) -> AuthenticatedValidatorSetSnapshot {
        let prior = spec.to_runtime_validator_set();
        let mut snapshot = AuthenticatedValidatorSetSnapshot {
            schema_version: VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
            effective_from_height: 2,
            previous_block_hash: "11".repeat(32),
            previous_validator_set_hash: canonical_validator_set_hash(&prior),
            validators: next_set,
            validator_set_hash: String::new(),
            transition_signatures: Vec::new(),
        };
        snapshot.validator_set_hash = canonical_validator_set_hash(&snapshot.validators);
        snapshot.transition_signatures = signers
            .iter()
            .map(|(id, seed)| witness_for(&snapshot, id, *seed))
            .collect();
        snapshot
            .validate_against(&prior, Some(1))
            .expect("history transition verifies");
        snapshot
    }

    #[test]
    fn history_replay_derives_certified_current_set_and_rejects_tampering() {
        let keys: Vec<SigningKey> = (1..=5).map(key).collect();
        let bootstrap = vec![
            member("v1", &keys[0], 1),
            member("v2", &keys[1], 2),
            member("v3", &keys[2], 3),
            member("v4", &keys[3], 4),
        ];
        let spec: ChainSpec =
            serde_json::from_value(spec_fixture(&bootstrap, Some(1))).expect("spec parses");
        let mut next = bootstrap.clone();
        next.push(member("v5", &keys[4], 5));
        let transition = signed_history_transition(
            &spec,
            ValidatorSet::new(next),
            &[("v1", 1), ("v2", 2), ("v3", 3)],
        );
        let history = vec![transition];
        let (derived, last_height) =
            replay_transition_history(&spec, &history, Some(1)).expect("history verifies");
        assert_eq!(last_height, Some(2));
        assert_eq!(derived.validators.len(), 5);
        assert_eq!(
            canonical_validator_set_hash(&derived),
            history[0].validator_set_hash
        );

        let mut tampered = history.clone();
        tampered[0].effective_from_height = 3;
        assert!(replay_transition_history(&spec, &tampered, Some(1)).is_err());

        let mut duplicate_height = history.clone();
        duplicate_height.push(history[0].clone());
        assert!(replay_transition_history(&spec, &duplicate_height, Some(1)).is_err());
    }

    #[test]
    fn build_uses_history_derived_prior_set_and_enforces_hybrid_member_key() {
        let keys: Vec<SigningKey> = (1..=6).map(key).collect();
        let bootstrap = vec![
            member("v1", &keys[0], 1),
            member("v2", &keys[1], 2),
            member("v3", &keys[2], 3),
            member("v4", &keys[3], 4),
        ];
        let spec: ChainSpec =
            serde_json::from_value(spec_fixture(&bootstrap, Some(1))).expect("spec parses");
        let mut five = bootstrap.clone();
        five.push(member("v5", &keys[4], 5));
        let transition = signed_history_transition(
            &spec,
            ValidatorSet::new(five.clone()),
            &[("v1", 1), ("v2", 2), ("v3", 3)],
        );
        let (derived, last_height) =
            replay_transition_history(&spec, std::slice::from_ref(&transition), Some(1))
                .expect("history verifies");
        let prior = PriorAuthority {
            chain_id: spec.chain_id.clone(),
            set: derived,
            hybrid_activation_height: Some(1),
            last_transition_height: last_height,
            source: "test history".into(),
        };
        let sixth = member("v6", &keys[5], 6);
        let snapshot = build_snapshot(&prior, RosterChange::Add(&sixth), 3, &"22".repeat(32))
            .expect("snapshot builds");
        assert_eq!(snapshot.validators.validators.len(), 6);
        assert_eq!(
            snapshot.previous_validator_set_hash,
            transition.validator_set_hash
        );
        assert_eq!(snapshot.effective_from_height, 3);
        assert!(build_snapshot(&prior, RosterChange::Add(&sixth), 2, &"22".repeat(32)).is_err());

        let mut pq_less = sixth.clone();
        pq_less.id = "v7".into();
        pq_less.eth_address = format!("0x{:040x}", 7u64);
        pq_less.pq_pubkey = None;
        let err = build_snapshot(&prior, RosterChange::Add(&pq_less), 3, &"22".repeat(32))
            .expect_err("hybrid height requires pq key");
        assert!(err.to_string().contains("ML-DSA-44"));
    }

    #[test]
    fn roster_changes_reject_duplicates_and_remove_last_member() {
        let keys: Vec<SigningKey> = (1..=4).map(key).collect();
        let set = ValidatorSet::new(vec![
            member("v1", &keys[0], 1),
            member("v2", &keys[1], 2),
            member("v3", &keys[2], 3),
        ]);
        let duplicate_id = member("v1", &keys[3], 4);
        assert!(apply_roster_change(&set, RosterChange::Add(&duplicate_id))
            .expect_err("duplicate id rejected")
            .to_string()
            .contains("already exists"));

        let duplicate_eth = member("v4", &keys[3], 1);
        assert!(apply_roster_change(&set, RosterChange::Add(&duplicate_eth))
            .expect_err("duplicate eth rejected")
            .to_string()
            .contains("EVM address"));

        let mut rotating = member("v1", &keys[3], 4);
        rotating.alias = "rotated".into();
        let replaced = apply_roster_change(
            &set,
            RosterChange::Replace {
                old_id: "v1",
                replacement: &rotating,
            },
        )
        .expect("rotation works");
        assert_eq!(
            replaced
                .validators
                .iter()
                .find(|validator| validator.id == "v1")
                .map(|validator| validator.pubkey.clone()),
            Some(validator_ed25519_pubkey_hex(&keys[3]))
        );

        let removed =
            apply_roster_change(&set, RosterChange::Remove { id: "v2" }).expect("removal works");
        assert_eq!(removed.validators.len(), 2);
        assert!(apply_roster_change(&set, RosterChange::Remove { id: "missing" }).is_err());
        let singleton = ValidatorSet::new(vec![member("v1", &keys[0], 1)]);
        assert!(apply_roster_change(&singleton, RosterChange::Remove { id: "v1" }).is_err());
    }

    #[test]
    fn sign_combine_and_verify_require_prior_quorum_and_bind_the_whole_snapshot() {
        let keys: Vec<SigningKey> = (1..=5).map(key).collect();
        let set = ValidatorSet::new(vec![
            member("v1", &keys[0], 1),
            member("v2", &keys[1], 2),
            member("v3", &keys[2], 3),
            member("v4", &keys[3], 4),
        ]);
        let prior = prior_authority(set, Some(1));
        let fifth = member("v5", &keys[4], 5);
        let snapshot = build_snapshot(&prior, RosterChange::Add(&fifth), 1, &"33".repeat(32))
            .expect("snapshot builds");

        let (ed, pq) = seeds(1);
        let witness = sign_snapshot(&snapshot, "v1", &ed, Some(&pq), None).expect("signs");
        let mut expected = ValidatorSetTransitionSignature {
            validator_id: "v1".into(),
            validator_pubkey: witness.validator_pubkey.clone(),
            signature: witness.signature.clone(),
            pq_signature: witness.pq_signature.clone(),
        };
        assert!(sign_snapshot(&snapshot, "v1", &ed, Some(&pq), Some(&"00".repeat(32))).is_err());

        // A quorum of 3 of 4 certifies the transition.
        let witnesses = vec![
            witness_for(&snapshot, "v1", 1),
            witness_for(&snapshot, "v2", 2),
            witness_for(&snapshot, "v3", 3),
        ];
        let certificate = combine_certificate(&snapshot, &prior, witnesses.clone())
            .expect("quorum certificate verifies");
        assert_eq!(certificate.transition_signatures.len(), 3);
        assert!(validate_transition_against_prior(&certificate, &prior).is_ok());
        assert_eq!(
            validator_snapshot_certificate_hash(&certificate),
            validator_snapshot_certificate_hash(&certificate)
        );

        // Only 2 of 4 is below quorum.
        let mut short = snapshot.clone();
        short.transition_signatures = witnesses[..2].to_vec();
        let err =
            validate_transition_against_prior(&short, &prior).expect_err("below quorum rejected");
        assert!(err.to_string().contains("quorum"));

        // A duplicate signer does not count twice.
        let mut duplicate = witnesses.clone();
        duplicate.push(witness_for(&snapshot, "v1", 1));
        assert!(combine_certificate(&snapshot, &prior, duplicate).is_err());

        // Altering any anchored field invalidates the signature witness.
        let mut tampered = certificate.clone();
        tampered.effective_from_height += 1;
        assert!(validate_transition_against_prior(&tampered, &prior).is_err());

        // Signing with an unrelated key is not accepted even if the id matches.
        let (other_ed, other_pq) = seeds(9);
        let wrong = sign_snapshot(&snapshot, "v1", &other_ed, Some(&other_pq), None)
            .expect("self-sign succeeds; prior-set check rejects it");
        assert_ne!(wrong.validator_pubkey, expected.validator_pubkey);
        let mut bad = snapshot.clone();
        bad.transition_signatures = vec![wrong, witnesses[1].clone(), witnesses[2].clone()];
        assert!(validate_transition_against_prior(&bad, &prior).is_err());

        expected.signature = witness.signature;
        assert_eq!(expected.pq_signature, witness.pq_signature);
    }

    #[test]
    fn ed25519_only_transition_is_valid_below_activation_and_rejected_at_hybrid_height() {
        let keys: Vec<SigningKey> = (1..=4).map(key).collect();
        let mut bootstrap = vec![
            member("v1", &keys[0], 1),
            member("v2", &keys[1], 2),
            member("v3", &keys[2], 3),
            member("v4", &keys[3], 4),
        ];
        for validator in &mut bootstrap {
            validator.pq_pubkey = None;
        }
        let spec: ChainSpec =
            serde_json::from_value(spec_fixture(&bootstrap, None)).expect("spec parses");
        let prior = prior_authority(ValidatorSet::new(bootstrap.clone()), None);
        let mut added = member("v5", &keys[3], 5);
        added.pq_pubkey = None;
        added.id = "v5".into();
        added.eth_address = format!("0x{:040x}", 5u64);
        // Reuse a distinct Ed25519 key not already in the set.
        let ed_only_key = SigningKey::from_ed25519_seed(&[42u8; 32]);
        added.pubkey = validator_ed25519_pubkey_hex(&ed_only_key);
        let snapshot = build_snapshot(&prior, RosterChange::Add(&added), 1, &"44".repeat(32))
            .expect("ed25519-only snapshot builds below activation");
        let mut witnesses = Vec::new();
        for (index, seed) in [(0usize, 1u8), (1, 2), (2, 3)] {
            let (ed, _pq) = seeds(seed);
            let validator_id = format!("v{}", index + 1);
            witnesses.push(
                sign_snapshot(&snapshot, &validator_id, &ed, None, None)
                    .expect("ed25519 witness signs"),
            );
        }
        let certificate = combine_certificate(&snapshot, &prior, witnesses)
            .expect("ed25519-only certificate verifies");
        assert!(!certificate.witness_is_hybrid().unwrap_or(true));
        let spec_hybrid = spec;
        assert_eq!(spec_hybrid.hybrid_signature_activation_height(), None);

        // The same witness scheme is rejected once hybrid is mandatory.
        let hybrid_prior = PriorAuthority {
            hybrid_activation_height: Some(1),
            ..prior
        };
        assert!(validate_transition_against_prior(&certificate, &hybrid_prior).is_err());
    }

    #[test]
    fn files_round_trip_and_previous_set_accepts_supported_shapes() {
        let dir = tempdir().expect("tempdir");
        let keys: Vec<SigningKey> = (1..=4).map(key).collect();
        let set = ValidatorSet::new(vec![
            member("v1", &keys[0], 1),
            member("v2", &keys[1], 2),
            member("v3", &keys[2], 3),
        ]);
        let set_path = dir.path().join("set.json");
        write_json_file(&set_path, &set).expect("write set");
        assert_eq!(
            read_previous_set_file(&set_path)
                .expect("reads set")
                .validators
                .len(),
            3
        );

        let array_path = dir.path().join("array.json");
        write_json_file(&array_path, &set.validators).expect("write array");
        assert_eq!(
            read_previous_set_file(&array_path)
                .expect("reads array")
                .validators
                .len(),
            3
        );

        let prior = prior_authority(set, Some(1));
        let fourth = member("v4", &keys[3], 4);
        let snapshot = build_snapshot(&prior, RosterChange::Add(&fourth), 1, &"55".repeat(32))
            .expect("builds");
        let snapshot_path = dir.path().join("snapshot.json");
        write_json_file(&snapshot_path, &snapshot).expect("write snapshot");
        assert_eq!(
            read_previous_set_file(&snapshot_path)
                .expect("reads snapshot")
                .validators
                .len(),
            4
        );

        let (ed, pq) = seeds(1);
        let ed_path = dir.path().join("ed.key");
        let pq_path = dir.path().join("pq.key");
        fs::write(&ed_path, format!("{}\n", hex::encode(ed))).expect("write ed seed");
        fs::write(&pq_path, format!("{}\n", hex::encode(pq))).expect("write pq seed");
        assert_eq!(
            read_seed_file(&ed_path, "test seed").expect("reads seed"),
            ed
        );
        fs::write(&ed_path, "deadbeef").expect("write short seed");
        assert!(read_seed_file(&ed_path, "test seed").is_err());
    }

    #[test]
    fn build_validator_id_rules_and_hash_normalization_are_enforced() {
        let keys: Vec<SigningKey> = (1..=3).map(key).collect();
        let set = ValidatorSet::new(vec![member("v1", &keys[0], 1), member("v2", &keys[1], 2)]);
        let prior = prior_authority(set, Some(1));
        let mut bad_id = member("v1 ", &keys[2], 3);
        bad_id.id = "v1 ".into();
        let err = build_snapshot(&prior, RosterChange::Add(&bad_id), 1, &"66".repeat(32))
            .expect_err("whitespace id rejected");
        assert!(err.to_string().contains("whitespace"));

        let mut bad_eth = member("v3", &keys[2], 3);
        bad_eth.eth_address = "0x1234".into();
        let err = build_snapshot(&prior, RosterChange::Add(&bad_eth), 1, &"66".repeat(32))
            .expect_err("short eth address rejected");
        assert!(err.to_string().contains("EVM address"));

        assert_eq!(
            normalize_block_hash(&format!("0x{}", "AB".repeat(32))).expect("normalizes"),
            "ab".repeat(32)
        );
        assert!(normalize_block_hash("abcd").is_err());
        assert!(build_snapshot(
            &prior,
            RosterChange::Add(&member("v3", &keys[2], 3)),
            0,
            &"66".repeat(32)
        )
        .is_err());
    }

    #[tokio::test]
    async fn certificate_verification_matches_recorded_history_and_rejects_fork() {
        let keys: Vec<SigningKey> = (1..=6).map(key).collect();
        let bootstrap = vec![
            member("v1", &keys[0], 1),
            member("v2", &keys[1], 2),
            member("v3", &keys[2], 3),
            member("v4", &keys[3], 4),
        ];
        let spec: ChainSpec =
            serde_json::from_value(spec_fixture(&bootstrap, Some(1))).expect("spec parses");
        let mut five = bootstrap.clone();
        five.push(member("v5", &keys[4], 5));
        let transition = signed_history_transition(
            &spec,
            ValidatorSet::new(five),
            &[("v1", 1), ("v2", 2), ("v3", 3)],
        );

        let dir = tempdir().expect("tempdir");
        let spec_path = dir.path().join("spec.json");
        let history_path = dir.path().join("history.json");
        write_json_file(&spec_path, &spec_fixture(&bootstrap, Some(1))).expect("write spec");
        write_json_file(&history_path, &vec![transition.clone()]).expect("write history");
        let args = PriorAuthorityArgs {
            spec: spec_path,
            history: Some(history_path),
            node_url: None,
            previous_set: None,
            bootstrap: false,
        };

        let prior = resolve_prior_authority_for_certificate(&args, &transition)
            .await
            .expect("recorded transition satisfies verifier");
        assert_eq!(prior.set.validators.len(), 4);
        assert_eq!(prior.last_transition_height, None);
        assert!(prior.source.contains("matched recorded transition"));

        let mut fork = transition.clone();
        fork.previous_block_hash = "33".repeat(32);
        let err = resolve_prior_authority_for_certificate(&args, &fork)
            .await
            .expect_err("fork at a recorded height is rejected");
        assert!(err.to_string().contains("different transition"));

        let full_prior = resolve_prior_authority(&args)
            .await
            .expect("history resolves to current set");
        assert_eq!(full_prior.set.validators.len(), 5);
        let sixth = member("v6", &keys[5], 6);
        let next = build_snapshot(&full_prior, RosterChange::Add(&sixth), 3, &"22".repeat(32))
            .expect("next snapshot builds");
        let witnesses = vec![
            witness_for(&next, "v1", 1),
            witness_for(&next, "v2", 2),
            witness_for(&next, "v3", 3),
            witness_for(&next, "v4", 4),
        ];
        let certificate =
            combine_certificate(&next, &full_prior, witnesses).expect("next transition certifies");
        let prior_next = resolve_prior_authority_for_certificate(&args, &certificate)
            .await
            .expect("next transition verifies against history");
        assert_eq!(prior_next.set.validators.len(), 5);
        assert_eq!(prior_next.last_transition_height, Some(2));
    }

    #[tokio::test]
    async fn submit_rejects_an_unsigned_snapshot_before_contacting_the_node() {
        let keys: Vec<SigningKey> = (1..=3).map(key).collect();
        let set = ValidatorSet::new(vec![member("v1", &keys[0], 1), member("v2", &keys[1], 2)]);
        let prior = prior_authority(set, Some(1));
        let snapshot = build_snapshot(
            &prior,
            RosterChange::Add(&member("v3", &keys[2], 3)),
            1,
            &"77".repeat(32),
        )
        .expect("snapshot builds");
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("unsigned.json");
        write_json_file(&path, &snapshot).expect("write snapshot");
        let err = run_submit(path, "http://127.0.0.1:1".into(), false)
            .await
            .expect_err("unsigned snapshot is rejected");
        assert!(err.to_string().contains("signature"));
    }
}
