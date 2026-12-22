// crates/cli/src/publish.rs
// `creg publish` — signs and submits a tarball to the registry pending pool.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use common::proto::registry_service_client::RegistryServiceClient;
use common::proto::SubmitRequest;
use common::{PackageId, PackageManifest, PublishRequest};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use rand::RngCore;
use sha3::{Digest, Keccak256};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PublisherAuthorizationConfig {
    chain_id: String,
    genesis_hash: String,
    staking_contract: String,
}

/// Resolve the consensus identity used by publisher authorization v4.
///
/// The three values are one configuration unit. Falling back to a legacy
/// signature when only part of that identity is present can produce a request
/// whose signatures are valid for a different network, so partial or malformed
/// configuration is always an error.
fn publisher_authorization_config(
    chain_id: &str,
    genesis_hash: &str,
    staking_contract: &str,
    cr07_marker_present: bool,
    allow_legacy: bool,
) -> Result<Option<PublisherAuthorizationConfig>> {
    let any_identity_value = [chain_id, genesis_hash, staking_contract]
        .iter()
        .any(|value| !value.is_empty());
    if !any_identity_value && !cr07_marker_present {
        if allow_legacy {
            return Ok(None);
        }
        bail!(
            "Refusing to create a legacy publisher signature by default. Configure \
             CREG_CHAIN_ID, CREG_GENESIS_HASH, and CREG_STAKING_ADDR for authorization v4, \
             or set CREG_ALLOW_LEGACY_PUBLISHER_PROOF=true only when intentionally targeting \
             a non-production pre-activation network"
        );
    }

    if chain_id.is_empty()
        || chain_id != chain_id.trim()
        || !common::is_canonical_single_line(chain_id)
    {
        bail!(
            "CR-07 publisher authorization requires a canonical, non-empty CREG_CHAIN_ID; \
             refusing to create a legacy signature"
        );
    }

    let normalized_genesis = genesis_hash
        .trim()
        .strip_prefix("0x")
        .unwrap_or(genesis_hash.trim())
        .to_ascii_lowercase();
    if normalized_genesis.len() != 64
        || !normalized_genesis
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        bail!(
            "CR-07 publisher authorization requires CREG_GENESIS_HASH to be exactly 32 bytes \
             of hexadecimal data; refusing to create a legacy signature"
        );
    }

    let normalized_staking = common::canonical_publisher_address(staking_contract);
    if staking_contract.is_empty()
        || staking_contract != staking_contract.trim()
        || !crate::faucet_client::is_valid_evm_address(staking_contract)
        || normalized_staking == "0x0000000000000000000000000000000000000000"
    {
        bail!(
            "CR-07 publisher authorization requires CREG_STAKING_ADDR to be a valid 20-byte \
             EVM address; refusing to create a legacy signature"
        );
    }

    Ok(Some(PublisherAuthorizationConfig {
        chain_id: chain_id.to_string(),
        genesis_hash: normalized_genesis,
        staking_contract: normalized_staking,
    }))
}

fn load_publisher_authorization_config() -> Result<Option<PublisherAuthorizationConfig>> {
    let identity_env_present = ["CREG_CHAIN_ID", "CREG_GENESIS_HASH", "CREG_STAKING_ADDR"]
        .iter()
        .any(|name| std::env::var_os(name).is_some());
    let chain_id_env = std::env::var("CREG_CHAIN_ID").ok();
    let genesis_hash_env = std::env::var("CREG_GENESIS_HASH").ok();
    let staking_contract_env = std::env::var("CREG_STAKING_ADDR").ok();
    let cr07_marker_present = identity_env_present
        || [
            "CREG_NAMESPACE_AUTHORITY_ACTIVATION_HEIGHT",
            "CREG_NAMESPACE_AUTHORITY_POLICIES",
            "CREG_NAMESPACE_AUTHORITY_CERTIFICATE_PATH",
            "CREG_NAMESPACE_AUTHORITY_PROOF_PATH",
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some());

    publisher_authorization_config(
        chain_id_env.as_deref().unwrap_or_default(),
        genesis_hash_env.as_deref().unwrap_or_default(),
        staking_contract_env.as_deref().unwrap_or_default(),
        cr07_marker_present,
        !env_truthy("CREG_PRODUCTION") && env_truthy("CREG_ALLOW_LEGACY_PUBLISHER_PROOF"),
    )
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Retired publisher ZK admission fields (ISSUE-011 / CR-02 / ADR-009).
///
/// The package circuit historically accepted caller-selected placeholders
/// (`score=85`, `sandbox_safe=true`). Publish never generates or submits a
/// Groth16 attestation; validators perform independent analysis.
fn retired_publisher_zk_attestation() -> (Vec<u8>, u32, bool) {
    (Vec::new(), 0, false)
}

fn whole_second_now() -> chrono::DateTime<Utc> {
    chrono::DateTime::from_timestamp(Utc::now().timestamp(), 0)
        .expect("current Unix time is representable")
}

fn load_json_from_env<T>(variable: &str, description: &str) -> Result<Option<T>>
where
    T: serde::de::DeserializeOwned,
{
    match std::env::var(variable) {
        Ok(path) if !path.trim().is_empty() => {
            let bytes = std::fs::read(&path)
                .with_context(|| format!("Cannot read {description} {path}"))?;
            serde_json::from_slice(&bytes)
                .with_context(|| format!("Invalid {description} {path}"))
                .map(Some)
        }
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("{variable} must contain a valid Unicode filesystem path")
        }
    }
}

fn load_namespace_authority_material() -> Result<(
    Option<common::NamespaceAuthorityProof>,
    Option<common::CertifiedNamespaceAuthority>,
)> {
    let certificate: Option<common::CertifiedNamespaceAuthority> = load_json_from_env(
        "CREG_NAMESPACE_AUTHORITY_CERTIFICATE_PATH",
        "authority certificate",
    )?;
    let standalone_proof: Option<common::NamespaceAuthorityProof> =
        load_json_from_env("CREG_NAMESPACE_AUTHORITY_PROOF_PATH", "authority proof")?;

    let proof = match (&certificate, standalone_proof) {
        (Some(certificate), Some(proof)) => {
            if proof.digest() != certificate.statement.authority_proof.digest() {
                bail!(
                    "CREG_NAMESPACE_AUTHORITY_PROOF_PATH does not match the proof embedded in \
                     CREG_NAMESPACE_AUTHORITY_CERTIFICATE_PATH"
                );
            }
            Some(proof)
        }
        (Some(certificate), None) => Some(certificate.statement.authority_proof.clone()),
        (None, proof) => proof,
    };

    Ok((proof, certificate))
}

/// Derive the Ethereum address controlled by a secp256k1 private key without
/// sending the key anywhere. Used to catch a `--publisher-address` / EVM-key
/// mismatch before the package is uploaded.
fn evm_address_from_private_key(private_key_hex: &str) -> Result<String> {
    use k256::ecdsa::SigningKey;

    let key_bytes = hex::decode(
        private_key_hex
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X"),
    )
    .context("CREG_PUBLISHER_EVM_KEY must be hex")?;
    let signing_key = SigningKey::from_slice(&key_bytes)
        .context("CREG_PUBLISHER_EVM_KEY is not a valid secp256k1 key")?;
    let public_key = signing_key.verifying_key().to_encoded_point(false);
    let digest = Keccak256::digest(&public_key.as_bytes()[1..]);
    Ok(format!("0x{}", hex::encode(&digest[12..])))
}

/// Pure check used by the early preflight and unit tests.
fn validate_publisher_evm_proof_inputs(
    publisher_address: &str,
    authorization_version: u16,
    private_key_hex: Option<&str>,
    external_signature: Option<&str>,
) -> Result<()> {
    if authorization_version != 4 {
        return Ok(());
    }
    let key = private_key_hex
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let signature = external_signature
        .map(str::trim)
        .filter(|value| !value.is_empty());

    match (key, signature) {
        (None, None) => bail!(
            "Publisher authorization v4 requires an EVM proof-of-possession. Set \
             CREG_PUBLISHER_EVM_KEY to the 32-byte hex private key of the staking EOA, or \
             CREG_PUBLISHER_EVM_SIGNATURE to a signature produced by that EOA. The address \
             must match --publisher-address / CREG_PUBLISHER_ADDRESS and hold at least the \
             minimum stake on the configured staking contract."
        ),
        (Some(key), _) => {
            let derived = evm_address_from_private_key(key)?;
            if !derived.eq_ignore_ascii_case(publisher_address) {
                bail!(
                    "CREG_PUBLISHER_EVM_KEY derives EVM address {derived}, but the publisher \
                     address is {publisher_address}. Use the private key of the same EOA passed \
                     as --publisher-address / CREG_PUBLISHER_ADDRESS; that is the address whose \
                     tCREG stake admission checks."
                );
            }
        }
        (None, Some(_)) => {
            // Signature was produced elsewhere (KMS/hardware wallet); the node
            // recovers the signer and compares it with publisher_address.
        }
    }
    Ok(())
}

fn preflight_publisher_evm_proof(
    publisher_address: &str,
    authorization_version: u16,
) -> Result<()> {
    let key = std::env::var("CREG_PUBLISHER_EVM_KEY").ok();
    let signature = std::env::var("CREG_PUBLISHER_EVM_SIGNATURE").ok();
    validate_publisher_evm_proof_inputs(
        publisher_address,
        authorization_version,
        key.as_deref(),
        signature.as_deref(),
    )
}

/// Ask the local Kubo daemon to publish a DHT provider record for the CID as
/// soon as the bytes are pinned, so validators can fetch them during admission.
/// Failure is reported clearly but is not fatal: Kubo's reprovider and a
/// manual `routing/provide` call can still announce it later.
async fn announce_ipfs_cid(ipfs_base: &str, cid: &str) {
    let url = format!(
        "{}/api/v0/routing/provide?arg={}",
        ipfs_base.trim_end_matches('/'),
        urlencoding::encode(cid)
    );
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            println!("  ⚠ Could not build IPFS announce client: {error}");
            return;
        }
    };
    match client.post(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            println!("  ✓ Provider record announced to the IPFS DHT");
            tracing::debug!(cid = %cid, "IPFS routing/provide succeeded");
        }
        Ok(resp) => {
            println!(
                "  ⚠ IPFS provider announce returned HTTP {}. The CID is pinned locally; announce it manually:\n    curl -s -X POST \"{}/api/v0/routing/provide?arg={}\"",
                resp.status(),
                ipfs_base.trim_end_matches('/'),
                urlencoding::encode(cid)
            );
            tracing::warn!(cid = %cid, status = %resp.status(), "IPFS routing/provide returned non-success");
        }
        Err(error) => {
            println!(
                "  ⚠ Could not announce IPFS provider record ({error}). The CID is pinned locally; announce it manually:\n    curl -s -X POST \"{}/api/v0/routing/provide?arg={}\"",
                ipfs_base.trim_end_matches('/'),
                urlencoding::encode(cid)
            );
            tracing::warn!(cid = %cid, %error, "IPFS routing/provide failed");
        }
    }
}

/// Resolve an explicitly configured RPC for the early publish stake preflight.
/// Unlike the staking commands, publishing has no historical default RPC, so
/// an unset environment must remain distinguishable (warn instead of silently
/// checking an unintended network).
fn publish_stake_rpc_url(explicit: Option<&str>) -> Option<String> {
    explicit
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("SEPOLIA_RPC_URL")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
        .or_else(|| {
            std::env::var("CREG_ETH_RPC")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
}

/// Fail fast on an unstaked or misconfigured publisher before any IPFS upload.
async fn early_publisher_stake_preflight(
    publisher_address: &str,
    authorization_version: u16,
    staking_contract: &str,
    rpc_url: Option<&str>,
) -> Result<()> {
    if authorization_version != 4 {
        return Ok(());
    }
    let Some(rpc) = publish_stake_rpc_url(rpc_url) else {
        println!(
            "  stake:    not checked early (set --rpc-url or SEPOLIA_RPC_URL to verify before IPFS upload); \
             node admission still enforces staking"
        );
        return Ok(());
    };
    let status = crate::stake::preflight_publisher_stake(publisher_address, staking_contract, &rpc)
        .await
        .with_context(|| {
            format!("Early on-chain publisher stake preflight failed for {publisher_address}")
        })?;
    println!(
        "  stake:    {} staked (contract minimum {}) on chain {}",
        crate::stake::format_creg_amount(status.staked),
        crate::stake::format_creg_amount(status.minimum),
        status.chain_id,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    tarball_path: &Path,
    manifest_path: Option<&Path>,
    privkey_hex: &str,
    extra_privkeys: &[String],
    publisher_address: &str,
    node_url: Option<&str>,
    grpc_url: Option<&str>,
    ipfs_url: Option<&str>,
    shield: bool,
    rpc_url: Option<&str>,
) -> Result<()> {
    let publisher_address = canonicalize_publisher_address(publisher_address)?;
    let publisher_authorization_config = load_publisher_authorization_config()?;
    let namespace_authority_material = load_namespace_authority_material()?;

    if shield && !common::shielded_publish_enabled() {
        bail!(
            "Shielded publish requires CREG_SHIELDED_PUBLISH_ENABLED=true on this machine and on \
             the node (experimental; SEC-304). See docs/PHASE3_KICKOFF.md."
        );
    }

    println!("  [1/5] Local preflight (tarball, manifest, publisher authorization)");

    // ── 1. Read, hash and validate the package before touching IPFS ───────────
    let tarball_bytes = std::fs::read(tarball_path)
        .with_context(|| format!("Cannot read tarball: {}", tarball_path.display()))?;

    let content_hash = common::sha256_hex(&tarball_bytes);
    println!("  tarball:  {}", tarball_path.display());
    println!("  sha256:   {}", content_hash);

    let pkg_id = detect_package_id(&tarball_bytes).context(
        "Package preflight failed: expected a .tgz/.tar.gz containing package.json, \
         pyproject.toml, or Cargo.toml",
    )?;
    println!("  package:  {}", pkg_id.canonical());

    let manifest: PackageManifest = match manifest_path {
        Some(p) => {
            let raw = std::fs::read_to_string(p)
                .with_context(|| format!("Cannot read manifest: {}", p.display()))?;
            serde_json::from_str(&raw)
                .with_context(|| format!("Invalid manifest JSON: {}", p.display()))?
        }
        None => PackageManifest::default(),
    };
    let manifest_hash_hex =
        common::sha256_hex(&serde_json::to_vec(&manifest).context("Failed to serialize manifest")?);

    let configured_authorization_version = if publisher_authorization_config.is_some() {
        4
    } else {
        0
    };
    preflight_publisher_evm_proof(&publisher_address, configured_authorization_version)?;
    let (primary_pubkey, signers) = load_publisher_signers(
        privkey_hex,
        extra_privkeys,
        configured_authorization_version,
    )?;
    let publisher_pubkeys: Vec<String> = signers.iter().map(|(key, _)| key.clone()).collect();
    let threshold = if publisher_pubkeys.len() >= 2 { 2 } else { 1 };
    // Optional PGP material is hashed into publisher authorization v4.
    let (pgp_signature, pgp_public_key) = sign_with_pgp_if_configured(&tarball_bytes)?;

    let (
        publisher_chain_id,
        publisher_genesis_hash,
        publisher_staking_contract,
        publisher_authorization_version,
    ) = match publisher_authorization_config {
        Some(config) => (
            config.chain_id,
            config.genesis_hash,
            config.staking_contract,
            4,
        ),
        None => (String::new(), String::new(), String::new(), 0),
    };
    let mut nonce_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let publisher_nonce = hex::encode(nonce_bytes);
    let submitted_at = whole_second_now();
    let publisher_expires_at = (submitted_at + chrono::Duration::hours(1)).timestamp() as u64;
    let ownership_claim = if publisher_authorization_version == 4 {
        common::authoritative_package_namespace(&pkg_id)
            .map_err(|error| anyhow::anyhow!(error))?
            .trim_end_matches('@')
            .to_string()
    } else {
        format!("{}:{}", pkg_id.ecosystem, pkg_id.name)
    };
    let source_hash = std::env::var("CREG_SOURCE_HASH").unwrap_or_else(|_| content_hash.clone());
    let (ownership_proof, namespace_authority_certificate) = namespace_authority_material;

    early_publisher_stake_preflight(
        &publisher_address,
        publisher_authorization_version,
        &publisher_staking_contract,
        rpc_url,
    )
    .await?;

    // ── 2. Save early to IPFS (add + pin + announce provider record) ──────────
    println!("  [2/5] Saving package to IPFS (add + pin + provide)");
    let ipfs_base = crate::config_file::effective_ipfs_url(ipfs_url);
    let pb = create_progress_bar(tarball_bytes.len() as u64, "Uploading to IPFS");
    let ipfs_cid = pin_to_ipfs_with_progress(&tarball_bytes, &ipfs_base, &pb).await?;
    best_effort_pin_add(&ipfs_base, &ipfs_cid).await;
    announce_ipfs_cid(&ipfs_base, &ipfs_cid).await;
    pb.finish_with_message("✓ Upload complete");
    println!("  IPFS CID: {}", ipfs_cid);

    // ── 2.5. Optional Encryption (Shielding) ─────────────────────────────────
    let mut final_ipfs_cid = ipfs_cid.clone();
    let mut key_bundle = None;

    if shield {
        println!("  Shielding package with AES-256-GCM...");
        let (encrypted_bytes, bundle) = encrypt_for_validators(&tarball_bytes)?;

        let pb_shield =
            create_progress_bar(encrypted_bytes.len() as u64, "Uploading encrypted shield");
        final_ipfs_cid =
            pin_to_ipfs_with_progress(&encrypted_bytes, &ipfs_base, &pb_shield).await?;
        best_effort_pin_add(&ipfs_base, &final_ipfs_cid).await;
        announce_ipfs_cid(&ipfs_base, &final_ipfs_cid).await;
        pb_shield.finish_with_message("✓ Shield upload complete");

        key_bundle = Some(bundle);
        println!("  Shielded CID: {}", final_ipfs_cid);
    }

    // ── 3. Sign with every publisher key (Ed25519, or hybrid under v4) ────────
    println!("  [3/5] Signing publisher authorization");
    let key_bundle_sha256 = key_bundle
        .as_ref()
        .map(|value| common::sha256_hex(value.as_bytes()))
        .unwrap_or_default();
    let pgp_signature_sha256 = pgp_signature
        .as_ref()
        .map(|value| common::sha256_hex(value.as_bytes()))
        .unwrap_or_default();
    let pgp_public_key_sha256 = pgp_public_key
        .as_ref()
        .map(|value| common::sha256_hex(value.as_bytes()))
        .unwrap_or_default();
    let authority_proof_digest = ownership_proof
        .as_ref()
        .map(common::NamespaceAuthorityProof::digest)
        .unwrap_or_default();
    let authority_certificate_digest = namespace_authority_certificate
        .as_ref()
        .map(common::CertifiedNamespaceAuthority::digest)
        .unwrap_or_default();
    let base_msg = if publisher_authorization_version == 4 {
        common::publish_signature_message_v4(
            &publisher_chain_id,
            &publisher_genesis_hash,
            &publisher_staking_contract,
            &pkg_id,
            &content_hash,
            &source_hash,
            &manifest_hash_hex,
            &final_ipfs_cid,
            shield,
            &key_bundle_sha256,
            &pgp_signature_sha256,
            &pgp_public_key_sha256,
            &primary_pubkey,
            &publisher_address,
            &ownership_claim,
            &publisher_nonce,
            submitted_at.timestamp(),
            publisher_expires_at,
            threshold,
            &publisher_pubkeys,
            &authority_proof_digest,
            &authority_certificate_digest,
        )
    } else {
        common::publish_signature_message(&pkg_id, &content_hash, &publisher_address)
    };
    let SignedKeyset {
        message: msg,
        signatures,
        publisher_pq_pubkeys,
        pq_signatures,
    } = sign_publisher_keyset(&base_msg, &signers);

    let request = PublishRequest {
        id: pkg_id.clone(),
        content_hash: content_hash.clone(),
        ipfs_cid: final_ipfs_cid.clone(),
        publisher_address: publisher_address.clone(),
        publisher_pubkey: primary_pubkey.clone(),
        signature: if publisher_authorization_version == 4 {
            String::new()
        } else {
            signatures[publisher_pubkeys
                .iter()
                .position(|key| key == &primary_pubkey)
                .expect("primary signer is present")]
            .clone()
        },
        manifest,
        submitted_at,
        shielded: shield,
        key_bundle,
        pgp_signature,
        pgp_public_key,
        publisher_pubkeys: publisher_pubkeys.clone(),
        signatures: signatures.clone(),
        threshold,
        publisher_nonce: publisher_nonce.clone(),
        publisher_expires_at,
        source_hash: source_hash.clone(),
        manifest_hash: manifest_hash_hex.clone(),
        ownership_claim: ownership_claim.clone(),
        publisher_chain_id: publisher_chain_id.clone(),
        publisher_genesis_hash: publisher_genesis_hash.clone(),
        publisher_staking_contract: publisher_staking_contract.clone(),
        publisher_authorization_version,
        ownership_proof,
        namespace_authority_certificate,
        publisher_evm_signature: std::env::var("CREG_PUBLISHER_EVM_KEY")
            .ok()
            .map(|key| sign_evm_personal_message(&key, &msg))
            .transpose()?
            .or_else(|| std::env::var("CREG_PUBLISHER_EVM_SIGNATURE").ok())
            .unwrap_or_default(),
        publisher_pq_pubkeys,
        pq_signatures,
    };

    // Compute the manifest digest for transport and future evidence binding.
    // CR-02 / ISSUE-011: publisher-generated ZK attestations are retired.
    let manifest_hash_hex = request.manifest_hash.clone();
    let (publisher_attestation_proof, claimed_static_analysis_score, claimed_sandbox_safe) =
        retired_publisher_zk_attestation();

    // ── 6. Submit via gRPC (Primary High-Speed Tunnel) ────────────────────────
    println!("  [4/5] Submitting to node (gRPC streaming + REST fallback)");
    let grpc_url = resolve_grpc_url(node_url, grpc_url);

    println!("  Submitting via gRPC to {} ...", grpc_url);

    if let Ok(mut client) = RegistryServiceClient::connect(grpc_url.clone()).await {
        let grpc_req = SubmitRequest {
            ecosystem: pkg_id.ecosystem.clone(),
            name: pkg_id.name.clone(),
            version: pkg_id.version.clone(),
            content_hash: content_hash.clone(),
            ipfs_cid: final_ipfs_cid,
            publisher_address: publisher_address.clone(),
            publisher_pubkey: request.publisher_pubkey.clone(),
            signature: request.signature.clone(),
            publisher_attestation_proof,
            claimed_static_analysis_score,
            claimed_sandbox_safe,
            publisher_pubkeys: publisher_pubkeys.clone(),
            signatures: signatures.clone(),
            threshold: if publisher_pubkeys.len() >= 2 { 2 } else { 1 },
            manifest_json: serde_json::to_string(&request.manifest)
                .context("Failed to serialize manifest for gRPC submission")?,
            manifest_hash: manifest_hash_hex,
            publisher_evm_signature: request.publisher_evm_signature.clone(),
            publisher_nonce: request.publisher_nonce.clone(),
            publisher_expires_at: request.publisher_expires_at,
            source_hash: request.source_hash.clone(),
            ownership_claim: request.ownership_claim.clone(),
            publisher_chain_id: request.publisher_chain_id.clone(),
            publisher_staking_contract: request.publisher_staking_contract.clone(),
            publisher_issued_at: request.submitted_at.timestamp(),
            publisher_authorization_version: request.publisher_authorization_version as u32,
            publisher_genesis_hash: request.publisher_genesis_hash.clone(),
            ownership_proof_json: request
                .ownership_proof
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?
                .unwrap_or_default(),
            namespace_authority_certificate_json: request
                .namespace_authority_certificate
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?
                .unwrap_or_default(),
            shielded: request.shielded,
            key_bundle: request.key_bundle.clone().unwrap_or_default(),
            pgp_signature: request.pgp_signature.clone().unwrap_or_default(),
            pgp_public_key: request.pgp_public_key.clone().unwrap_or_default(),
            publisher_pq_pubkeys: request.publisher_pq_pubkeys.clone(),
            pq_signatures: request.pq_signatures.clone(),
        };

        let mut chunks = vec![common::proto::PublishChunk {
            payload: Some(common::proto::publish_chunk::Payload::Metadata(
                grpc_req.clone(),
            )),
        }];
        for chunk in tarball_bytes.chunks(512 * 1024) {
            chunks.push(common::proto::PublishChunk {
                payload: Some(common::proto::publish_chunk::Payload::ChunkData(
                    chunk.to_vec(),
                )),
            });
        }

        match client
            .stream_publish_package(tokio_stream::iter(chunks))
            .await
        {
            Ok(resp) => {
                println!("\n  ✓ gRPC Stream: {}", resp.into_inner().message);
                println!(
                    "    Publisher ZK attestation is not submitted; validators analyze independently."
                );
                return Ok(());
            }
            Err(e) => {
                tracing::debug!("gRPC stream submission failed ({}): trying unary submit", e);
                match client.submit_package(grpc_req).await {
                    Ok(resp) => {
                        println!("\n  ✓ gRPC: {}", resp.into_inner().message);
                        println!(
                            "    Publisher ZK attestation is not submitted; validators analyze independently."
                        );
                        return Ok(());
                    }
                    Err(e) => {
                        tracing::warn!("gRPC submission failed ({}): falling back to REST", e);
                    }
                }
            }
        }
    }

    // ── 7. Fallback to REST (Legacy) ──────────────────────────────────────────
    println!("  [5/5] Submitting to node (REST)");
    let url = publisher_packages_url(node_url).to_string();

    let pb_submit = ProgressBar::with_draw_target(Some(0), ProgressDrawTarget::stderr());
    pb_submit.set_style(
        ProgressStyle::default_spinner()
            .template("{spinner:.green} {msg}")
            .context("Invalid spinner template")?,
    );
    pb_submit.set_message(format!("Submitting to {}", url));

    let request_clone = request.clone();
    let url_clone = url.clone();
    let resp =
        crate::retry::with_retry("submit package", 3, Duration::from_millis(500), move || {
            let req = request_clone.clone();
            let u = url_clone.clone();
            async move {
                reqwest::Client::new()
                    .post(&u)
                    .json(&req)
                    .send()
                    .await
                    .context("Failed to reach registry node")
            }
        })
        .await?;

    pb_submit.finish_and_clear();

    if resp.status().is_success() {
        println!("\n  ✓ Package submitted to pending pool.");
        println!("    It will receive named, independently signed evidence.");
        println!(
            "    No result is an absolute safety guarantee. Use `creg status {}` to check.",
            pkg_id.canonical()
        );
    } else {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        // Provide user-friendly error messages
        let error_msg = match status.as_u16() {
            403 => concat!(
                "Publisher not authorized by admission. This normally means the EVM address ",
                "has no active stake on the configured staking contract, or the proof-of-possession ",
                "did not recover to that address. Approve and stake at least the minimum tCREG first:\n",
                "  creg stake 1 --role publisher --staking-addr <contracts.staking> ",
                "--token-addr <contracts.creg_token> --rpc-url <sepolia-rpc-url> --key-file <EOA_KEY>\n",
                "Use the exact addresses from the signed chain spec, then retry with the same EOA's ",
                "EVM key in CREG_PUBLISHER_EVM_KEY and --publisher-address."
            ).to_string(),
            409 => "Package already exists. Use a different version.".to_string(),
            400 => format!("Invalid request: {}", body),
            401 => "Unauthorized: publisher signature or EVM proof-of-possession did not verify. Check --key-file, CREG_PUBLISHER_EVM_KEY/SIGNATURE, and --publisher-address.".to_string(),
            429 => "Rate limited. Please wait before submitting again.".to_string(),
            500..=599 => "Server error. Please try again later.".to_string(),
            _ => format!("HTTP {}: {}", status, body),
        };

        bail!("✗ Submission failed: {}", error_msg);
    }

    Ok(())
}

/// Sign the same EIP-191 personal-message payload that node admission
/// recovers. The key is read from an environment variable so it never enters
/// the JSON request or process arguments. Production operators should prefer
/// a KMS-backed signer and set `CREG_PUBLISHER_EVM_SIGNATURE` instead.
fn sign_evm_personal_message(private_key_hex: &str, message: &str) -> Result<String> {
    use k256::ecdsa::SigningKey;

    let key_bytes = hex::decode(private_key_hex.trim().trim_start_matches("0x"))
        .context("CREG_PUBLISHER_EVM_KEY must be hex")?;
    let signing_key = SigningKey::from_slice(&key_bytes)
        .context("CREG_PUBLISHER_EVM_KEY is not a valid secp256k1 key")?;
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut payload = prefix.into_bytes();
    payload.extend_from_slice(message.as_bytes());
    let digest = Keccak256::digest(payload);
    let (signature, recovery_id) = signing_key
        .sign_prehash_recoverable(&digest)
        .context("failed to sign publisher EVM proof")?;
    let mut encoded = [0u8; 65];
    encoded[..64].copy_from_slice(&signature.to_bytes());
    encoded[64] = recovery_id.to_byte() + 27;
    Ok(hex::encode(encoded))
}

/// Create a styled progress bar for file uploads
fn create_progress_bar(total_bytes: u64, msg: &str) -> ProgressBar {
    let pb = ProgressBar::new(total_bytes);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} {msg} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta})")
            .expect("Valid progress bar template")
            .progress_chars("#>-"),
    );
    pb.set_message(msg.to_string());
    pb
}

/// Upload tarball bytes to IPFS with progress indication and return the CID.
async fn pin_to_ipfs_with_progress(
    bytes: &[u8],
    ipfs_base: &str,
    pb: &ProgressBar,
) -> Result<String> {
    let add_url = format!("{}/api/v0/add?pin=true", ipfs_base.trim_end_matches('/'));

    // We do not simulate progress here anymore. Instead, we let reqwest handle the actual network transfer.
    pb.set_style(
        indicatif::ProgressStyle::default_spinner()
            .template("{spinner:.green} {msg} {bytes}/{total_bytes}")
            .expect("Valid progress bar template"),
    );

    let bytes_owned = bytes.to_vec();
    let add_url_owned = add_url.clone();
    let ipfs_base_owned = ipfs_base.to_string();
    let local = crate::retry::with_retry("IPFS upload", 3, Duration::from_millis(500), move || {
        use reqwest::multipart as mp;
        let form = mp::Form::new().part(
            "file",
            mp::Part::bytes(bytes_owned.clone()).file_name("package.tgz"),
        );
        let url = add_url_owned.clone();
        async move {
            reqwest::Client::new()
                .post(&url)
                .multipart(form)
                .send()
                .await
                .map_err(|e| anyhow::anyhow!("IPFS daemon not reachable: {}", e))
        }
    })
    .await;

    pb.set_position(bytes.len() as u64);

    match local {
        Ok(resp) if resp.status().is_success() => {
            #[derive(serde::Deserialize)]
            struct IpfsResponse {
                #[serde(rename = "Hash")]
                hash: String,
            }
            let r: IpfsResponse = resp.json().await?;
            Ok(r.hash)
        }
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("IPFS upload failed (HTTP {}): {}", status, body)
        }
        Err(e) => {
            bail!(
                "IPFS daemon not reachable at {} after 3 attempts. \
                 Please start 'ipfs daemon'. Error: {}",
                ipfs_base_owned,
                e
            )
        }
    }
}

/// Best-effort pin so fleet gateways retain the CID for admission fetches.
async fn best_effort_pin_add(ipfs_base: &str, cid: &str) {
    let pin_url = format!(
        "{}/api/v0/pin/add?arg={}",
        ipfs_base.trim_end_matches('/'),
        urlencoding::encode(cid)
    );
    match reqwest::Client::new().post(&pin_url).send().await {
        Ok(resp) if resp.status().is_success() => {
            tracing::debug!(cid = %cid, "IPFS pin/add succeeded");
        }
        Ok(resp) => {
            tracing::warn!(
                cid = %cid,
                status = %resp.status(),
                "IPFS pin/add returned non-success (continuing)"
            );
        }
        Err(error) => {
            tracing::warn!(cid = %cid, %error, "IPFS pin/add failed (continuing)");
        }
    }
}

/// Upload tarball bytes to IPFS and return the CID (legacy, without progress).
#[allow(dead_code)]
async fn pin_to_ipfs(bytes: &[u8], ipfs_url: Option<&str>) -> Result<String> {
    let ipfs_base = crate::config_file::effective_ipfs_url(ipfs_url);
    let cid = pin_to_ipfs_with_progress(bytes, &ipfs_base, &ProgressBar::hidden()).await?;
    best_effort_pin_add(&ipfs_base, &cid).await;
    Ok(cid)
}

/// Infer PackageId from package.json, pyproject.toml, or Cargo.toml in a
/// gzip-compressed source archive.
fn detect_package_id(tarball_bytes: &[u8]) -> Result<PackageId> {
    use std::io::Read;
    let gz = flate2::read::GzDecoder::new(tarball_bytes);
    let mut archive = tar::Archive::new(gz);
    let mut cargo_candidate = None;

    for entry in archive.entries()? {
        let mut entry: tar::Entry<'_, flate2::read::GzDecoder<&[u8]>> = entry?;
        let path = entry.path()?.to_string_lossy().to_string();
        let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path.as_str());

        if file_name == "package.json" {
            let mut content = String::new();
            entry.read_to_string(&mut content)?;
            #[derive(serde::Deserialize)]
            struct PkgJson {
                name: String,
                version: String,
            }
            let p: PkgJson = serde_json::from_str(&content)?;
            return Ok(PackageId::new("npm", p.name, p.version));
        }

        if file_name == "pyproject.toml" {
            let mut content = String::new();
            entry.read_to_string(&mut content)?;
            return package_id_from_pyproject(&content);
        }

        if file_name == "Cargo.toml" {
            let mut content = String::new();
            entry.read_to_string(&mut content)?;
            // Very simple parse — a full implementation uses toml crate.
            let name = extract_toml_field(&content, "name").unwrap_or("unknown");
            let version = extract_toml_field(&content, "version").unwrap_or("0.0.0");
            if cargo_candidate.is_none() {
                cargo_candidate = Some(PackageId::new("cargo", name, version));
            }
        }
    }

    cargo_candidate.context(
        "Could not detect package identity from package.json, pyproject.toml, or Cargo.toml",
    )
}

fn package_id_from_pyproject(content: &str) -> Result<PackageId> {
    let document: toml::Value =
        toml::from_str(content).context("Invalid pyproject.toml package metadata")?;
    let project = document.get("project");
    let poetry = document.get("tool").and_then(|tool| tool.get("poetry"));

    let name = project
        .and_then(|section| section.get("name"))
        .and_then(toml::Value::as_str)
        .or_else(|| {
            poetry
                .and_then(|section| section.get("name"))
                .and_then(toml::Value::as_str)
        })
        .context("pyproject.toml must declare project.name or tool.poetry.name")?;
    let version = project
        .and_then(|section| section.get("version"))
        .and_then(toml::Value::as_str)
        .or_else(|| {
            poetry
                .and_then(|section| section.get("version"))
                .and_then(toml::Value::as_str)
        })
        .context("pyproject.toml must declare a static project.version or tool.poetry.version")?;
    if !common::is_canonical_single_line(version) {
        bail!("pyproject.toml package version must be a non-empty single-line string");
    }

    Ok(PackageId::new(
        "pypi",
        canonical_pypi_package_name(name)?,
        version,
    ))
}

fn canonical_pypi_package_name(name: &str) -> Result<String> {
    if name.is_empty() || name != name.trim() {
        bail!("PyPI project name must be non-empty and must not contain surrounding whitespace");
    }

    let mut canonical = String::with_capacity(name.len());
    let mut previous_was_separator = false;
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() {
            canonical.push((byte as char).to_ascii_lowercase());
            previous_was_separator = false;
        } else if matches!(byte, b'-' | b'_' | b'.') {
            if !previous_was_separator {
                canonical.push('-');
                previous_was_separator = true;
            }
        } else {
            bail!("PyPI project name contains a character outside [A-Za-z0-9._-]");
        }
    }
    if canonical.is_empty() || canonical.starts_with('-') || canonical.ends_with('-') {
        bail!("PyPI project name must begin and end with an ASCII letter or digit");
    }
    Ok(canonical)
}

fn extract_toml_field<'a>(content: &'a str, field: &str) -> Option<&'a str> {
    let prefix = format!("{} = \"", field);
    let line = content.lines().find(|l| l.starts_with(&prefix))?;
    let start = prefix.len();
    let end = line[start..].find('"')? + start;
    Some(&line[start..end])
}

/// First fingerprint from `gpg --list-secret-keys --with-colons`.
fn first_secret_key_fingerprint() -> Option<String> {
    let output = std::process::Command::new("gpg")
        .args(["--batch", "--with-colons", "--list-secret-keys"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find(|line| line.starts_with("fpr:"))
        .and_then(|line| line.split(':').nth(9))
        .map(str::to_string)
}

/// Sign the tarball with PGP if configured.
///
/// Three modes (checked in order):
///  1. `CREG_PGP_PRIVATE_KEY_PATH` — armored secret key file; imports into the
///     default keyring and signs with `gpg --detach-sign`. Use
///     `CREG_PGP_PASSPHRASE` for passphrase-protected keys, or
///     `CREG_PGP_KEY_FINGERPRINT` when multiple secret keys are present.
///  2. `CREG_PGP_SIG` / `CREG_PGP_KEY` — pre-computed armored sig + pubkey
///     passed through directly (backwards compat).
///  3. Nothing set — returns `(None, None)` silently.
fn sign_with_pgp_if_configured(tarball: &[u8]) -> Result<(Option<String>, Option<String>)> {
    // Mode 2 backwards compat
    if let (Some(sig), Some(key)) = (
        std::env::var("CREG_PGP_SIG").ok(),
        std::env::var("CREG_PGP_KEY").ok(),
    ) {
        return Ok((Some(sig), Some(key)));
    }

    let key_path = match std::env::var("CREG_PGP_PRIVATE_KEY_PATH").ok() {
        Some(p) => std::path::PathBuf::from(p),
        None => return Ok((None, None)),
    };

    // Import into the user's default keyring (idempotent). Avoids obsolete
    // --secret-keyring, which modern GnuPG ignores in batch mode.
    let import = std::process::Command::new("gpg")
        .args([
            "--batch",
            "--yes",
            "--import",
            key_path.to_str().unwrap_or(""),
        ])
        .output()
        .context("Failed to invoke gpg --import — ensure GnuPG is installed")?;
    if !import.status.success() {
        let stderr = String::from_utf8_lossy(&import.stderr);
        anyhow::bail!(
            "gpg --import failed ({}). Check CREG_PGP_PRIVATE_KEY_PATH.\n{}",
            import.status,
            stderr.trim()
        );
    }

    let fingerprint = std::env::var("CREG_PGP_KEY_FINGERPRINT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(first_secret_key_fingerprint)
        .context(
            "Could not determine PGP fingerprint. Set CREG_PGP_KEY_FINGERPRINT or import the key with gpg.",
        )?;

    // Write tarball to a temp file so gpg can sign it.
    let tmp_dir = std::env::temp_dir();
    let tarball_tmp = tmp_dir.join("creg_publish_gpg.tgz");
    std::fs::write(&tarball_tmp, tarball)
        .context("Failed to write temp tarball for GPG signing")?;

    let sig_tmp = tmp_dir.join("creg_publish_gpg.sig");

    let mut sign_cmd = std::process::Command::new("gpg");
    sign_cmd.args([
        "--batch",
        "--yes",
        "--no-tty",
        "--local-user",
        &fingerprint,
        "--detach-sign",
        "--armor",
        "--output",
        sig_tmp.to_str().unwrap_or(""),
        tarball_tmp.to_str().unwrap_or(""),
    ]);
    if let Ok(passphrase) = std::env::var("CREG_PGP_PASSPHRASE") {
        sign_cmd.args(["--pinentry-mode", "loopback", "--passphrase", &passphrase]);
    }

    let status = sign_cmd
        .status()
        .context("Failed to invoke gpg — ensure GnuPG is installed")?;

    if !status.success() {
        anyhow::bail!(
            "gpg sign failed ({}). For passphrase-protected keys set CREG_PGP_PASSPHRASE, \
             or unset CREG_PGP_PRIVATE_KEY_PATH to publish without PGP.",
            status
        );
    }

    let sig_armored = std::fs::read_to_string(&sig_tmp)
        .context("Failed to read GPG detached signature output")?;

    // Export the corresponding public key in armored form.
    let pubkey_output = std::process::Command::new("gpg")
        .args(["--batch", "--no-tty", "--export", "--armor", &fingerprint])
        .output()
        .context("Failed to export GPG public key")?;

    let pub_armored = String::from_utf8_lossy(&pubkey_output.stdout).to_string();

    // Cleanup temp files
    let _ = std::fs::remove_file(&tarball_tmp);
    let _ = std::fs::remove_file(&sig_tmp);

    println!("  PGP: signed with key at {}", key_path.display());
    Ok((Some(sig_armored), Some(pub_armored)))
}

/// Encrypt the tarball for the validator set using AES-GCM-256 and ECIES.
fn encrypt_for_validators(data: &[u8]) -> Result<(Vec<u8>, String)> {
    let validator_pubkey = match std::env::var("CREG_VALIDATOR_PUBKEY_X25519") {
        Ok(pubkey_hex) => {
            let bytes: [u8; 32] = hex::decode(pubkey_hex.trim())
                .context("Invalid CREG_VALIDATOR_PUBKEY_X25519 hex")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("X25519 pubkey must be 32 bytes"))?;
            Some(bytes)
        }
        Err(_) => {
            eprintln!(
                "  ⚠ CREG_VALIDATOR_PUBKEY_X25519 not set — key bundle is plaintext (dev mode only)"
            );
            None
        }
    };
    common::encrypt_shielded_package(data, validator_pubkey.as_ref())
}

// ────────────────────────────────────────────────────────────────────────────
// Offline signing (I3 improvement)
// ────────────────────────────────────────────────────────────────────────────

/// The publisher keyset in canonical order, as `(Ed25519 public key hex,
/// key)`, and the primary signer's Ed25519 key. Each key is a 32-byte
/// Ed25519 seed (hex) or, under publisher authorization v4, a v2 hybrid key
/// file from `creg keygen --scheme hybrid` (ADR-017 §10.11). A hybrid key is
/// identified by its Ed25519 half.
fn load_publisher_signers(
    primary_key: &str,
    extra_keys: &[String],
    authorization_version: u16,
) -> Result<(String, Vec<(String, common::crypto::SigningKey)>)> {
    let parse = |text: &str, label: &str| -> Result<(String, common::crypto::SigningKey)> {
        let key = common::keyfile::signing_key_from_secret_text(text)
            .map_err(|error| anyhow::anyhow!("Invalid {label}: {error}"))?;
        if key.scheme() != common::crypto::SignatureScheme::Ed25519 && authorization_version != 4 {
            bail!(
                "A hybrid {label} needs publisher authorization v4 (CR-07): set CREG_CHAIN_ID, \
                 CREG_GENESIS_HASH and CREG_STAKING_ADDR"
            );
        }
        Ok((
            common::validator_signature::validator_ed25519_pubkey_hex(&key),
            key,
        ))
    };
    let (primary, key) = parse(primary_key, "publisher key")?;
    let mut signers = vec![(primary.clone(), key)];
    for extra in extra_keys {
        signers.push(parse(extra, "extra publisher key")?);
    }
    signers.sort_by(|left, right| left.0.cmp(&right.0));
    signers.dedup_by(|left, right| left.0 == right.0);
    Ok((primary, signers))
}

/// The signed message and the aligned signature fields of a keyset.
struct SignedKeyset {
    message: String,
    signatures: Vec<String>,
    publisher_pq_pubkeys: Vec<String>,
    pq_signatures: Vec<String>,
}

/// Sign `base` with every signer. Hybrid signers name their ML-DSA-44 key,
/// and the message binds every named key, so all signers and the EVM
/// signature cover them (ADR-017 §10.11). With no hybrid signer the message
/// and fields are exactly as before.
fn sign_publisher_keyset(
    base: &str,
    signers: &[(String, common::crypto::SigningKey)],
) -> SignedKeyset {
    let pq_pubkeys: Vec<String> = signers
        .iter()
        .map(|(_, key)| {
            common::validator_signature::validator_mldsa44_pubkey_hex(key).unwrap_or_default()
        })
        .collect();
    let any_hybrid = pq_pubkeys.iter().any(|key| !key.is_empty());
    let message = common::publisher_signature::bind_pq_keys(
        base,
        signers
            .iter()
            .zip(&pq_pubkeys)
            .filter(|(_, pq)| !pq.is_empty())
            .map(|((ed, _), pq)| (ed.as_str(), pq.as_str())),
    );
    let (signatures, pq_signatures): (Vec<String>, Vec<String>) = signers
        .iter()
        .map(|(_, key)| {
            let (ed25519, mldsa44) =
                common::publisher_signature::sign_publisher_message(key, &message);
            (ed25519, mldsa44.unwrap_or_default())
        })
        .unzip();
    SignedKeyset {
        message,
        signatures,
        publisher_pq_pubkeys: if any_hybrid { pq_pubkeys } else { Vec::new() },
        pq_signatures: if any_hybrid {
            pq_signatures
        } else {
            Vec::new()
        },
    }
}

/// Produce a signed publish request and write it to a JSON file on disk
/// instead of submitting it to the node.  The file can later be submitted
/// from a network-connected machine with `creg submit-signed <file>`.
#[allow(clippy::too_many_arguments)]
pub async fn sign_offline(
    tarball_path: &Path,
    manifest_path: Option<&Path>,
    privkey_hex: &str,
    extra_privkeys: &[String],
    publisher_address: &str,
    shield: bool,
    ipfs_url: Option<&str>,
    output_path: &Path,
    rpc_url: Option<&str>,
) -> Result<()> {
    let publisher_address = canonicalize_publisher_address(publisher_address)?;
    let publisher_authorization_config = load_publisher_authorization_config()?;
    let namespace_authority_material = load_namespace_authority_material()?;

    // 1. Local preflight before any IPFS upload
    let tarball_bytes = std::fs::read(tarball_path)
        .with_context(|| format!("Cannot read tarball: {}", tarball_path.display()))?;
    let content_hash = common::sha256_hex(&tarball_bytes);

    let pkg_id = detect_package_id(&tarball_bytes).context(
        "Package preflight failed: expected a .tgz/.tar.gz containing package.json, \
         pyproject.toml, or Cargo.toml",
    )?;

    let manifest: PackageManifest = match manifest_path {
        Some(p) => {
            let raw = std::fs::read_to_string(p)
                .with_context(|| format!("Cannot read manifest: {}", p.display()))?;
            serde_json::from_str(&raw)
                .with_context(|| format!("Invalid manifest JSON: {}", p.display()))?
        }
        None => PackageManifest::default(),
    };
    let manifest_hash =
        common::sha256_hex(&serde_json::to_vec(&manifest).context("Failed to serialize manifest")?);

    let configured_authorization_version = if publisher_authorization_config.is_some() {
        4
    } else {
        0
    };
    preflight_publisher_evm_proof(&publisher_address, configured_authorization_version)?;
    let (primary_pubkey, signers) = load_publisher_signers(
        privkey_hex,
        extra_privkeys,
        configured_authorization_version,
    )?;
    let publisher_pubkeys: Vec<String> = signers.iter().map(|(key, _)| key.clone()).collect();
    let threshold = if publisher_pubkeys.len() >= 2 { 2 } else { 1 };
    let (pgp_signature, pgp_public_key) = sign_with_pgp_if_configured(&tarball_bytes)?;

    let (chain_id, genesis_hash, staking_contract, authorization_version) =
        match publisher_authorization_config {
            Some(config) => (
                config.chain_id,
                config.genesis_hash,
                config.staking_contract,
                configured_authorization_version,
            ),
            None => (String::new(), String::new(), String::new(), 0),
        };
    let mut nonce_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = hex::encode(nonce_bytes);
    let submitted_at = whole_second_now();
    let expires_at = (submitted_at + chrono::Duration::hours(1)).timestamp() as u64;
    let ownership_claim = if authorization_version == 4 {
        common::authoritative_package_namespace(&pkg_id)
            .map_err(|error| anyhow::anyhow!(error))?
            .trim_end_matches('@')
            .to_string()
    } else {
        format!("{}:{}", pkg_id.ecosystem, pkg_id.name)
    };
    let source_hash = std::env::var("CREG_SOURCE_HASH").unwrap_or_else(|_| content_hash.clone());
    let (ownership_proof, namespace_authority_certificate) = namespace_authority_material;

    early_publisher_stake_preflight(
        &publisher_address,
        authorization_version,
        &staking_contract,
        rpc_url,
    )
    .await?;

    // 2. Pin to IPFS (IPFS must still be available)
    let ipfs_cid = pin_to_ipfs(&tarball_bytes, ipfs_url).await?;
    announce_ipfs_cid(&crate::config_file::effective_ipfs_url(ipfs_url), &ipfs_cid).await;
    let mut final_ipfs_cid = ipfs_cid.clone();
    let mut key_bundle = None;

    if shield {
        let (encrypted_bytes, bundle) = encrypt_for_validators(&tarball_bytes)?;
        final_ipfs_cid = pin_to_ipfs(&encrypted_bytes, ipfs_url).await?;
        announce_ipfs_cid(
            &crate::config_file::effective_ipfs_url(ipfs_url),
            &final_ipfs_cid,
        )
        .await;
        key_bundle = Some(bundle);
    }

    // 3. Sign with every publisher key (Ed25519, or hybrid under v4)
    let key_bundle_sha256 = key_bundle
        .as_ref()
        .map(|value| common::sha256_hex(value.as_bytes()))
        .unwrap_or_default();
    let pgp_signature_sha256 = pgp_signature
        .as_ref()
        .map(|value| common::sha256_hex(value.as_bytes()))
        .unwrap_or_default();
    let pgp_public_key_sha256 = pgp_public_key
        .as_ref()
        .map(|value| common::sha256_hex(value.as_bytes()))
        .unwrap_or_default();
    let authority_proof_digest = ownership_proof
        .as_ref()
        .map(common::NamespaceAuthorityProof::digest)
        .unwrap_or_default();
    let authority_certificate_digest = namespace_authority_certificate
        .as_ref()
        .map(common::CertifiedNamespaceAuthority::digest)
        .unwrap_or_default();
    let base_msg = if authorization_version == 4 {
        common::publish_signature_message_v4(
            &chain_id,
            &genesis_hash,
            &staking_contract,
            &pkg_id,
            &content_hash,
            &source_hash,
            &manifest_hash,
            &final_ipfs_cid,
            shield,
            &key_bundle_sha256,
            &pgp_signature_sha256,
            &pgp_public_key_sha256,
            &primary_pubkey,
            &publisher_address,
            &ownership_claim,
            &nonce,
            submitted_at.timestamp(),
            expires_at,
            threshold,
            &publisher_pubkeys,
            &authority_proof_digest,
            &authority_certificate_digest,
        )
    } else {
        common::publish_signature_message(&pkg_id, &content_hash, &publisher_address)
    };
    let SignedKeyset {
        message: msg,
        signatures,
        publisher_pq_pubkeys,
        pq_signatures,
    } = sign_publisher_keyset(&base_msg, &signers);

    let request = PublishRequest {
        id: pkg_id.clone(),
        content_hash,
        ipfs_cid: final_ipfs_cid,
        publisher_address: publisher_address.clone(),
        publisher_pubkey: primary_pubkey.clone(),
        signature: if authorization_version == 4 {
            String::new()
        } else {
            signatures[publisher_pubkeys
                .iter()
                .position(|key| key == &primary_pubkey)
                .expect("primary signer is present")]
            .clone()
        },
        manifest,
        submitted_at,
        shielded: shield,
        key_bundle,
        pgp_signature,
        pgp_public_key,
        publisher_pubkeys: publisher_pubkeys.clone(),
        signatures: signatures.clone(),
        threshold,
        publisher_nonce: nonce,
        publisher_expires_at: expires_at,
        source_hash,
        manifest_hash,
        ownership_claim,
        publisher_chain_id: chain_id,
        publisher_genesis_hash: genesis_hash,
        publisher_staking_contract: staking_contract,
        publisher_authorization_version: authorization_version,
        ownership_proof,
        namespace_authority_certificate,
        publisher_evm_signature: std::env::var("CREG_PUBLISHER_EVM_KEY")
            .ok()
            .map(|key| sign_evm_personal_message(&key, &msg))
            .transpose()?
            .or_else(|| std::env::var("CREG_PUBLISHER_EVM_SIGNATURE").ok())
            .unwrap_or_default(),
        publisher_pq_pubkeys,
        pq_signatures,
    };

    // 6. Write to file
    let json =
        serde_json::to_string_pretty(&request).context("Failed to serialize publish request")?;
    std::fs::write(output_path, &json)
        .with_context(|| format!("Cannot write to {}", output_path.display()))?;

    println!(
        "  ✓ Signed publish request written to {}",
        output_path.display()
    );
    println!("    Package: {}", pkg_id.canonical());
    println!("    Address: {}", publisher_address);
    println!("    Pubkey:  {}", primary_pubkey);
    println!();
    println!("  Submit from a networked machine with:");
    println!("    creg submit-signed {}", output_path.display());

    Ok(())
}

/// Submit a previously signed publish request from a JSON file.
pub async fn submit_signed(signed_file: &Path, node_url: Option<&str>) -> Result<()> {
    let json = std::fs::read_to_string(signed_file)
        .with_context(|| format!("Cannot read signed file: {}", signed_file.display()))?;
    let mut request: PublishRequest =
        serde_json::from_str(&json).context("Invalid signed publish request JSON")?;

    request.publisher_address = canonicalize_publisher_address(&request.publisher_address)?;

    println!(
        "  Submitting offline-signed package: {}",
        request.id.canonical()
    );

    let url = publisher_packages_url(node_url).to_string();

    let request_clone2 = request.clone();
    let url_clone2 = url.clone();
    let resp = crate::retry::with_retry(
        "submit signed package",
        3,
        Duration::from_millis(500),
        move || {
            let req = request_clone2.clone();
            let u = url_clone2.clone();
            async move {
                reqwest::Client::new()
                    .post(&u)
                    .json(&req)
                    .send()
                    .await
                    .context("Failed to reach registry node")
            }
        },
    )
    .await?;

    if resp.status().is_success() {
        println!("  ✓ Package submitted to pending pool from offline signature.");
    } else {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("✗ Submission failed: HTTP {}: {}", status, body);
    }

    Ok(())
}

pub(crate) fn canonicalize_publisher_address(publisher_address: &str) -> Result<String> {
    if !crate::faucet_client::is_valid_evm_address(publisher_address) {
        bail!("Publisher EVM address must be a valid 0x-prefixed address")
    }
    Ok(common::canonical_publisher_address(publisher_address))
}

pub(crate) fn publisher_packages_url(node_url: Option<&str>) -> String {
    format!(
        "{}/v1/publisher/packages",
        crate::config_file::effective_node_url(node_url).trim_end_matches('/')
    )
}

fn resolve_grpc_url(node_url: Option<&str>, grpc_url: Option<&str>) -> String {
    if let Some(explicit) = grpc_url.map(str::trim).filter(|value| !value.is_empty()) {
        if explicit.contains("://") {
            return explicit.to_string();
        }
        return format!("http://{}", explicit);
    }

    let base = crate::config_file::effective_node_url(node_url);
    let host = base
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("localhost:8080")
        .split(':')
        .next()
        .unwrap_or("localhost");
    format!("http://{}:50051", host)
}

#[cfg(test)]
mod tests {
    use super::{
        detect_package_id, evm_address_from_private_key, load_publisher_signers,
        package_id_from_pyproject, publisher_authorization_config, publisher_packages_url,
        resolve_grpc_url, retired_publisher_zk_attestation, sign_publisher_keyset,
        validate_publisher_evm_proof_inputs,
    };

    fn test_evm_key_hex() -> String {
        hex::encode([
            0xacu8, 0x09, 0x74, 0xbe, 0xc3, 0x9a, 0x17, 0xe3, 0x6b, 0xa4, 0xa6, 0xb4, 0xd2, 0x38,
            0xff, 0x94, 0x4b, 0xac, 0xb4, 0x78, 0xcb, 0xed, 0x5e, 0xfc, 0xae, 0x78, 0x4d, 0x7b,
            0xf4, 0xf2, 0xff, 0x80,
        ])
    }

    #[test]
    fn evm_address_derivation_matches_known_secp256k1_key() {
        assert_eq!(
            evm_address_from_private_key(&test_evm_key_hex()).unwrap(),
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
    }

    #[test]
    fn publisher_v4_preflight_requires_and_matches_evm_proof() {
        let key = test_evm_key_hex();
        let address = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";

        let missing = validate_publisher_evm_proof_inputs(address, 4, None, None)
            .expect_err("missing proof must fail before upload");
        assert!(missing.to_string().contains("EVM proof-of-possession"));

        assert!(validate_publisher_evm_proof_inputs(address, 4, Some(&key), None).is_ok());
        assert!(
            validate_publisher_evm_proof_inputs(address, 4, None, Some("external-sig")).is_ok()
        );
        assert!(validate_publisher_evm_proof_inputs(address, 0, None, None).is_ok());

        let mismatch = validate_publisher_evm_proof_inputs(
            "0x0000000000000000000000000000000000000001",
            4,
            Some(&key),
            None,
        )
        .expect_err("key/address mismatch must fail before upload");
        assert!(mismatch.to_string().contains("derives EVM address"));
    }

    /// ADR-017 §10.11: a v2 hybrid key file signs hybrid, binds its key id
    /// into the message and is identified by its Ed25519 half; an
    /// Ed25519-only keyset keeps the old message and fields.
    #[test]
    fn publisher_keysets_sign_hybrid_only_with_a_hybrid_key() {
        use common::publisher_signature::{
            verify_publisher_signature, PublisherSignature, PublisherSignaturePolicy,
        };
        let classical_seed = hex::encode([3u8; 32]);
        let hybrid = common::crypto::SigningKey::hybrid_from_seeds(&[4; 32], &[5; 32]);
        let hybrid_file = common::keyfile::KeyFileV2::from_signing_key(&hybrid)
            .expect("hybrid key file")
            .to_json()
            .expect("serialize key file");

        let (_, classical) = load_publisher_signers(&classical_seed, &[], 4).unwrap();
        let signed = sign_publisher_keyset("base", &classical);
        assert_eq!(signed.message, "base");
        assert!(signed.publisher_pq_pubkeys.is_empty() && signed.pq_signatures.is_empty());

        // A hybrid key file is refused outside publisher authorization v4.
        assert!(load_publisher_signers(&hybrid_file, &[], 0).is_err());
        let (primary, signers) =
            load_publisher_signers(&hybrid_file, std::slice::from_ref(&classical_seed), 4).unwrap();
        assert_eq!(
            primary,
            common::validator_signature::validator_ed25519_pubkey_hex(&hybrid)
        );
        let signed = sign_publisher_keyset("base", &signers);
        assert_ne!(signed.message, "base");
        assert_eq!(signed.publisher_pq_pubkeys.len(), 2);
        assert_eq!(signed.pq_signatures.len(), 2);
        for (index, (ed25519, _)) in signers.iter().enumerate() {
            let pq_pubkey =
                Some(signed.publisher_pq_pubkeys[index].as_str()).filter(|k| !k.is_empty());
            let pq_signature = Some(signed.pq_signatures[index].as_str()).filter(|s| !s.is_empty());
            assert_eq!(pq_pubkey.is_some(), ed25519 == &primary);
            let hybrid_signed = verify_publisher_signature(
                PublisherSignaturePolicy::Ed25519OrHybrid,
                &PublisherSignature {
                    ed25519_pubkey: ed25519,
                    ed25519_signature: &signed.signatures[index],
                    pq_pubkey,
                    pq_signature,
                },
                &signed.message,
                None,
            )
            .unwrap();
            assert_eq!(hybrid_signed, ed25519 == &primary);
        }
    }

    fn source_archive(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        {
            let encoder = flate2::write::GzEncoder::new(&mut bytes, flate2::Compression::default());
            let mut archive = tar::Builder::new(encoder);
            for (path, content) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                archive
                    .append_data(&mut header, path, content.as_bytes())
                    .expect("append source metadata");
            }
            archive.finish().expect("finish tar archive");
            archive
                .into_inner()
                .expect("recover gzip encoder")
                .finish()
                .expect("finish gzip stream");
        }
        bytes
    }

    #[test]
    fn publish_rest_fallback_uses_grouped_publisher_route() {
        assert_eq!(
            publisher_packages_url(Some("http://localhost:8080/")),
            "http://localhost:8080/v1/publisher/packages"
        );
    }

    #[test]
    fn grpc_url_prefers_explicit_value() {
        assert_eq!(
            resolve_grpc_url(Some("http://localhost:8080"), Some("grpc.internal:9000")),
            "http://grpc.internal:9000"
        );
    }

    #[test]
    fn grpc_url_derives_from_node_host_when_unset() {
        assert_eq!(
            resolve_grpc_url(Some("https://registry.example.com:8443"), None),
            "http://registry.example.com:50051"
        );
    }

    #[test]
    fn ipfs_pin_add_url_encodes_cid() {
        let base = "https://ipfs.testnet.cregnet.dev";
        let cid = "bafybeigdyrzt5sfp7udm7hx76q86x4nk";
        let url = format!("{}/api/v0/pin/add?arg={}", base, urlencoding::encode(cid));
        assert!(url.contains("pin/add?arg="));
        assert!(url.contains(cid));
    }

    #[test]
    fn pyproject_detection_uses_canonical_pypi_identity() {
        let package = package_id_from_pyproject(
            r#"
[project]
name = "Example_Package.Name"
version = "1.2.3"
"#,
        )
        .expect("valid PEP 621 metadata");

        assert_eq!(package.ecosystem, "pypi");
        assert_eq!(package.name, "example-package-name");
        assert_eq!(package.version, "1.2.3");
        assert_eq!(package.canonical(), "pypi:example-package-name@1.2.3");
    }

    #[test]
    fn pyproject_takes_precedence_over_bundled_cargo_manifest() {
        let archive = source_archive(&[
            (
                "example/native/Cargo.toml",
                "[package]\nname = \"native-helper\"\nversion = \"0.1.0\"\n",
            ),
            (
                "example/pyproject.toml",
                "[project]\nname = \"Python_Project\"\nversion = \"2.0.0\"\n",
            ),
        ]);

        let package = detect_package_id(&archive).expect("detect Python source distribution");
        assert_eq!(package.canonical(), "pypi:python-project@2.0.0");
    }

    #[test]
    fn publisher_v4_configuration_is_atomic_and_normalized() {
        let config = publisher_authorization_config(
            "creg-testnet-1",
            &format!("0x{}", "AB".repeat(32)),
            "0xABCDEFabcdefABCDEFabcdefABCDEFabcdefABCD",
            false,
            false,
        )
        .expect("complete v4 configuration")
        .expect("v4 enabled");

        assert_eq!(config.chain_id, "creg-testnet-1");
        assert_eq!(config.genesis_hash, "ab".repeat(32));
        assert_eq!(
            config.staking_contract,
            "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd"
        );
    }

    #[test]
    fn publisher_v4_configuration_rejects_partial_or_marker_only_setup() {
        assert!(publisher_authorization_config("creg-testnet-1", "", "", false, false).is_err());
        assert!(publisher_authorization_config("", "", "", true, false).is_err());
        assert!(publisher_authorization_config(
            "creg-testnet-1",
            &"aa".repeat(32),
            "",
            false,
            false
        )
        .is_err());
        assert!(publisher_authorization_config("", "", "", false, false).is_err());
        assert!(publisher_authorization_config("", "", "", false, true)
            .expect("legacy mode")
            .is_none());
    }

    #[test]
    fn publish_does_not_submit_placeholder_zk_admission_values() {
        let (proof, score, sandbox_safe) = retired_publisher_zk_attestation();
        assert!(proof.is_empty());
        assert_eq!(score, 0);
        assert!(!sandbox_safe);
        assert_ne!(score, 85);
    }
}
