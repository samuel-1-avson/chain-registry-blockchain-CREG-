//! Offline R9.1 identity and explicit local container management. No staking or registration.
use crate::{
    validator_onboarding::validate_node_id,
    validator_preflight::{verify_spec, CHAIN_ID, SPEC_GENESIS},
};
use anyhow::{ensure, Context, Result};
use common::{
    crypto::{SignatureScheme, SigningKey},
    keyfile::KeyFileV2,
    PqKeyBindingV1,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

mod runtime;
mod storage;
use storage::*;
#[cfg(test)]
mod tests;

const PROFILE: &str = "profile.enc";
const IDENTITY: &str = "identity.enc";

#[derive(clap::Args, Debug, Clone)]
pub struct Options {
    /// Local name under the profiles directory.
    #[arg(long)]
    profile: String,
    /// Defaults to ~/.creg/validators.
    #[arg(long)]
    profiles_dir: Option<PathBuf>,
    /// Owner-only passphrase file. Omit to use a hidden terminal prompt.
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub enum Command {
    /// Verify the signed R9.1 spec and create a fresh encrypted hybrid identity.
    Init {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        node_id: String,
        /// Existing, separate secp256k1 wallet file. Never copied into the profile.
        #[arg(long)]
        evm_key_file: PathBuf,
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        signature: PathBuf,
    },
    /// Recheck network, wallet, both signing keys and their binding.
    Verify(Options),
    /// Unlock and start a local non-voting R9.1 candidate on Linux.
    Start(Options),
    /// Verify the identity and report the local runtime role, if supported.
    Inspect(Options),
    /// Stop only the recorded container for this verified profile.
    Stop {
        #[command(flatten)]
        options: Options,
        /// Refuse to stop a different container if the last inspected ID has changed.
        #[arg(long)]
        expected_container: Option<String>,
    },
    /// Show public identity fingerprints after verification.
    Show(Options),
    /// Write a new public enrollment file for the incumbent operators.
    Export {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        out: PathBuf,
        /// Agreed roster stake, not proof of a deposit.
        #[arg(long)]
        stake: Option<std::num::NonZeroU64>,
        /// Explicit public IP and TCP port for the operator handoff.
        #[arg(long)]
        public_p2p_endpoint: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    schema_version: u8,
    profile_id: String,
    identity_file: PathBuf,
    evm_key_file: PathBuf,
    data_dir: PathBuf,
    enrollment: Enrollment,
}

// Keep the public allowlist separate from every host-specific field.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    schema_version: u8,
    chain_id: String,
    genesis_commitment: String,
    node_id: String,
    eth_address: String,
    ed25519_pubkey: String,
    pq_pubkey: String,
    pq_binding_signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    stake: Option<std::num::NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_p2p_endpoint: Option<std::net::SocketAddr>,
}

impl Enrollment {
    fn new(node_id: &str, signer: &SigningKey, eth_address: String) -> Result<Self> {
        let binding = PqKeyBindingV1::sign_with(node_id, CHAIN_ID, signer)?;
        let public = Self {
            schema_version: 1,
            chain_id: CHAIN_ID.into(),
            genesis_commitment: SPEC_GENESIS.into(),
            node_id: node_id.into(),
            eth_address,
            pq_binding_signature: binding.compact_signature(),
            ed25519_pubkey: binding.ed25519_pubkey,
            pq_pubkey: binding.pq_pubkey,
            stake: None,
            public_p2p_endpoint: None,
        };
        public.verify(signer)?;
        Ok(public)
    }

    fn verify(&self, signer: &SigningKey) -> Result<()> {
        ensure!(
            self.schema_version == 1
                && self.chain_id == CHAIN_ID
                && self.genesis_commitment == SPEC_GENESIS,
            "Profile does not match the pinned R9.1 network"
        );
        ensure!(
            validate_node_id(&self.node_id).is_ok()
                && self.stake.is_none()
                && self.public_p2p_endpoint.is_none(),
            "Invalid candidate identity"
        );
        let public = signer.public_key();
        ensure!(
            self.ed25519_pubkey == hex::encode(public.ed25519_bytes())
                && self.pq_pubkey
                    == hex::encode(public.mldsa44_bytes().context("Missing ML-DSA-44 key")?),
            "Candidate signing identity changed"
        );
        common::verify_pq_key_binding(
            &self.node_id,
            &self.ed25519_pubkey,
            &self.pq_pubkey,
            CHAIN_ID,
            &self.pq_binding_signature,
        )
        .map_err(|_| anyhow::anyhow!("Invalid candidate binding"))
    }
}

fn wallet_address(path: &Path, pass: &str) -> Result<String> {
    use alloy::signers::local::PrivateKeySigner;
    let secret = read_input(path)?;
    ensure!(secret.as_str() != pass, "Wallet and passphrase must differ");
    let raw = secret.strip_prefix("0x").unwrap_or(&secret);
    ensure!(
        raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid EVM wallet file"
    );
    let wallet = raw
        .parse::<PrivateKeySigner>()
        .map_err(|_| anyhow::anyhow!("Invalid EVM wallet file"))?;
    Ok(format!("{:#x}", wallet.address()))
}

pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !s.ends_with('.')
}

pub(crate) use runtime::{runtime_container_args, runtime_seccomp};

/// Shared runtime inputs without opening the profile envelope, wallet or signer.
pub(crate) fn host_inputs(
    profile: &str,
    profiles_dir: Option<&Path>,
) -> Result<(PathBuf, String, Zeroizing<String>)> {
    let (root, dir) = profile_directory(profile, profiles_dir)?;
    check_private(&root, true)?;
    check_private(&dir, true)?;
    check_private(&dir.join(PROFILE), false)?;
    let (image, env) = runtime::host_configuration(&dir)?;
    Ok((dir.join("data"), image, env))
}

pub(crate) fn verify_data_dir(path: &Path) -> Result<()> {
    check_private(path, true)?;
    runtime::verify_data_mount_path(path)
}

fn profile_directory(profile: &str, profiles_dir: Option<&Path>) -> Result<(PathBuf, PathBuf)> {
    ensure!(valid_name(profile), "Invalid profile name");
    let root = match profiles_dir {
        Some(path) => input_path(path)?,
        None => dirs::home_dir()
            .context("Missing home directory")?
            .join(".creg/validators"),
    };
    let dir = root.join(profile);
    validate_path(&dir)?;
    Ok((root, dir))
}

fn profile_id(dir: &Path) -> Result<&str> {
    dir.file_name()
        .and_then(|s| s.to_str())
        .context("Invalid profile name")
}

fn create(dir: &Path, node_id: &str, wallet: &Path, pass: &str) -> Result<Enrollment> {
    validate_node_id(node_id)?;
    ensure!(!dir.try_exists()?, "Candidate profile already exists");
    let address = wallet_address(wallet, pass)?;
    let signer = SigningKey::generate(SignatureScheme::HybridEd25519MlDsa44V1, &mut OsRng);
    let identity = KeyFileV2::from_signing_key(&signer)?;
    ensure!(
        identity.ed25519_seed().as_slice() != identity.mldsa44_seed().as_slice(),
        "Independent signing seeds required"
    );
    let profile = Profile {
        schema_version: 1,
        profile_id: profile_id(dir)?.to_owned(),
        identity_file: IDENTITY.into(),
        evm_key_file: wallet.to_owned(),
        data_dir: "data".into(),
        enrollment: Enrollment::new(node_id, &signer, address)?,
    };
    let root = dir.parent().context("Missing profiles directory")?;
    private_dir(root)?;
    // Publish both encrypted files and an empty data directory together.
    let mut builder = tempfile::Builder::new();
    builder.prefix(".creating-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let stage = builder.tempdir_in(root)?;
    check_private(stage.path(), true)?;
    private_dir(&stage.path().join("data"))?;
    write_encrypted(&stage.path().join(IDENTITY), &identity.to_json()?, pass)?;
    write_encrypted(
        &stage.path().join(PROFILE),
        &serde_json::to_string(&profile)?,
        pass,
    )?;
    fs::rename(stage.path(), dir).context("Cannot publish candidate profile")?;
    let _ = stage.keep();
    Ok(profile.enrollment)
}

fn unlock(dir: &Path, pass: &str) -> Result<Enrollment> {
    Ok(unlock_identity(dir, pass)?.0.enrollment)
}

fn unlock_identity(dir: &Path, pass: &str) -> Result<(Profile, KeyFileV2)> {
    check_private(dir, true)?;
    let text = read_encrypted(&dir.join(PROFILE), pass)?;
    let profile: Profile =
        serde_json::from_str(&text).map_err(|_| anyhow::anyhow!("Invalid candidate profile"))?;
    ensure!(
        profile.schema_version == 1
            && profile.profile_id == profile_id(dir)?
            && profile.identity_file == Path::new(IDENTITY)
            && profile.data_dir == Path::new("data")
            && profile.evm_key_file.is_absolute(),
        "Invalid candidate profile references"
    );
    check_private(&dir.join("data"), true)?;
    let secret = read_encrypted(&dir.join(IDENTITY), pass)?;
    let identity =
        KeyFileV2::parse_json(&secret).map_err(|_| anyhow::anyhow!("Invalid hybrid identity"))?;
    profile.enrollment.verify(&identity.to_signing_key())?;
    ensure!(
        wallet_address(&profile.evm_key_file, pass)? == profile.enrollment.eth_address,
        "Candidate EVM wallet changed"
    );
    Ok((profile, identity))
}

fn export(public: &Enrollment, out: &Path) -> Result<()> {
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(&mut tmp, public)?;
    writeln!(tmp)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(out)
        .map_err(|_| anyhow::anyhow!("Cannot create export without overwriting a file"))?;
    Ok(())
}

fn endpoint(raw: &str) -> Result<std::net::SocketAddr> {
    use std::net::{IpAddr, SocketAddr};
    let addr: SocketAddr = raw.parse().context("Expected a public IP and port")?;
    let public = match addr.ip() {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 224
                && !matches!(
                    ip.octets(),
                    [100, 64..=127, ..] | [198, 18..=19, ..] | [192, 0, 0, _]
                )
        }
        IpAddr::V6(ip) => {
            (0x2000..0x4000).contains(&ip.segments()[0])
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002 | 0x3fff, ..]
                )
                && matches!(addr, SocketAddr::V6(v6) if v6.scope_id() == 0)
        }
    };
    ensure!(public && addr.port() != 0, "Expected a public IP and port");
    Ok(addr)
}

pub async fn run(cmd: Command, global_json: bool) -> Result<()> {
    if matches!(cmd, Command::Start(_)) {
        runtime::check_environment()?;
    }
    let opts = match &cmd {
        Command::Init { options, .. }
        | Command::Export { options, .. }
        | Command::Inspect(options)
        | Command::Start(options)
        | Command::Stop { options, .. }
        | Command::Verify(options)
        | Command::Show(options) => options,
    };
    let (root, dir) = profile_directory(&opts.profile, opts.profiles_dir.as_deref())?;
    if let Command::Init {
        spec, signature, ..
    } = &cmd
    {
        ensure!(!dir.try_exists()?, "Candidate profile already exists");
        let spec: common::ChainSpec = serde_json::from_slice(&bounded_read(spec, 256 * 1024)?)
            .map_err(|_| anyhow::anyhow!("Invalid R9.1 chain spec"))?;
        let sig = bounded_read(signature, 4096)?;
        verify_spec(&spec, std::str::from_utf8(&sig)?)?;
        spec.validate_consensus_identity_for_client()
            .map_err(|_| anyhow::anyhow!("Invalid R9.1 chain spec identity"))?;
    } else {
        ensure!(dir.is_dir(), "Candidate profile unavailable");
        check_private(&root, true)?;
    }
    let pass = if let Some(path) = &opts.passphrase_file {
        read_input(&input_path(path)?)?
    } else {
        let mut prompt = dialoguer::Password::new().with_prompt("Profile passphrase");
        if matches!(cmd, Command::Init { .. }) {
            prompt = prompt.with_confirmation("Confirm passphrase", "Passphrases differ");
        }
        Zeroizing::new(prompt.interact()?)
    };
    ensure!(!pass.trim().is_empty(), "Empty profile passphrase");
    let public = match &cmd {
        Command::Init {
            node_id,
            evm_key_file,
            ..
        } => {
            let wallet = input_path(evm_key_file)?;
            if let Some(file) = &opts.passphrase_file {
                ensure!(
                    input_path(file)? != wallet,
                    "Wallet and passphrase must be separate files"
                );
            }
            create(&dir, node_id, &wallet, &pass)?
        }
        Command::Inspect(_) | Command::Start(_) | Command::Stop { .. } => {
            let (profile, identity) = unlock_identity(&dir, &pass)?;
            drop(pass);
            let snapshot = runtime::manage(
                &cmd,
                &dir,
                &profile,
                &identity,
                opts.passphrase_file.as_deref(),
            )
            .await?;
            return report(opts, global_json, &profile.enrollment, Some(snapshot));
        }
        _ => unlock(&dir, &pass)?,
    };
    if let Command::Export {
        out,
        stake,
        public_p2p_endpoint,
        ..
    } = &cmd
    {
        let mut enrollment = public;
        enrollment.stake = *stake;
        enrollment.public_p2p_endpoint =
            public_p2p_endpoint.as_deref().map(endpoint).transpose()?;
        export(&enrollment, out)?;
        return report(opts, global_json, &enrollment, None);
    }
    report(opts, global_json, &public, None)
}

fn report(
    opts: &Options,
    global_json: bool,
    public: &Enrollment,
    snapshot: Option<runtime::Snapshot>,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let fingerprint =
        |s: &str| -> Result<String> { Ok(hex::encode(Sha256::digest(hex::decode(s)?))) };
    let ed = fingerprint(&public.ed25519_pubkey)?;
    let pq = fingerprint(&public.pq_pubkey)?;
    if global_json || opts.json {
        println!(
            "{}",
            serde_json::json!({
                "profile_id": opts.profile, "node_id": public.node_id, "chain_id": public.chain_id,
                "genesis_commitment": public.genesis_commitment, "eth_address": public.eth_address,
                "ed25519_sha256": ed, "ml_dsa_44_sha256": pq, "identity_verified": true, "runtime":snapshot
            })
        );
    } else {
        println!(
            "Verified candidate {} on {} (profile {})",
            public.node_id, public.chain_id, opts.profile
        );
        if let Some(status) = snapshot {
            println!("Local runtime  {}", status.state);
        }
        println!("Ed25519 SHA-256  {ed}\nML-DSA-44 SHA-256  {pq}");
    }
    Ok(())
}
