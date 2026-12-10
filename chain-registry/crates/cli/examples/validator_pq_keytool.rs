//! Validator post-quantum key tool (ADR-017, R9 operation).
//!
//! Two jobs, both deliberately file-based so a seed is never a command-line argument, an
//! environment variable or a log line:
//!
//! ```text
//! validator_pq_keytool keygen --ed-out <path> --pq-out <path>
//! validator_pq_keytool bind   --ed <path> --pq <path> --node-id <id> --chain-id <id>
//! ```
//!
//! `keygen` draws two independent 32-byte seeds (FIPS 204 requires the ML-DSA seed not to be
//! derived from the Ed25519 one), writes each to its own file with mode 0600 on Unix, refuses to
//! overwrite an existing file, and prints only public values.
//!
//! `bind` reads both seed files and prints the `pq_pubkey` and the compact
//! `creg-pq-binding-v1` signature that a chain-spec bootstrap entry or a validator registration
//! carries. Seeds are never printed.

use anyhow::{bail, Context, Result};
use common::crypto::{SignatureScheme, SigningKey};
use rand::rngs::OsRng;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const SCHEME: SignatureScheme = SignatureScheme::HybridEd25519MlDsa44V1;

#[derive(Default)]
struct Args {
    mode: String,
    ed_out: String,
    pq_out: String,
    ed: String,
    pq: String,
    node_id: String,
    chain_id: String,
}

fn parse_args() -> Result<Args> {
    let mut a = Args::default();
    let mut it = std::env::args().skip(1);
    a.mode = it.next().unwrap_or_default();
    while let Some(flag) = it.next() {
        let mut value = || it.next().with_context(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--ed-out" => a.ed_out = value()?,
            "--pq-out" => a.pq_out = value()?,
            "--ed" => a.ed = value()?,
            "--pq" => a.pq = value()?,
            "--node-id" => a.node_id = value()?,
            "--chain-id" => a.chain_id = value()?,
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(a)
}

/// Write a seed file that only the owner can read. Fails rather than replacing an existing file.
fn write_seed_file(path: &Path, seed_hex: &str) -> Result<()> {
    if path.exists() {
        bail!("refusing to overwrite existing key file {}", path.display());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(seed_hex.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn read_seed_file(path: &str, what: &str) -> Result<[u8; 32]> {
    let raw = fs::read_to_string(path).with_context(|| format!("read {what} file"))?;
    let trimmed = raw.trim();
    let hex_seed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex_seed.len() != 64
        || !hex_seed
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        bail!(
            "the {what} file must hold exactly 64 lowercase hex characters (no prefix); it holds {} characters",
            hex_seed.len()
        );
    }
    let bytes = hex::decode(hex_seed).with_context(|| format!("decode {what} seed"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn keygen(args: &Args) -> Result<()> {
    if args.ed_out.is_empty() || args.pq_out.is_empty() {
        bail!("keygen needs --ed-out and --pq-out");
    }
    if PathBuf::from(&args.ed_out) == PathBuf::from(&args.pq_out) {
        bail!("--ed-out and --pq-out must be different files");
    }
    let key = SigningKey::generate(SCHEME, &mut OsRng);
    let ed_seed = key.ed25519_seed();
    let pq_seed = key
        .mldsa44_seed()
        .context("the generated key has no ML-DSA-44 seed")?;
    let ed_hex = hex::encode(ed_seed);
    let pq_hex = hex::encode(pq_seed.as_ref());
    if ed_hex == pq_hex {
        bail!("the two generated seeds are identical; refusing");
    }
    write_seed_file(Path::new(&args.ed_out), &ed_hex)?;
    write_seed_file(Path::new(&args.pq_out), &pq_hex)?;
    let public = key.public_key();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "scheme": SCHEME.id(),
            "key_id": public.key_id(),
            "ed25519_pubkey": hex::encode(public.ed25519_bytes()),
            "pq_pubkey": hex::encode(public.mldsa44_bytes().context("mldsa44 half")?),
            "ed25519_seed_file": args.ed_out,
            "mldsa44_seed_file": args.pq_out,
        }))?
    );
    Ok(())
}

fn bind(args: &Args) -> Result<()> {
    if args.ed.is_empty()
        || args.pq.is_empty()
        || args.node_id.is_empty()
        || args.chain_id.is_empty()
    {
        bail!("bind needs --ed, --pq, --node-id and --chain-id");
    }
    let ed_seed = read_seed_file(&args.ed, "Ed25519 seed")?;
    let pq_seed = read_seed_file(&args.pq, "ML-DSA-44 seed")?;
    let key = SigningKey::hybrid_from_seeds(&ed_seed, &pq_seed);
    let binding =
        common::PqKeyBindingV1::sign_with(args.node_id.as_str(), args.chain_id.as_str(), &key)?;
    // Refuse to print a binding that does not verify with the node's own verifier.
    let compact = binding.compact_signature();
    let ed_hex = hex::encode(key.public_key().ed25519_bytes());
    common::verify_pq_key_binding(
        args.node_id.as_str(),
        &ed_hex,
        &binding.pq_pubkey,
        args.chain_id.as_str(),
        &compact,
    )
    .context("the binding this tool just produced does not verify")?;
    let public = key.public_key();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "validator_id": binding.validator_id,
            "chain_id": args.chain_id,
            "ed25519_pubkey": hex::encode(public.ed25519_bytes()),
            "pq_pubkey": binding.pq_pubkey,
            "pq_binding_signature": binding.compact_signature(),
            "binding_self_check": "ok",
            "key_id": public.key_id(),
        }))?
    );
    Ok(())
}

fn main() -> Result<()> {
    let args = parse_args()?;
    match args.mode.as_str() {
        "keygen" => keygen(&args),
        "bind" => bind(&args),
        other => bail!("usage: validator_pq_keytool <keygen|bind> [flags] (got {other:?})"),
    }
}
