// crates/cli/src/keygen.rs
// Generates Ed25519 keypairs for publishers and validator nodes.
// Private keys are encrypted at rest using AES-256-GCM with a
// passphrase-derived key (scrypt KDF).

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{Context, Result};
use colored::Colorize;
use rand::RngCore;
use std::path::{Path, PathBuf};

/// Encrypted key file format:
/// Line 1: "CREG-ENC-V1"
/// Line 2: hex(salt)       (32 bytes)
/// Line 3: hex(nonce)      (12 bytes)
/// Line 4: hex(ciphertext) (privkey_hex encrypted)
const ENC_HEADER: &str = "CREG-ENC-V1";

/// Derive a 256-bit key from a passphrase using scrypt.
fn derive_key(passphrase: &str, salt: &[u8; 32]) -> [u8; 32] {
    let params = scrypt::Params::new(15, 8, 1, 32).expect("valid scrypt params");
    let mut key = [0u8; 32];
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut key)
        .expect("scrypt output length matches");
    key
}

/// Encrypt a hex-encoded private key with a passphrase.
fn encrypt_key(privkey_hex: &str, passphrase: &str) -> Result<String> {
    let mut salt = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);

    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(passphrase, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key).context("AES key init")?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, privkey_hex.as_bytes())
        .map_err(|e| anyhow::anyhow!("encryption failed: {}", e))?;

    Ok(format!(
        "{}\n{}\n{}\n{}",
        ENC_HEADER,
        hex::encode(salt),
        hex::encode(nonce_bytes),
        hex::encode(ciphertext)
    ))
}

/// Public wrapper for encrypt_key — used by recovery module.
pub fn encrypt_key_pub(privkey_hex: &str, passphrase: &str) -> Result<String> {
    encrypt_key(privkey_hex, passphrase)
}

/// Decrypt an encrypted key file with a passphrase.
pub fn decrypt_key_file(path: &Path, passphrase: &str) -> Result<String> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Cannot read key file: {}", path.display()))?;

    let lines: Vec<&str> = content.trim().lines().collect();
    if lines.len() == 1 && !lines[0].starts_with(ENC_HEADER) {
        // Legacy unencrypted key — return as-is.
        return Ok(lines[0].to_string());
    }

    decrypt_encrypted(&content, passphrase)
}

/// Strict envelope decoder for callers that must never accept legacy plaintext.
pub(crate) fn decrypt_encrypted(content: &str, passphrase: &str) -> Result<String> {
    let lines: Vec<&str> = content.trim().lines().collect();
    if lines.len() != 4 || lines[0] != ENC_HEADER {
        anyhow::bail!("Invalid encrypted key file format");
    }

    let salt: [u8; 32] = hex::decode(lines[1])
        .context("bad salt hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("salt must be 32 bytes"))?;

    let nonce_bytes: [u8; 12] = hex::decode(lines[2])
        .context("bad nonce hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("nonce must be 12 bytes"))?;

    let ciphertext = hex::decode(lines[3]).context("bad ciphertext hex")?;

    let key = derive_key(passphrase, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key).context("AES key init")?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|_| anyhow::anyhow!("Decryption failed — wrong passphrase?"))?;

    String::from_utf8(plaintext).context("decrypted key is not valid UTF-8")
}

/// True when `hex` looks like a 32-byte Ed25519 secret from `creg keygen` (64 hex chars).
pub fn looks_like_creg_ed25519_secret_hex(hex_str: &str) -> bool {
    let s = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// True when `key` is a CREG identity key: an encrypted `creg keygen` file, or
/// the same secret as a plain-text `*.key` file in `dir` (normally `~/.creg`).
///
/// An Ed25519 seed and an Ethereum private key are both 32 random bytes, so the
/// value alone cannot tell them apart.
pub fn is_stored_creg_secret(key: &str, dir: &Path) -> bool {
    fn bare(text: &str) -> &str {
        let text = text.trim();
        text.strip_prefix("0x").unwrap_or(text)
    }
    if key.trim().starts_with(ENC_HEADER) {
        return true;
    }
    if !looks_like_creg_ed25519_secret_hex(key) {
        return false;
    }
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "key"))
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .any(|stored| bare(&stored).eq_ignore_ascii_case(bare(key)))
}

/// Prominent warning when showing an Ethereum address derived from a CREG Ed25519 secret.
/// See docs/WALLET_KEY_DERIVATION.md (SEC-105).
pub fn print_ed25519_derived_eth_warning() {
    eprintln!();
    eprintln!(
        "  {}",
        "WARNING — derived ETH address is NOT a standard wallet (SEC-105)"
            .yellow()
            .bold()
    );
    eprintln!(
        "  CREG interprets your Ed25519 secret as raw secp256k1 bytes to print a 0x address."
    );
    eprintln!("  It will NOT match MetaMask, Ledger, or BIP-44 (m/44'/60'/0'/0/0) accounts.");
    eprintln!("  Use a normal Ethereum wallet private key to send ETH or call staking contracts.");
    eprintln!("  Details: docs/WALLET_KEY_DERIVATION.md");
    eprintln!();
}

/// Derive the Ethereum address (0x-prefixed, 20 bytes) from a 32-byte
/// private key hex string.  Uses secp256k1 → keccak256 derivation so
/// users see their on-chain identity alongside their Ed25519 identity. (W9)
pub fn derive_eth_address(privkey_hex: &str) -> Option<String> {
    use k256::ecdsa::SigningKey as K256SigningKey;
    use sha3::{Digest, Keccak256};

    let secret_bytes = hex::decode(privkey_hex).ok()?;
    let sk = K256SigningKey::from_bytes(secret_bytes.as_slice().into()).ok()?;
    let pk = sk.verifying_key();
    // Uncompressed public key is 65 bytes (0x04 || x || y). Drop the 0x04 tag.
    let pk_bytes = pk.to_encoded_point(false);
    let raw = &pk_bytes.as_bytes()[1..]; // 64 bytes

    let mut hasher = Keccak256::new();
    hasher.update(raw);
    let hash = hasher.finalize();
    // Ethereum address = last 20 bytes of keccak256(pubkey_uncompressed)
    Some(format!("0x{}", hex::encode(&hash[12..])))
}

fn print_derived_eth_address_line(privkey_hex: &str) {
    if let Some(eth_addr) = derive_eth_address(privkey_hex) {
        print_ed25519_derived_eth_warning();
        println!("  ETH address (derived): {}", eth_addr);
    }
}

/// Roles that `creg keygen` will write. Witness and log-signer keys are for
/// WITNESSED-LOG Track B (operators generate on their own machines). The
/// spec-signer key signs the chain spec's `.hybrid.sig` (ADR-017 §10.10) and
/// is created only in its recorded ceremony.
pub const KEYGEN_ROLES: &[&str] = &[
    "publisher",
    "validator",
    "witness",
    "log-signer",
    "spec-signer",
];

/// Normalize and reject unknown keygen roles.
pub fn normalize_keygen_role(role: &str) -> Result<String> {
    let normalized = match role.trim().to_ascii_lowercase().as_str() {
        "log_signer" | "logsigner" => "log-signer".to_string(),
        "spec_signer" | "specsigner" => "spec-signer".to_string(),
        other => other.to_string(),
    };
    if KEYGEN_ROLES.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        anyhow::bail!(
            "unknown keygen role '{role}'. Use one of: {}",
            KEYGEN_ROLES.join(", ")
        )
    }
}

/// Walk parents looking for a `.git` directory or file (worktrees).
fn git_worktree_root(start: &Path) -> Option<PathBuf> {
    let mut current = start.to_path_buf();
    loop {
        let git_marker = current.join(".git");
        if git_marker.exists() {
            return Some(current);
        }
        if !current.pop() {
            return None;
        }
    }
}

/// Track B: never write private keys into a git worktree.
pub fn refuse_in_repo_key_path(path: &Path) -> Result<()> {
    let parent = path.parent().unwrap_or(path);
    let search = if parent.exists() {
        parent
            .canonicalize()
            .unwrap_or_else(|_| parent.to_path_buf())
    } else {
        parent.to_path_buf()
    };
    if let Some(root) = git_worktree_root(&search) {
        anyhow::bail!(
            "refusing to write a private key inside the git worktree at {}. Use ~/.creg/<role>.key (default) or another path outside the repository. WITNESSED-LOG Track B keys must never be committed.",
            root.display()
        );
    }
    Ok(())
}

fn print_role_next_steps(role: &str, key_path: &Path, pubkey_hex: &str) {
    match role {
        "publisher" => {
            println!("  Next steps:");
            println!("  1. Stake tokens:  creg stake --amount 0.01eth");
            println!(
                "  2. Publish:       creg publish <tarball.tgz> --key {}",
                key_path.display()
            );
        }
        "validator" => {
            println!("  Next steps:");
            println!(
                "  1. Set env:       export CREG_VALIDATOR_KEY={}",
                key_path.display()
            );
            println!("  2. Stake tokens:  Call staking.joinAsValidator{{value: 1 ether}}()");
            println!("  3. Start node:    creg-node");
        }
        "witness" => {
            println!("  Next steps (WITNESSED-LOG Track B):");
            println!("  1. Keep this private key off the git repo and off the log-operator host.");
            println!("  2. Send ONLY the public key plus a control-domain statement.");
            println!("     Suggested CREG_TRANSPARENCY_WITNESS_KEYS fragment:");
            println!("       {{\"<your-org-id>\": \"{pubkey_hex}\"}}");
            println!(
                "  3. Record the pubkey as candidate_unapproved in testnet/witnesses/roster.json — never the secret."
            );
            println!(
                "  4. On your own host (not the log operator's), run `creg witness run` and serve witnessed-head.json over HTTPS."
            );
            println!(
                "     Two identities on one laptop are not independent witnesses. See docs/WITNESS_OPERATOR_ONBOARDING.md."
            );
            println!("  Runbook: docs/WITNESS_OPERATOR_ONBOARDING.md");
        }
        "log-signer" => {
            println!("  Next steps (WITNESSED-LOG Track B):");
            println!("  1. This key signs tree heads. It MUST NOT also be a witness key.");
            println!("     export CREG_TRANSPARENCY_LOG_PUBKEY={pubkey_hex}");
            println!("  2. Store the secret on the log-operator machine only.");
            println!(
                "  3. On that log node: export CREG_TRANSPARENCY_LOG_KEY=<this 32-byte hex, or a v2 hybrid key file's JSON> (optional CREG_TRANSPARENCY_LOG_SIGNER_ID=log-operator)."
            );
            println!(
                "     Witnesses poll GET /v1/public/transparency/<log_id>/signed-head. Unsigned GET /head stays monitoring-only."
            );
            println!("  Runbook: docs/WITNESS_KEY_CEREMONY.md");
        }
        "spec-signer" => {
            println!("  This is an Ed25519 key. The hybrid chain-spec key needs --scheme hybrid:");
            println!("    creg keygen spec-signer --scheme hybrid");
            println!("  Runbook: docs/CHAIN_SPEC_HYBRID_KEY_CEREMONY.md");
        }
        _ => {}
    }
}

const PASSPHRASE_HINT: &str = "Failed to read passphrase (no interactive terminal?). \
     For scripted use pass --passphrase-file <path>, --passphrase-ref env:VAR, \
     or --no-encrypt where supported.";

/// Encryption passphrase for a *new* key: the provided value when the
/// caller resolved one non-interactively (empty = no encryption),
/// otherwise a confirmed terminal prompt (F-11).
fn new_key_passphrase(provided: Option<String>) -> Result<String> {
    match provided {
        Some(passphrase) => Ok(passphrase),
        None => dialoguer::Password::new()
            .with_prompt("Enter passphrase to encrypt the private key (empty for no encryption)")
            .allow_empty_password(true)
            .with_confirmation("Confirm passphrase", "Passphrases do not match")
            .interact()
            .context(PASSPHRASE_HINT),
    }
}

/// Passphrase for *decrypting* an existing key: provided value or a
/// terminal prompt (F-11).
fn existing_key_passphrase(provided: Option<String>, prompt: &str) -> Result<String> {
    match provided {
        Some(passphrase) => Ok(passphrase),
        None => dialoguer::Password::new()
            .with_prompt(prompt)
            .interact()
            .context(PASSPHRASE_HINT),
    }
}

/// Generate a new keypair and save it to `output_path`.
/// If `output_path` is None, defaults to ~/.creg/publisher.key
pub fn run(output_path: Option<&Path>, role: &str, passphrase: Option<String>) -> Result<()> {
    use common::crypto::SigningKey;
    use rand::rngs::OsRng;

    let role = normalize_keygen_role(role)?;

    let mut secret_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut secret_bytes);
    let signing_key = SigningKey::from_ed25519_seed(&secret_bytes);

    let privkey_hex = hex::encode(signing_key.ed25519_seed());
    let pubkey_hex = signing_key.public_key().to_hex();

    // ── Save private key ──────────────────────────────────────────────────────
    let key_path = output_path
        .map(PathBuf::from)
        .unwrap_or_else(|| default_key_path(&role));
    refuse_in_repo_key_path(&key_path)?;

    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Cannot create key directory: {}", parent.display()))?;
    }

    let passphrase = new_key_passphrase(passphrase)?;

    if passphrase.is_empty() {
        write_key_file(&key_path, &privkey_hex)?;
        println!("  {} Private key saved (unencrypted)", "⚠".yellow());
    } else {
        let encrypted = encrypt_key(&privkey_hex, &passphrase)?;
        write_key_file(&key_path, &encrypted)?;
        println!(
            "  {} Private key saved (AES-256-GCM encrypted)",
            "✓".green()
        );
    }

    // ── Print summary ─────────────────────────────────────────────────────────
    println!("\n  ✓ keypair generated for role: {}", role);
    println!("  Private key: {}", key_path.display());
    println!("  Public key:  {} (Ed25519)", pubkey_hex);
    if role == "publisher" || role == "validator" {
        print_derived_eth_address_line(&privkey_hex);
    }
    println!();
    print_role_next_steps(&role, &key_path, &pubkey_hex);
    println!("  Keep your private key safe and never share it.\n");

    Ok(())
}

/// Generate (or restore) a keypair from a BIP39 mnemonic phrase.
///
/// Uses SLIP-0010 derivation: HMAC-SHA512("ed25519 seed", seed) to derive
/// a 32-byte Ed25519 private key deterministically from the mnemonic.
///
/// If `restore` is true, the user is prompted to enter their existing
/// mnemonic. Otherwise a fresh 24-word mnemonic is generated and displayed.
pub fn run_with_mnemonic(
    output_path: Option<&Path>,
    role: &str,
    restore: bool,
    passphrase: Option<String>,
    mnemonic_phrase: Option<String>,
) -> Result<()> {
    use bip39::Mnemonic;
    use common::crypto::SigningKey;
    use hmac::{Hmac, Mac};
    use sha2::Sha512;

    let role = normalize_keygen_role(role)?;

    let mnemonic = if restore {
        let phrase = match mnemonic_phrase {
            Some(phrase) => phrase,
            None => dialoguer::Input::<String>::new()
                .with_prompt("Enter your BIP39 mnemonic phrase (12 or 24 words)")
                .interact_text()
                .context(
                    "Failed to read mnemonic (no interactive terminal?). \
                     Pass --mnemonic-file <path> or --mnemonic-ref env:VAR for scripted use.",
                )?,
        };
        Mnemonic::parse_normalized(phrase.trim())
            .map_err(|e| anyhow::anyhow!("Invalid mnemonic: {}", e))?
    } else {
        // Generate a fresh 24-word mnemonic (256-bit entropy)
        Mnemonic::generate(24).map_err(|e| anyhow::anyhow!("Mnemonic generation failed: {}", e))?
    };

    // SLIP-0010: derive Ed25519 master key from BIP39 seed
    let seed = mnemonic.to_seed("");
    type HmacSha512 = Hmac<Sha512>;
    let mut mac = <HmacSha512 as Mac>::new_from_slice(b"ed25519 seed")
        .expect("HMAC can take key of any size");
    mac.update(&seed);
    let result = mac.finalize().into_bytes();
    // First 32 bytes = private key, last 32 bytes = chain code (unused for Ed25519)
    let secret_bytes: [u8; 32] = result[..32].try_into().context("HMAC output too short")?;

    let signing_key = SigningKey::from_ed25519_seed(&secret_bytes);

    let privkey_hex = hex::encode(signing_key.ed25519_seed());
    let pubkey_hex = signing_key.public_key().to_hex();

    // Save private key
    let key_path = output_path
        .map(PathBuf::from)
        .unwrap_or_else(|| default_key_path(&role));
    refuse_in_repo_key_path(&key_path)?;

    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Cannot create key directory: {}", parent.display()))?;
    }

    let passphrase = new_key_passphrase(passphrase)?;

    if passphrase.is_empty() {
        write_key_file(&key_path, &privkey_hex)?;
        println!("  {} Private key saved (unencrypted)", "⚠".yellow());
    } else {
        let encrypted = encrypt_key(&privkey_hex, &passphrase)?;
        write_key_file(&key_path, &encrypted)?;
        println!(
            "  {} Private key saved (AES-256-GCM encrypted)",
            "✓".green()
        );
    }

    // Display mnemonic (only for fresh generation)
    if !restore {
        println!();
        println!(
            "  {} WRITE DOWN YOUR MNEMONIC — this is your backup!",
            "⚠".yellow().bold()
        );
        println!("  ┌──────────────────────────────────────────────────────┐");
        let words: Vec<&str> = mnemonic.words().collect();
        for (i, chunk) in words.chunks(4).enumerate() {
            let line: Vec<String> = chunk
                .iter()
                .enumerate()
                .map(|(j, w)| format!("{:>2}. {:<12}", i * 4 + j + 1, w))
                .collect();
            println!("  │  {:<52}│", line.join("  "));
        }
        println!("  └──────────────────────────────────────────────────────┘");
        println!("  Anyone with this phrase can recreate your key. Store it offline.");
    }

    println!();
    println!("  ✓ keypair generated for role: {} (BIP39)", role);
    println!("  Private key: {}", key_path.display());
    println!("  Public key:  {} (Ed25519)", pubkey_hex);
    if role == "publisher" || role == "validator" {
        print_derived_eth_address_line(&privkey_hex);
    }
    println!();
    print_role_next_steps(&role, &key_path, &pubkey_hex);
    println!("  Keep your private key safe and never share it.\n");

    Ok(())
}

/// Rotate an existing keypair: generate a new key, back up the old one,
/// write the new one to the same path, and print the new public key.
pub fn rotate(key_path: Option<&Path>, role: &str, passphrase: Option<String>) -> Result<()> {
    use common::crypto::{SignatureScheme, SigningKey};
    use rand::rngs::OsRng;

    let role = normalize_keygen_role(role)?;
    let path = key_path
        .map(PathBuf::from)
        .unwrap_or_else(|| default_key_path(&role));
    refuse_in_repo_key_path(&path)?;

    if !path.exists() {
        anyhow::bail!(
            "No existing key found at {}. Run: creg keygen",
            path.display()
        );
    }

    // Back up old key
    let backup_path = path.with_extension("key.bak");
    std::fs::copy(&path, &backup_path)
        .with_context(|| format!("Failed to backup old key to {}", backup_path.display()))?;
    println!(
        "  {} Old key backed up to {}",
        "✓".green(),
        backup_path.display()
    );

    // Try to decrypt old key to print its pubkey.
    let old_content = std::fs::read_to_string(&path).context("Failed to read old key")?;
    let old_privkey_hex = if old_content.starts_with(ENC_HEADER) {
        // A non-interactively provided passphrase serves both decrypting
        // the old key and encrypting the new one.
        let pw = existing_key_passphrase(passphrase.clone(), "Enter passphrase for the old key")?;
        decrypt_key_file(&path, &pw)?
    } else {
        old_content.trim().to_string()
    };

    if let Ok(old_bytes) = hex::decode(old_privkey_hex.trim()) {
        if let Ok(old_sk) = SigningKey::from_seed(SignatureScheme::Ed25519, &old_bytes) {
            println!("  Old pubkey:  {} (Ed25519)", old_sk.public_key().to_hex());
            if derive_eth_address(old_privkey_hex.trim()).is_some()
                && (role == "publisher" || role == "validator")
            {
                print_ed25519_derived_eth_warning();
                if let Some(eth_addr) = derive_eth_address(old_privkey_hex.trim()) {
                    println!("  Old ETH addr (derived): {}", eth_addr);
                }
            }
        }
    }

    // Generate new key
    let mut secret_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut secret_bytes);
    let new_sk = SigningKey::from_ed25519_seed(&secret_bytes);
    let new_priv = hex::encode(new_sk.ed25519_seed());
    let new_pub = new_sk.public_key().to_hex();

    let passphrase = new_key_passphrase(passphrase)?;

    if passphrase.is_empty() {
        write_key_file(&path, &new_priv)?;
    } else {
        let encrypted = encrypt_key(&new_priv, &passphrase)?;
        write_key_file(&path, &encrypted)?;
    }

    println!("  {} New key written to {}", "✓".green(), path.display());
    println!("  New pubkey:  {} (Ed25519)", new_pub);
    if role == "publisher" || role == "validator" {
        print_derived_eth_address_line(&new_priv);
        println!();
        println!("  {} Action required:", "⚠".yellow().bold());
        println!("  Register the new public key on-chain before publishing:");
        println!(
            "  creg stake --amount 0 --pubkey {} (re-stake with new key)",
            new_pub
        );
    } else {
        println!();
        print_role_next_steps(&role, &path, &new_pub);
    }
    println!(
        "  The old backup at {} can be deleted once confirmed.",
        backup_path.display()
    );

    Ok(())
}

/// Parse the `--scheme` CLI flag for `creg keygen`.
pub fn parse_keygen_scheme(scheme: &str) -> Result<common::crypto::SignatureScheme> {
    match scheme.trim().to_ascii_lowercase().as_str() {
        "ed25519" => Ok(common::crypto::SignatureScheme::Ed25519),
        "hybrid" | "hybrid-ed25519-mldsa44-v1" => {
            Ok(common::crypto::SignatureScheme::HybridEd25519MlDsa44V1)
        }
        _ => anyhow::bail!(
            "unknown signature scheme '{scheme}'. Supported schemes: ed25519, hybrid, hybrid-ed25519-mldsa44-v1"
        ),
    }
}

/// Resolve the default key file path for a normalized role and signature scheme.
///
/// Hybrid keys use `<role>.hybrid.key` so live Ed25519 `<role>.key` files are
/// never overwritten.
pub fn default_key_path_for_scheme(role: &str, scheme: common::crypto::SignatureScheme) -> PathBuf {
    match scheme {
        common::crypto::SignatureScheme::Ed25519 => default_key_path(role),
        common::crypto::SignatureScheme::HybridEd25519MlDsa44V1 => dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".creg")
            .join(format!("{role}.hybrid.key")),
    }
}

/// Write a v2 hybrid key file (plaintext compact JSON or `CREG-ENC-V1` encrypted).
pub fn write_hybrid_key_file(
    key_path: &Path,
    signing_key: &common::crypto::SigningKey,
    passphrase: &str,
) -> Result<()> {
    use common::keyfile::KeyFileV2;

    refuse_in_repo_key_path(key_path)?;

    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Cannot create key directory: {}", parent.display()))?;
        }
    }

    let key_file =
        KeyFileV2::from_signing_key(signing_key).context("Failed to build v2 hybrid key file")?;
    let json = key_file
        .to_json()
        .context("Failed to serialize v2 hybrid key file")?;

    if passphrase.is_empty() {
        write_key_file(key_path, json.as_str())?;
    } else {
        let encrypted = encrypt_key(json.as_str(), passphrase)?;
        write_key_file(key_path, &encrypted)?;
    }

    Ok(())
}

/// Format the terminal summary for a newly generated hybrid keypair.
///
/// Never derives or prints an Ethereum `0x` address for hybrid keys (ADR-017 §4).
pub fn format_hybrid_keygen_summary(
    role: &str,
    key_path: &Path,
    pubkey: &common::crypto::PublicKey,
) -> String {
    let ed25519_pk_hex = hex::encode(pubkey.ed25519_bytes());
    let mldsa44_line = match pubkey.mldsa44_bytes() {
        Some(mldsa44_pk) => format!(
            "{} ({} bytes)",
            common::sha256_hex(&mldsa44_pk),
            mldsa44_pk.len()
        ),
        None => "unavailable (non-hybrid key)".to_string(),
    };
    let key_id = pubkey.key_id();
    let v2 = common::keyfile::KEYFILE_V2_VERSION;

    format!(
        "\n  ✓ keypair generated for role: {role}\n  \
         Scheme: {} (key file v{v2})\n  \
         Private key: {}\n  \
         Ed25519 public key: {ed25519_pk_hex}\n  \
         ML-DSA-44 public key (SHA-256): {mldsa44_line}\n  \
         Key ID: {key_id}\n\n  \
         Note: existing signers (creg publish, creg witness, creg-node) stay Ed25519 until increments 4–5.\n  \
         Keep your private key safe and never share it.\n\n",
        pubkey.scheme().id(),
        key_path.display(),
    )
}

/// Generate a keypair for the requested signature scheme and write it to `output_path`.
#[allow(dead_code)]
pub fn run_with_scheme(
    output_path: Option<&Path>,
    role: &str,
    scheme: common::crypto::SignatureScheme,
    passphrase: Option<String>,
) -> Result<()> {
    match scheme {
        common::crypto::SignatureScheme::Ed25519 => run(output_path, role, passphrase),
        common::crypto::SignatureScheme::HybridEd25519MlDsa44V1 => {
            run_hybrid(output_path, role, passphrase)
        }
    }
}

/// Generate a new hybrid Ed25519 + ML-DSA-44 keypair and save it as a v2 key file.
/// If `output_path` is None, defaults to ~/.creg/<role>.hybrid.key.
pub fn run_hybrid(
    output_path: Option<&Path>,
    role: &str,
    passphrase: Option<String>,
) -> Result<()> {
    use common::crypto::{SignatureScheme, SigningKey};
    use rand::rngs::OsRng;

    let role = normalize_keygen_role(role)?;

    let key_path = output_path.map(PathBuf::from).unwrap_or_else(|| {
        default_key_path_for_scheme(&role, SignatureScheme::HybridEd25519MlDsa44V1)
    });
    refuse_in_repo_key_path(&key_path)?;

    let signing_key = SigningKey::generate(SignatureScheme::HybridEd25519MlDsa44V1, &mut OsRng);

    let passphrase = new_key_passphrase(passphrase)?;

    write_hybrid_key_file(&key_path, &signing_key, &passphrase)?;

    if passphrase.is_empty() {
        println!("  {} Private key saved (unencrypted)", "⚠".yellow());
    } else {
        println!(
            "  {} Private key saved (AES-256-GCM encrypted)",
            "✓".green()
        );
    }

    let pubkey = signing_key.public_key();
    print!(
        "{}",
        format_hybrid_keygen_summary(&role, &key_path, &pubkey)
    );
    // ADR-017 §10.10: these roles are trust roots that verifiers pin by the
    // full public key, whose length selects the hybrid scheme.
    let pin = match role.as_str() {
        "witness" => Some("its entry in CREG_TRANSPARENCY_WITNESS_KEYS"),
        "log-signer" => Some("CREG_TRANSPARENCY_LOG_PUBKEY"),
        "spec-signer" => {
            Some("CREG_SPEC_HYBRID_SIGNING_PUBKEY (see docs/CHAIN_SPEC_HYBRID_KEY_CEREMONY.md)")
        }
        _ => None,
    };
    if let Some(pin) = pin {
        println!("  Hybrid public key to pin as {pin}:");
        println!("  {}\n", pubkey.to_hex());
    }

    Ok(())
}

fn default_key_path(role: &str) -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".creg")
        .join(format!("{}.key", role))
}

#[cfg(unix)]
fn write_key_file(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600) // owner read/write only
        .open(path)
        .with_context(|| format!("Cannot write key to {}", path.display()))?;

    file.write_all(content.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_key_file(path: &Path, content: &str) -> Result<()> {
    // Write file first
    std::fs::write(path, content)
        .with_context(|| format!("Cannot write key to {}", path.display()))?;

    // On Windows, restrict ACL to current user only
    #[cfg(windows)]
    {
        use std::process::Command;
        let path_str = path.to_string_lossy();
        // Remove inherited permissions and grant only the current user full control
        let _ = Command::new("icacls")
            .args([
                path_str.as_ref(),
                "/inheritance:r",
                "/grant:r",
                &format!("{}:F", whoami::username()),
            ])
            .output();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::crypto::{SignatureScheme, SigningKey, VerifyMode};
    use common::keyfile::{KeyFileError, KeyFileV2, KEYFILE_V2_VERSION};
    use rand::rngs::OsRng;

    #[test]
    fn detects_ed25519_secret_shape() {
        assert!(looks_like_creg_ed25519_secret_hex("a".repeat(64).as_str()));
        assert!(looks_like_creg_ed25519_secret_hex(&format!(
            "0x{}",
            "b".repeat(64)
        )));
        assert!(!looks_like_creg_ed25519_secret_hex(
            "0x1234567890abcdef1234567890abcdef12345678"
        ));
    }

    #[test]
    fn recognises_stored_creg_secrets_but_not_wallet_keys() {
        let dir = tempfile::tempdir().unwrap();
        let identity = "a1".repeat(32);
        let wallet = "b2".repeat(32);
        std::fs::write(dir.path().join("validator.key"), format!("{identity}\n")).unwrap();
        std::fs::write(dir.path().join("wallet.txt"), &wallet).unwrap();

        assert!(is_stored_creg_secret(&identity, dir.path()));
        let upper = format!("0x{}", identity.to_uppercase());
        assert!(is_stored_creg_secret(&upper, dir.path()));
        assert!(!is_stored_creg_secret(&wallet, dir.path()));
        assert!(!is_stored_creg_secret(&identity, &dir.path().join("none")));

        let encrypted = encrypt_key(&identity, "test passphrase").unwrap();
        assert!(is_stored_creg_secret(&encrypted, dir.path()));
    }

    #[test]
    fn derive_eth_from_valid_scalar() {
        // Valid non-zero secp256k1 scalar (32 bytes) for deterministic derivation smoke test.
        let sk = "0000000000000000000000000000000000000000000000000000000000000001";
        let addr = derive_eth_address(sk).expect("address");
        assert!(addr.starts_with("0x") && addr.len() == 42);
    }

    #[test]
    fn keygen_roles_include_witness_and_log_signer() {
        assert_eq!(normalize_keygen_role("Witness").unwrap(), "witness");
        assert_eq!(normalize_keygen_role("log_signer").unwrap(), "log-signer");
        assert!(normalize_keygen_role("committee").is_err());
    }

    #[test]
    fn refuse_private_keys_inside_a_git_worktree() {
        let root = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(root.path().join(".git")).expect("fake git");
        let nested = root.path().join("ops");
        std::fs::create_dir(&nested).expect("ops dir");
        let key = nested.join("witness.key");
        let err = refuse_in_repo_key_path(&key).expect_err("must refuse");
        assert!(err.to_string().contains("git worktree"));
    }

    #[test]
    fn allow_private_keys_outside_git() {
        let root = tempfile::tempdir().expect("tempdir");
        let key = root.path().join("witness.key");
        refuse_in_repo_key_path(&key).expect("outside git is allowed");
    }

    #[test]
    fn parse_keygen_scheme_accepts_ed25519_and_hybrid_and_rejects_unknown() {
        assert_eq!(
            parse_keygen_scheme("ed25519").expect("ed25519"),
            SignatureScheme::Ed25519
        );
        assert_eq!(
            parse_keygen_scheme("  ED25519 ").expect("trimmed ed25519"),
            SignatureScheme::Ed25519
        );
        assert_eq!(
            parse_keygen_scheme("hybrid").expect("hybrid"),
            SignatureScheme::HybridEd25519MlDsa44V1
        );
        assert_eq!(
            parse_keygen_scheme("hybrid-ed25519-mldsa44-v1").expect("full hybrid id"),
            SignatureScheme::HybridEd25519MlDsa44V1
        );

        for invalid in ["", "mldsa44", "rsa", "dilithium", "ed25519-only", "v2"] {
            let err = parse_keygen_scheme(invalid).expect_err("unknown scheme must fail");
            assert!(err.to_string().contains("unknown signature scheme"));
        }
    }

    #[test]
    fn default_hybrid_key_path_does_not_collide_with_ed25519_key_path() {
        for role in KEYGEN_ROLES {
            let ed_path = default_key_path_for_scheme(role, SignatureScheme::Ed25519);
            let legacy_ed_path = default_key_path(role);
            let hybrid_path =
                default_key_path_for_scheme(role, SignatureScheme::HybridEd25519MlDsa44V1);

            assert_eq!(ed_path, legacy_ed_path);
            assert_ne!(ed_path, hybrid_path);
            assert_eq!(ed_path.parent(), hybrid_path.parent());
            assert_eq!(
                ed_path.file_name().and_then(|n| n.to_str()),
                Some(format!("{role}.key").as_str())
            );
            assert_eq!(
                hybrid_path.file_name().and_then(|n| n.to_str()),
                Some(format!("{role}.hybrid.key").as_str())
            );
        }
    }

    #[test]
    fn hybrid_key_file_unencrypted_roundtrip_and_strict_parse() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("publisher.hybrid.key");
        let sk = SigningKey::generate(SignatureScheme::HybridEd25519MlDsa44V1, &mut OsRng);

        write_hybrid_key_file(&path, &sk, "").expect("write unencrypted hybrid key");

        let raw = std::fs::read_to_string(&path).expect("read key file");
        assert!(!raw.starts_with(ENC_HEADER));
        assert_eq!(raw.lines().count(), 1);

        let parsed = KeyFileV2::parse_json(&raw).expect("strict parse v2 json");
        assert_eq!(parsed.version(), KEYFILE_V2_VERSION);
        assert_eq!(parsed.ed25519_seed().as_slice(), &sk.ed25519_seed());
        assert_eq!(
            parsed.mldsa44_seed().as_slice(),
            sk.mldsa44_seed().expect("hybrid mldsa44 seed").as_slice()
        );

        let restored = parsed.to_signing_key();
        assert_eq!(restored.public_key(), sk.public_key());
        assert_eq!(restored.key_id(), sk.key_id());

        let msg = b"creg-keygen-unencrypted-roundtrip";
        let sig = restored.sign(msg);
        sk.public_key()
            .verify(msg, &sig, VerifyMode::Strict)
            .expect("restored hybrid key verifies");

        // decrypt_key_file with empty passphrase also returns the single-line JSON.
        let via_decrypt = decrypt_key_file(&path, "").expect("read unencrypted via decrypt");
        assert_eq!(via_decrypt, raw.trim());

        // Strict parser rejects wrong version and unknown fields.
        let wrong_version = raw.replace("\"version\":2", "\"version\":1");
        assert!(matches!(
            KeyFileV2::parse_json(&wrong_version),
            Err(KeyFileError::UnsupportedVersion {
                expected: 2,
                actual: 1
            })
        ));
        let extra_field = raw.replacen("{", "{\"extra\":true,", 1);
        assert!(matches!(
            KeyFileV2::parse_json(&extra_field),
            Err(KeyFileError::Json(_))
        ));
    }

    #[test]
    fn hybrid_key_file_encrypted_creg_enc_v1_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("validator.hybrid.key");
        let sk = SigningKey::generate(SignatureScheme::HybridEd25519MlDsa44V1, &mut OsRng);
        let passphrase = "correct-horse-battery-staple";

        write_hybrid_key_file(&path, &sk, passphrase).expect("write encrypted hybrid key");

        let raw = std::fs::read_to_string(&path).expect("read encrypted key file");
        let lines: Vec<&str> = raw.trim().lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], ENC_HEADER);

        // No plaintext seed or JSON key leak on disk.
        let ed_seed_hex = hex::encode(sk.ed25519_seed());
        let pq_seed_hex = hex::encode(sk.mldsa44_seed().expect("hybrid mldsa44 seed").as_slice());
        assert!(!raw.contains(&ed_seed_hex));
        assert!(!raw.contains(&pq_seed_hex));
        assert!(!raw.contains("ed25519_seed"));
        assert!(!raw.contains("mldsa44_seed"));
        assert!(!raw.contains("hybrid-ed25519-mldsa44-v1"));

        // Wrong passphrase must fail.
        assert!(decrypt_key_file(&path, "wrong-passphrase").is_err());
        assert!(decrypt_key_file(&path, "").is_err());

        // Correct passphrase round-trips cleanly.
        let decrypted = decrypt_key_file(&path, passphrase).expect("decrypt hybrid key");
        let parsed = KeyFileV2::parse_json(&decrypted).expect("parse decrypted v2 json");
        let restored = parsed.to_signing_key();

        assert_eq!(restored.ed25519_seed(), sk.ed25519_seed());
        assert_eq!(
            restored.mldsa44_seed().expect("hybrid").as_slice(),
            sk.mldsa44_seed().expect("hybrid").as_slice()
        );
        assert_eq!(restored.public_key(), sk.public_key());

        let msg = b"creg-keygen-encrypted-roundtrip";
        let sig = restored.sign(msg);
        sk.public_key()
            .verify(msg, &sig, VerifyMode::Strict)
            .expect("decrypted hybrid key verifies");
    }

    #[test]
    fn hybrid_key_file_refuses_in_repo_path() {
        let root = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(root.path().join(".git")).expect("fake git");
        let nested = root.path().join("ops");
        std::fs::create_dir(&nested).expect("ops dir");
        let key_path = nested.join("witness.hybrid.key");
        let sk = SigningKey::generate(SignatureScheme::HybridEd25519MlDsa44V1, &mut OsRng);

        let err = write_hybrid_key_file(&key_path, &sk, "").expect_err("must refuse in-repo path");
        assert!(err.to_string().contains("git worktree"));
        assert!(!key_path.exists());
    }

    #[test]
    fn hybrid_keygen_summary_prints_ed25519_mldsa_fingerprint_key_id_and_no_eth_address() {
        let sk = SigningKey::generate(SignatureScheme::HybridEd25519MlDsa44V1, &mut OsRng);
        let pubkey = sk.public_key();
        let ed_pk_hex = hex::encode(pubkey.ed25519_bytes());
        let mldsa_pk = pubkey.mldsa44_bytes().expect("hybrid mldsa44 public key");
        let mldsa_fp = common::sha256_hex(&mldsa_pk);
        let key_id = pubkey.key_id();

        assert_eq!(ed_pk_hex.len(), 64);
        assert_eq!(mldsa_pk.len(), 1312);

        for role in KEYGEN_ROLES {
            let key_path = PathBuf::from(format!("/var/tmp/creg-test/{role}.hybrid.key"));
            let summary = format_hybrid_keygen_summary(role, &key_path, &pubkey);

            assert!(summary.contains(role));
            assert!(summary.contains("hybrid-ed25519-mldsa44-v1"));
            assert!(summary.contains(&format!("key file v{KEYFILE_V2_VERSION}")));
            assert!(summary.contains(&key_path.display().to_string()));
            assert!(summary.contains(&ed_pk_hex));
            assert!(summary.contains(&mldsa_fp));
            assert!(summary.contains("(1312 bytes)"));
            assert!(summary.contains(&format!("Key ID: {key_id}")));
            assert!(summary.contains("creg publish"));
            assert!(summary.contains("creg witness"));
            assert!(summary.contains("creg-node"));
            assert!(!summary.contains("ETH address"));
            assert!(!summary.contains("0x"));
        }
    }
}
