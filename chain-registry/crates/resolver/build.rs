use std::env;

/// Hex length of an ADR-017 hybrid public key: 32 + 1,312 bytes.
const HYBRID_PUBLIC_KEY_HEX_LEN: usize = 2 * 1_344;

fn main() {
    // The resolver embeds the spec-signing public key at compile time when set.
    // Track changes here so rotating the pinned key rebuilds resolver crates.
    println!("cargo:rerun-if-env-changed=CREG_SPEC_SIGNING_PUBKEY");
    println!("cargo:rerun-if-env-changed=CREG_SPEC_HYBRID_SIGNING_PUBKEY");

    if let Ok(raw) = env::var("CREG_SPEC_SIGNING_PUBKEY") {
        let key = raw.trim().trim_start_matches("0x");
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            panic!("CREG_SPEC_SIGNING_PUBKEY must be exactly 32 bytes of hexadecimal");
        }
        println!("cargo:rustc-env=CREG_SPEC_SIGNING_PUBKEY={key}");
    }

    // ADR-017 §10.10: when pinned, the resolver also requires `.hybrid.sig`.
    // Empty means not pinned.
    if let Some(key) = env::var("CREG_SPEC_HYBRID_SIGNING_PUBKEY")
        .ok()
        .map(|raw| raw.trim().to_ascii_lowercase())
        .filter(|key| !key.is_empty())
    {
        if key.len() != HYBRID_PUBLIC_KEY_HEX_LEN
            || !key.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            panic!("CREG_SPEC_HYBRID_SIGNING_PUBKEY must be exactly 1,344 bytes of hexadecimal");
        }
        println!("cargo:rustc-env=CREG_SPEC_HYBRID_SIGNING_PUBKEY={key}");
    }
}
