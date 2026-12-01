use std::env;

/// Hex length of an ADR-017 hybrid public key: 32 + 1,312 bytes.
const HYBRID_PUBLIC_KEY_HEX_LEN: usize = 2 * 1_344;

/// Public R7 testnet chain-spec signing key (Ed25519, hex). This is
/// public data — it is printed in the signed spec itself and pinned in
/// `.github/workflows/release-binaries.yml`. Defaulting to it makes a
/// plain `cargo build` produce a client that can verify the public
/// testnet out of the box (F-02). Builds for another network set
/// `CREG_SPEC_SIGNING_PUBKEY` to their own key, or to an explicitly
/// empty value to build with no pin (verification then fails closed).
const DEFAULT_SPEC_SIGNING_PUBKEY: &str =
    "3fe87833177b04b0a18600eace041692a35fb2b85f6e14e6734d894a0fd61c01";

fn main() {
    // The resolver embeds the spec-signing public key at compile time when set.
    // Track changes here so rotating the pinned key rebuilds resolver crates.
    println!("cargo:rerun-if-env-changed=CREG_SPEC_SIGNING_PUBKEY");
    println!("cargo:rerun-if-env-changed=CREG_SPEC_HYBRID_SIGNING_PUBKEY");

    match env::var("CREG_SPEC_SIGNING_PUBKEY") {
        // Explicitly empty: build with no pin.
        Ok(raw) if raw.trim().is_empty() => {}
        Ok(raw) => {
            let key = raw.trim().trim_start_matches("0x");
            if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                panic!("CREG_SPEC_SIGNING_PUBKEY must be exactly 32 bytes of hexadecimal");
            }
            println!("cargo:rustc-env=CREG_SPEC_SIGNING_PUBKEY={key}");
        }
        // Unset: pin the public testnet key by default.
        Err(_) => {
            println!("cargo:rustc-env=CREG_SPEC_SIGNING_PUBKEY={DEFAULT_SPEC_SIGNING_PUBKEY}");
        }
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
