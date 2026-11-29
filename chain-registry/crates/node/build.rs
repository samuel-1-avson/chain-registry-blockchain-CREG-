use std::env;

/// Hex length of an ADR-017 hybrid public key: 32 + 1,312 bytes.
const HYBRID_PUBLIC_KEY_HEX_LEN: usize = 2 * 1_344;

fn main() {
    // The node embeds the spec-signing public key at compile time. Tracking the
    // environment variable here is essential: changing the operator's key must
    // invalidate Cargo's fingerprint and rebuild the binary instead of silently
    // reusing an older pinned key.
    println!("cargo:rerun-if-env-changed=CREG_SPEC_SIGNING_PUBKEY");
    println!("cargo:rerun-if-env-changed=CREG_SPEC_HYBRID_SIGNING_PUBKEY");
    println!("cargo:rerun-if-env-changed=CREG_PRODUCTION");

    if let Ok(raw) = env::var("CREG_SPEC_SIGNING_PUBKEY") {
        let key = raw.trim().trim_start_matches("0x");
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            panic!("CREG_SPEC_SIGNING_PUBKEY must be exactly 32 bytes of hexadecimal");
        }
        // Normalize the value embedded by rustc so a leading `0x` in an
        // operator environment cannot produce a different binary policy.
        println!("cargo:rustc-env=CREG_SPEC_SIGNING_PUBKEY={key}");
    }

    // ADR-017 §10.10: the hybrid chain-spec key. When pinned, the node also
    // requires the spec's detached `.hybrid.sig`. Empty means not pinned, so
    // build pipelines can pass the variable before the ceremony.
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

    // Keep --version and startup diagnostics aligned with the release tag.
    // Local builds use the package version; release CI supplies the tag.
    let version =
        env::var("CREG_RELEASE_VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string());
    println!(
        "cargo:rustc-env=CREG_EFFECTIVE_VERSION={}",
        version.trim_start_matches('v')
    );
    println!("cargo:rerun-if-env-changed=CREG_RELEASE_VERSION");
}
