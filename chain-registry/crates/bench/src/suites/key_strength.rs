//! Key strength and randomness quality.
//!
//! Three different things live here and they are deliberately kept apart:
//!
//! * **Measured** — statistical quality of the OS RNG output and the real cost
//!   of a password KDF on this host.
//! * **Modelled** — offline-cracking times derived from that measured cost, with
//!   the assumption written next to every number.
//! * **Reference** — published security levels for the primitives the chain
//!   uses, from the standards that define them.
//!
//! None of it is a certification of this build's implementation.

use crate::{Ctx, KeyStrengthRow, Profile};
use pbkdf2::pbkdf2_hmac;
use rand::{rngs::OsRng, RngCore};
use serde_json::json;
use sha2::Sha256;
use std::hint::black_box;

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;
    rng_quality(ctx);
    kdf_work_factor(ctx, profile);
    reference_parameters(ctx);
}

/// NIST SP 800-90B's most-common-value estimator plus a byte-distribution
/// chi-square, over one 1 MiB OS RNG sample.
fn rng_quality(ctx: &mut Ctx) {
    const SAMPLE_BYTES: usize = 1024 * 1024;
    let mut sample = vec![0u8; SAMPLE_BYTES];
    let mut rng = OsRng;
    rng.fill_bytes(&mut sample);

    let mut counts = [0u64; 256];
    for byte in &sample {
        counts[*byte as usize] += 1;
    }

    let total = sample.len() as f64;
    let shannon: f64 = counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let p = *count as f64 / total;
            -p * p.log2()
        })
        .sum();

    let max_p = counts
        .iter()
        .map(|count| *count as f64 / total)
        .fold(0.0f64, f64::max);
    let min_entropy = -max_p.log2();

    let expected = total / 256.0;
    let chi_square: f64 = counts
        .iter()
        .map(|count| {
            let diff = *count as f64 - expected;
            diff * diff / expected
        })
        .sum();

    ctx.scalar(
        "key_strength",
        "rng_min_entropy",
        "bits/byte",
        min_entropy,
        json!({"sample_bytes": SAMPLE_BYTES, "estimator": "NIST SP 800-90B most-common-value"}),
    );
    ctx.scalar(
        "key_strength",
        "rng_shannon_entropy",
        "bits/byte",
        shannon,
        json!({"sample_bytes": SAMPLE_BYTES, "estimator": "byte-frequency Shannon"}),
    );
    ctx.scalar(
        "key_strength",
        "rng_chi_square",
        "chi2",
        chi_square,
        json!({"degrees_of_freedom": 255, "uniform_expectation": 255.0}),
    );

    // 7.9 bits/byte leaves room for sampling noise; a real RNG defect shows up
    // far below this, not a hair under 8.
    ctx.check(
        "key_strength",
        "rng_min_entropy_above_7_9",
        min_entropy >= 7.9,
        format!("{:.4} bits/byte over {} bytes", min_entropy, SAMPLE_BYTES),
    );

    // For df = 255 the 1%..99% band is roughly 196..310; outside means the
    // byte distribution is not uniform.
    let chi_ok = (196.0..=310.0).contains(&chi_square);
    ctx.check(
        "key_strength",
        "rng_byte_distribution_uniform",
        chi_ok,
        format!("chi-square {:.1} (df 255, accepted 196..310)", chi_square),
    );
}

fn kdf_work_factor(ctx: &mut Ctx, profile: Profile) {
    let rounds: u32 = profile.iters(100_000, 600_000) as u32;
    let mut derived = [0u8; 32];
    let stats = ctx.time(
        "key_strength",
        "kdf_cost_per_derivation",
        1,
        profile.samples(3, 5),
        || {
            pbkdf2_hmac::<Sha256>(b"bench-input", b"bench-salt", rounds, &mut derived);
            black_box(&derived);
        },
    );
    let name = format!("pbkdf2_sha256_{}k", rounds / 1000);
    ctx.annotate(json!({
        "algorithm": "pbkdf2-hmac-sha256",
        "iterations": rounds,
        "metric_alias": name
    }));

    let per_core = 1e9 / stats.mean.max(f64::MIN_POSITIVE);
    // Stated multiple, not a hardware claim: GPU/ASIC farms are commonly one to
    // three orders of magnitude faster than one CPU core at PBKDF2.
    let farm_multiplier = 1_000.0;
    let farm_rate = per_core * farm_multiplier;
    const SECONDS_PER_YEAR: f64 = 31_557_600.0;

    let years_for = |space: f64| space / farm_rate / SECONDS_PER_YEAR;

    ctx.push_model(
        "offline_guess_rate_single_core",
        "guesses/s",
        per_core,
        format!(
            "measured PBKDF2-HMAC-SHA256 ({} iterations, {:.1} ms/derivation) on one core",
            rounds,
            stats.mean / 1e6
        ),
    );
    ctx.push_model(
        "offline_guess_rate_farm",
        "guesses/s",
        farm_rate,
        format!("{}x the measured single-core rate", farm_multiplier),
    );
    ctx.push_model(
        "exhaust_8_char_lowercase",
        "years",
        years_for(26f64.powi(8)),
        "26^8 = 2.09e11 candidates at the modelled farm rate",
    );
    ctx.push_model(
        "exhaust_12_char_alnum",
        "years",
        years_for(62f64.powi(12)),
        "62^12 = 3.23e21 candidates at the modelled farm rate",
    );
    ctx.push_model(
        "brute_force_128_bit_key",
        "years",
        years_for(2f64.powi(128)),
        "2^128 candidates at the modelled farm rate",
    );

    let enforced = profile == Profile::Full;
    let passed = !enforced || rounds >= 600_000;
    ctx.check(
        "key_strength",
        "kdf_rounds_meet_owasp_floor",
        passed,
        if enforced {
            format!(
                "{} iterations (OWASP 2023 floor for PBKDF2-HMAC-SHA256: 600,000)",
                rounds
            )
        } else {
            format!(
                "{} iterations in the quick profile; the 600,000 floor is enforced by --profile full",
                rounds
            )
        },
    );
}

fn reference_parameters(ctx: &mut Ctx) {
    let rows = vec![
        KeyStrengthRow {
            algorithm: "Ed25519".into(),
            key_or_digest_bits: 256,
            classical_bits: 128,
            quantum: "broken by Shor (no post-quantum security)".into(),
            notes: "64-byte signature, deterministic signing (RFC 8032)".into(),
            source: "RFC 8032; NIST SP 800-57 Pt1 Rev5".into(),
        },
        KeyStrengthRow {
            algorithm: "ML-DSA-44".into(),
            key_or_digest_bits: 256,
            classical_bits: 128,
            quantum: "designed for post-quantum security (FIPS 204 category 2)".into(),
            notes: "1312-byte public key, 2420-byte signature".into(),
            source: "FIPS 204".into(),
        },
        KeyStrengthRow {
            algorithm: "Hybrid Ed25519 + ML-DSA-44".into(),
            key_or_digest_bits: 512,
            classical_bits: 128,
            quantum: "at least the ML-DSA-44 component, since both must verify".into(),
            notes: "1344-byte public key, 2484-byte signature; ADR-017 hybrid scheme".into(),
            source: "FIPS 204; RFC 8032; ADR-017".into(),
        },
        KeyStrengthRow {
            algorithm: "AES-256-GCM".into(),
            key_or_digest_bits: 256,
            classical_bits: 256,
            quantum: "Grover bound ~128 bits, with impractical memory requirements".into(),
            notes: "AEAD used for shielded packages and threshold content".into(),
            source: "FIPS 197; NIST SP 800-38D".into(),
        },
        KeyStrengthRow {
            algorithm: "SHA-256".into(),
            key_or_digest_bits: 256,
            classical_bits: 128,
            quantum: "preimage ~128 bits under Grover; collision resistance weaker under BHT"
                .into(),
            notes: "classical level shown is collision resistance (preimage is 256)".into(),
            source: "FIPS 180-4".into(),
        },
        KeyStrengthRow {
            algorithm: "secp256k1 ECDH".into(),
            key_or_digest_bits: 256,
            classical_bits: 128,
            quantum: "broken by Shor (no post-quantum security)".into(),
            notes: "wraps threshold-encryption key shares (ECIES)".into(),
            source: "SEC 2; NIST SP 800-57 Pt1 Rev5".into(),
        },
        KeyStrengthRow {
            algorithm: "X25519".into(),
            key_or_digest_bits: 255,
            classical_bits: 128,
            quantum: "broken by Shor (no post-quantum security)".into(),
            notes: "ECDH for shielded package keys".into(),
            source: "RFC 7748".into(),
        },
        KeyStrengthRow {
            algorithm: "Shamir 3-of-5 share split".into(),
            key_or_digest_bits: 256,
            classical_bits: 256,
            quantum: "information-theoretic: fewer than 3 shares reveal nothing".into(),
            notes: "secret-splitting, not encryption; no computational assumption".into(),
            source: "Shamir 1979".into(),
        },
    ];

    for row in rows {
        ctx.push_key_strength(row);
    }
}
