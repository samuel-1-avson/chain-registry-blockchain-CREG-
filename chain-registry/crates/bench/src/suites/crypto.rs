//! Primitive costs: hashing, classical and hybrid post-quantum signatures,
//! AEAD, key agreement and password derivation.
//!
//! These are the operations every other layer pays for, so they are measured
//! directly rather than inferred from a higher-level run.

use crate::{Ctx, Profile};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use common::crypto::{SignatureScheme, VerifyMode};
use rand::rngs::OsRng;
use serde_json::json;
use std::hint::black_box;

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;
    hash(ctx, profile);
    ed25519(ctx, profile);
    hybrid(ctx, profile);
    aead(ctx, profile);
    key_agreement(ctx, profile);
    password_kdf(ctx, profile);
}

fn hash(ctx: &mut Ctx, profile: Profile) {
    let small = vec![0xA5u8; 1024];
    ctx.time(
        "crypto",
        "sha256_1kib",
        profile.iters(20_000, 100_000),
        profile.samples(20, 50),
        || {
            black_box(common::sha256(black_box(small.as_slice())));
        },
    );
    ctx.annotate(json!({"algorithm": "sha256", "payload_bytes": 1024}));

    let large = vec![0x5Au8; 1024 * 1024];
    ctx.time(
        "crypto",
        "sha256_1mib",
        profile.iters(50, 200),
        profile.samples(10, 30),
        || {
            black_box(common::sha256(black_box(large.as_slice())));
        },
    );
    ctx.annotate(json!({"payload_bytes": 1_048_576}));

    ctx.throughput(
        "crypto",
        "sha256_bulk",
        profile.iters(5, 20),
        profile.samples(5, 10),
        || {
            black_box(common::sha256(black_box(large.as_slice())));
            large.len()
        },
    );
    ctx.annotate(json!({"payload_bytes": 1_048_576}));
}

fn ed25519(ctx: &mut Ctx, profile: Profile) {
    let signing = common::crypto::SigningKey::generate(SignatureScheme::Ed25519, &mut OsRng);
    let public = signing.public_key();
    let message = [0x11u8; 64];
    let signature = signing.sign(&message);

    ctx.time(
        "crypto",
        "ed25519_keygen",
        profile.iters(500, 2_000),
        profile.samples(10, 25),
        || {
            black_box(common::crypto::SigningKey::generate(
                SignatureScheme::Ed25519,
                &mut OsRng,
            ));
        },
    );
    ctx.annotate(json!({"scheme": "ed25519", "key_bits": 256, "seed_bytes": 32}));

    ctx.time(
        "crypto",
        "ed25519_sign",
        profile.iters(2_000, 10_000),
        profile.samples(15, 40),
        || {
            black_box(signing.sign(black_box(&message)));
        },
    );
    ctx.annotate(json!({"scheme": "ed25519", "message_bytes": 64}));

    ctx.time(
        "crypto",
        "ed25519_verify",
        profile.iters(1_000, 5_000),
        profile.samples(15, 40),
        || {
            let outcome = public.verify(
                black_box(&message),
                black_box(&signature),
                VerifyMode::Strict,
            );
            // `verify` returns `()`, so black_box the outcome rather than a unit
            // value (clippy::unit_arg) while still keeping the call alive.
            black_box(outcome.is_ok());
        },
    );
    ctx.annotate(json!({"scheme": "ed25519", "mode": "strict"}));

    // The reject path is the one an attacker drives; it must not be cheaper to
    // run than the accept path by accident.
    let mut tampered = message;
    tampered[0] ^= 0xFF;
    ctx.time(
        "crypto",
        "ed25519_verify_reject",
        profile.iters(1_000, 5_000),
        profile.samples(10, 30),
        || {
            let _ = public.verify(
                black_box(&tampered),
                black_box(&signature),
                VerifyMode::Strict,
            );
        },
    );
    ctx.annotate(json!({"scheme": "ed25519", "expected": "reject"}));

    ctx.check(
        "crypto",
        "ed25519_rejects_modified_message",
        public
            .verify(&tampered, &signature, VerifyMode::Strict)
            .is_err(),
        "verification of a modified message must fail",
    );
}

fn hybrid(ctx: &mut Ctx, profile: Profile) {
    let scheme = SignatureScheme::HybridEd25519MlDsa44V1;
    let signing = common::crypto::SigningKey::generate(scheme, &mut OsRng);
    let public = signing.public_key();
    let message = [0x22u8; 64];
    let signature = signing.sign(&message);

    ctx.time(
        "crypto",
        "hybrid_keygen",
        profile.iters(50, 200),
        profile.samples(10, 25),
        || {
            black_box(common::crypto::SigningKey::generate(scheme, &mut OsRng));
        },
    );
    ctx.annotate(json!({
        "scheme": "hybrid-ed25519-mldsa44-v1",
        "key_bits": 512,
        "public_key_bytes": common::crypto::HYBRID_PUBLIC_KEY_LEN,
        "signature_bytes": common::crypto::HYBRID_SIGNATURE_LEN
    }));

    ctx.time(
        "crypto",
        "hybrid_sign",
        profile.iters(50, 500),
        profile.samples(10, 25),
        || {
            black_box(signing.sign(black_box(&message)));
        },
    );
    ctx.annotate(json!({"scheme": "hybrid-ed25519-mldsa44-v1", "message_bytes": 64}));

    ctx.time(
        "crypto",
        "hybrid_verify",
        profile.iters(100, 500),
        profile.samples(10, 25),
        || {
            let outcome = public.verify(
                black_box(&message),
                black_box(&signature),
                VerifyMode::Strict,
            );
            black_box(outcome.is_ok());
        },
    );
    ctx.annotate(json!({"scheme": "hybrid-ed25519-mldsa44-v1"}));

    let mut tampered = message;
    tampered[0] ^= 0xFF;
    ctx.check(
        "crypto",
        "hybrid_rejects_modified_message",
        public
            .verify(&tampered, &signature, VerifyMode::Strict)
            .is_err(),
        "hybrid verification of a modified message must fail",
    );
}

fn aead(ctx: &mut Ctx, profile: Profile) {
    let key_bytes = [0x42u8; 32];
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
    let nonce_bytes = [0x24u8; 12];
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = vec![0x7Au8; 1024];
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_slice())
        .expect("seal must succeed");

    ctx.time(
        "crypto",
        "aes256gcm_seal_1kib",
        profile.iters(20_000, 100_000),
        profile.samples(20, 50),
        || {
            black_box(
                cipher
                    .encrypt(nonce, black_box(plaintext.as_slice()))
                    .expect("seal"),
            );
        },
    );
    ctx.annotate(json!({"algorithm": "aes-256-gcm", "payload_bytes": 1024}));

    ctx.time(
        "crypto",
        "aes256gcm_open_1kib",
        profile.iters(20_000, 100_000),
        profile.samples(20, 50),
        || {
            black_box(
                cipher
                    .decrypt(nonce, black_box(ciphertext.as_slice()))
                    .expect("open"),
            );
        },
    );
    ctx.annotate(json!({"algorithm": "aes-256-gcm", "payload_bytes": 1024}));

    let bulk = vec![0x33u8; 1024 * 1024];
    let bulk_ciphertext = cipher.encrypt(nonce, bulk.as_slice()).expect("seal bulk");
    ctx.throughput(
        "crypto",
        "aes256gcm_seal_bulk",
        profile.iters(10, 50),
        profile.samples(10, 25),
        || {
            let out = cipher
                .encrypt(nonce, black_box(bulk.as_slice()))
                .expect("seal bulk");
            out.len()
        },
    );
    ctx.annotate(json!({"algorithm": "aes-256-gcm", "payload_bytes": 1_048_576}));

    ctx.throughput(
        "crypto",
        "aes256gcm_open_bulk",
        profile.iters(10, 50),
        profile.samples(10, 25),
        || {
            let out = cipher
                .decrypt(nonce, black_box(bulk_ciphertext.as_slice()))
                .expect("open bulk");
            out.len()
        },
    );
    ctx.annotate(json!({"algorithm": "aes-256-gcm", "payload_bytes": 1_048_576}));

    let mut bad = ciphertext.clone();
    bad[0] ^= 0x01;
    ctx.check(
        "crypto",
        "aes256gcm_rejects_tampered_ciphertext",
        cipher.decrypt(nonce, bad.as_slice()).is_err(),
        "a modified ciphertext must fail authentication",
    );
}

fn key_agreement(ctx: &mut Ctx, profile: Profile) {
    use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

    let alice = StaticSecret::random_from_rng(OsRng);
    let bob_public = X25519PublicKey::from(&StaticSecret::random_from_rng(OsRng));

    ctx.time(
        "crypto",
        "x25519_dh",
        profile.iters(1_000, 10_000),
        profile.samples(15, 40),
        || {
            black_box(alice.diffie_hellman(black_box(&bob_public)));
        },
    );
    ctx.annotate(json!({"curve": "x25519", "security_bits": 128}));

    // secp256k1 ECDH is what threshold-encryption uses to wrap key shares.
    use k256::{ecdh::diffie_hellman, elliptic_curve::sec1::ToEncodedPoint, SecretKey};
    let signer = SecretKey::random(&mut OsRng);
    let peer = SecretKey::random(&mut OsRng).public_key();
    let peer_key_bytes = peer.to_encoded_point(true).as_bytes().len();

    ctx.time(
        "crypto",
        "secp256k1_ecdh",
        profile.iters(500, 5_000),
        profile.samples(15, 40),
        || {
            let shared = diffie_hellman(
                black_box(signer.to_nonzero_scalar()),
                black_box(peer.as_affine()),
            );
            black_box(shared.raw_secret_bytes());
        },
    );
    ctx.annotate(json!({
        "curve": "secp256k1",
        "security_bits": 128,
        "compressed_public_key_bytes": peer_key_bytes
    }));
}

fn password_kdf(ctx: &mut Ctx, profile: Profile) {
    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha256;

    // OWASP's current floor for PBKDF2-HMAC-SHA256 is 600_000 iterations; the
    // quick profile uses a sixth of that so it finishes fast. The round count is
    // part of the metric name so a quick result can never be compared against a
    // full one by accident.
    let rounds: u32 = profile.iters(100_000, 600_000) as u32;
    let mut derived = [0u8; 32];
    let name = format!("pbkdf2_sha256_{}k", rounds / 1000);

    let stats = ctx.time("crypto", &name, 1, profile.samples(5, 10), || {
        pbkdf2_hmac::<Sha256>(b"bench-input", b"bench-salt", rounds, &mut derived);
        black_box(&derived);
    });
    ctx.annotate(json!({"algorithm": "pbkdf2-hmac-sha256", "iterations": rounds}));

    // 100 ms per derivation is a widely used interactive-login floor. The
    // quick profile deliberately uses fewer rounds, so the floor is only
    // enforced when the full parameter set was measured.
    let per_derivation_ms = stats.mean / 1e6;
    let enforced = profile == Profile::Full;
    let passed = !enforced || stats.mean >= 100_000_000.0;
    ctx.check(
        "crypto",
        "pbkdf2_meets_100ms_floor",
        passed,
        if enforced {
            format!(
                "{:.0} ms per derivation at {} iterations (floor: 100 ms)",
                per_derivation_ms, rounds
            )
        } else {
            format!(
                "{} iterations in the quick profile ({:.0} ms); floor enforced by --profile full",
                rounds, per_derivation_ms
            )
        },
    );
}
