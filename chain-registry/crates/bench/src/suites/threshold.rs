//! Threshold encryption: Shamir splitting plus the real package wrap/unwrap
//! path (`ThresholdEncryption::encrypt_package` / `decrypt_with_shares`).

use crate::{Ctx, Profile};
use serde_json::json;
use std::hint::black_box;
use threshold_encryption::{ShamirSecretSharing, ThresholdEncryption};

const THRESHOLD: u8 = 3;
const TOTAL: u8 = 5;

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;
    shamir(ctx, profile);
    package(ctx, profile);
}

fn shamir(ctx: &mut Ctx, profile: Profile) {
    let sss = ShamirSecretSharing::new(THRESHOLD, TOTAL);
    let master_seed = [0x5Au8; 32];

    ctx.time(
        "threshold",
        "shamir_split_3of5",
        profile.iters(2_000, 10_000),
        profile.samples(15, 40),
        || {
            black_box(
                sss.split_secret(black_box(&master_seed))
                    .expect("split must succeed"),
            );
        },
    );
    ctx.annotate(json!({"threshold": THRESHOLD, "total": TOTAL, "seed_bytes": 32}));

    let shares = sss
        .split_secret(&master_seed)
        .expect("split must succeed for the source sample");

    ctx.time(
        "threshold",
        "shamir_reconstruct_3of5",
        profile.iters(2_000, 10_000),
        profile.samples(15, 40),
        || {
            black_box(
                sss.reconstruct_secret(black_box(&shares[..THRESHOLD as usize]))
                    .expect("reconstruct must succeed"),
            );
        },
    );
    ctx.annotate(json!({"threshold": THRESHOLD, "total": TOTAL}));

    let reconstructed = sss
        .reconstruct_secret(&shares[..THRESHOLD as usize])
        .expect("reconstruct must succeed");
    ctx.check(
        "threshold",
        "shamir_roundtrip_matches",
        reconstructed == master_seed,
        "reconstructing from 3 of 5 shares must return the original 32-byte seed",
    );
    ctx.check(
        "threshold",
        "shamir_below_threshold_rejected",
        sss.reconstruct_secret(&shares[..2]).is_err(),
        "2 of 5 shares must not reconstruct the seed",
    );
}

fn package(ctx: &mut Ctx, profile: Profile) {
    use k256::{elliptic_curve::sec1::ToEncodedPoint, SecretKey};
    use rand::rngs::OsRng;

    let threshold_encryption = ThresholdEncryption::new(THRESHOLD, TOTAL).expect("valid 3-of-5");

    let mut validator_public_keys: Vec<Vec<u8>> = Vec::with_capacity(TOTAL as usize);
    let mut validator_private_keys: Vec<[u8; 32]> = Vec::with_capacity(TOTAL as usize);
    for _ in 0..TOTAL {
        let keypair = SecretKey::random(&mut OsRng);
        validator_public_keys.push(
            keypair
                .public_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        );
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(keypair.to_bytes().as_slice());
        validator_private_keys.push(bytes);
    }

    let content = vec![0x42u8; 1024];

    ctx.time(
        "threshold",
        "threshold_encrypt_1kib",
        profile.iters(50, 250),
        profile.samples(10, 30),
        || {
            black_box(
                threshold_encryption
                    .encrypt_package(black_box(&content), &validator_public_keys)
                    .expect("encrypt"),
            );
        },
    );
    ctx.annotate(json!({
        "threshold": THRESHOLD,
        "total": TOTAL,
        "payload_bytes": 1024,
        "wrap": "secp256k1-ecies"
    }));

    let encrypted = threshold_encryption
        .encrypt_package(&content, &validator_public_keys)
        .expect("encrypt source sample");

    let decryption_shares: Vec<_> = (0..THRESHOLD as usize)
        .map(|index| {
            let share_index = (index + 1) as u8;
            let wrapped = encrypted
                .encrypted_shares
                .get(&share_index)
                .expect("wrapped share present");
            threshold_encryption
                .decrypt_share(wrapped, &validator_private_keys[index])
                .expect("share unwrap")
        })
        .collect();

    ctx.time(
        "threshold",
        "threshold_share_unwrap",
        profile.iters(200, 1_000),
        profile.samples(10, 30),
        || {
            let wrapped = encrypted
                .encrypted_shares
                .get(&1)
                .expect("wrapped share present");
            black_box(
                threshold_encryption
                    .decrypt_share(black_box(wrapped), &validator_private_keys[0])
                    .expect("share unwrap"),
            );
        },
    );
    ctx.annotate(json!({"wrap": "secp256k1-ecies"}));

    ctx.time(
        "threshold",
        "threshold_decrypt_1kib",
        profile.iters(50, 250),
        profile.samples(10, 30),
        || {
            black_box(
                threshold_encryption
                    .decrypt_with_shares(black_box(&encrypted), black_box(&decryption_shares))
                    .expect("decrypt"),
            );
        },
    );
    ctx.annotate(json!({
        "threshold": THRESHOLD,
        "shares_used": THRESHOLD,
        "payload_bytes": 1024
    }));

    let recovered = threshold_encryption
        .decrypt_with_shares(&encrypted, &decryption_shares)
        .expect("decrypt source sample");
    ctx.check(
        "threshold",
        "threshold_roundtrip_matches",
        recovered == content,
        "3-of-5 decrypt must return the original 1 KiB payload",
    );
}
