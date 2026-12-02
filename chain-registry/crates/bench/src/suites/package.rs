//! Package publication: what a publisher pays to describe, sign and encode a
//! package, and what the chain stores for it.
//!
//! The payload itself never goes on chain. A record carries its SHA-256, an
//! IPFS CID, the manifest and the publisher's authorization, so the costs that
//! matter are hashing the payload, building and signing the authorization
//! message, and encoding the record. Sizes are recorded beside times because a
//! record that grows with manifest entries is a bandwidth and storage cost even
//! when it is cheap to compute.
//!
//! Scope: publisher-side and pure verification. The HTTP admission orchestration
//! (IPFS fetch, YARA, staking RPC) is not measured here; the import suite covers
//! the per-transaction validation that follows.

use crate::Ctx;
use common::{ChainRecord, PackageId, PackageManifest};
use ed25519_dalek::{Signer, Verifier};
use serde_json::json;

fn manifest(entries: usize) -> PackageManifest {
    PackageManifest {
        allowed_network_hosts: (0..entries)
            .map(|index| format!("host-{index}.example.com"))
            .collect(),
        allowed_fs_writes: (0..entries)
            .map(|index| format!("/tmp/pkg-{index}"))
            .collect(),
        spawns_processes: entries > 0,
        allowed_process_spawns: (0..entries)
            .map(|index| format!("tool-{index}"))
            .collect(),
        description: Some("benchmark package manifest".into()),
    }
}

fn record(entries: usize) -> ChainRecord {
    ChainRecord {
        id: PackageId::new("npm", format!("bench-package-{entries}"), "1.0.0"),
        content_hash: "a".repeat(64),
        ipfs_cid: format!("bafybenchpkg{entries:04}"),
        publisher_pubkey: "b".repeat(64),
        published_at: chrono::Utc::now(),
        manifest: Some(manifest(entries)),
        ..Default::default()
    }
}

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;
    let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);

    // Record shape and cost as the declared manifest grows.
    let mut sizes = Vec::new();
    for entries in [1usize, 10, 100] {
        let rec = record(entries);
        let encoded = serde_json::to_vec(&rec).expect("record encodes to JSON");
        sizes.push((entries, encoded.len()));

        ctx.scalar(
            "package",
            &format!("record_json_bytes_{entries}"),
            "bytes",
            encoded.len() as f64,
            json!({ "manifest_entries": entries, "note": "serialized ChainRecord as the chain stores it" }),
        );
        ctx.time(
            "package",
            &format!("record_encode_{entries}"),
            profile.iters(20, 200),
            profile.samples(5, 10),
            || {
                let bytes =
                    serde_json::to_vec(std::hint::black_box(&rec)).expect("record encodes");
                std::hint::black_box(bytes);
            },
        );
        ctx.time(
            "package",
            &format!("record_decode_{entries}"),
            profile.iters(20, 200),
            profile.samples(5, 10),
            || {
                let decoded: ChainRecord =
                    serde_json::from_slice(std::hint::black_box(&encoded)).expect("record decodes");
                std::hint::black_box(decoded);
            },
        );
    }

    // Payload hashing: the publisher's cost is linear in bytes and independent
    // of everything else measured here.
    for (label, bytes) in [
        ("1kib", 1024usize),
        ("1mib", 1024 * 1024),
        ("10mib", 10 * 1024 * 1024),
    ] {
        let payload = vec![0xABu8; bytes];
        ctx.time(
            "package",
            &format!("content_sha256_{label}"),
            profile.iters(5, 60),
            profile.samples(5, 8),
            || {
                std::hint::black_box(common::sha256_hex(std::hint::black_box(&payload)));
            },
        );
        ctx.annotate(json!({ "payload_bytes": bytes, "note": "payload is hashed, never published on chain" }));
    }

    // Manifest: encode + hash, the input to the signed message.
    let manifest_100 = manifest(100);
    let manifest_bytes = serde_json::to_vec(&manifest_100).expect("manifest encodes");
    ctx.scalar(
        "package",
        "manifest_json_bytes_100",
        "bytes",
        manifest_bytes.len() as f64,
        json!({ "manifest_entries": 100 }),
    );
    ctx.time(
        "package",
        "manifest_encode_hash_100",
        profile.iters(20, 200),
        profile.samples(5, 10),
        || {
            let bytes = serde_json::to_vec(std::hint::black_box(&manifest_100))
                .expect("manifest encodes");
            std::hint::black_box(common::sha256_hex(std::hint::black_box(&bytes)));
        },
    );

    // The authorization message a publisher signs, and the signature itself.
    let rec = record(100);
    let manifest_hash = common::sha256_hex(&manifest_bytes);
    let publisher_address = format!("0x{}", "c".repeat(40));
    let message_for = |record: &ChainRecord| {
        common::publish_signature_message_v2(
            "creg-testnet-1",
            "0x0000000000000000000000000000000000000001",
            &record.id,
            &record.content_hash,
            &"3".repeat(64),
            &manifest_hash,
            &record.publisher_pubkey,
            &publisher_address,
            "npm/bench-package-100",
            "bench-nonce-1",
            1_700_000_000,
            1_700_000_600,
        )
    };
    let message = message_for(&rec);
    ctx.scalar(
        "package",
        "publish_message_bytes",
        "bytes",
        message.len() as f64,
        json!({ "note": "v2 authorization message the publisher signs" }),
    );
    let build = ctx.time(
        "package",
        "publish_message_build",
        profile.iters(50, 500),
        profile.samples(5, 10),
        || {
            std::hint::black_box(message_for(std::hint::black_box(&rec)));
        },
    );
    let signature = signing.sign(message.as_bytes());
    let sign = ctx.time(
        "package",
        "publish_sign_ed25519",
        profile.iters(20, 200),
        profile.samples(5, 10),
        || {
            std::hint::black_box(signing.sign(std::hint::black_box(message.as_bytes())));
        },
    );
    ctx.time(
        "package",
        "publish_verify_ed25519",
        profile.iters(20, 200),
        profile.samples(5, 10),
        || {
            std::hint::black_box(
                signing
                    .verifying_key()
                    .verify(std::hint::black_box(message.as_bytes()), std::hint::black_box(&signature))
                    .is_ok(),
            );
        },
    );

    // Hybrid: Ed25519 + ML-DSA-44 over the same message. This is what votes
    // and publisher authorizations must carry once a HybridOnly height is
    // active, so its cost and size belong next to the classical path.
    let hybrid = common::crypto::SigningKey::hybrid_from_seeds(&[7u8; 32], &[9u8; 32]);
    let hybrid_public = hybrid.public_key();
    let hybrid_signature = hybrid.sign(message.as_bytes());
    ctx.scalar(
        "package",
        "hybrid_public_key_bytes",
        "bytes",
        common::crypto::HYBRID_PUBLIC_KEY_LEN as f64,
        json!({ "scheme": "hybrid-ed25519-mldsa44-v1" }),
    );
    ctx.scalar(
        "package",
        "hybrid_signature_bytes",
        "bytes",
        common::crypto::HYBRID_SIGNATURE_LEN as f64,
        json!({ "note": "added to every authorization and vote under HybridOnly" }),
    );
    ctx.time(
        "package",
        "publish_sign_hybrid",
        profile.iters(3, 10),
        profile.samples(5, 5),
        || {
            std::hint::black_box(hybrid.sign(std::hint::black_box(message.as_bytes())));
        },
    );
    ctx.time(
        "package",
        "publish_verify_hybrid",
        profile.iters(3, 10),
        profile.samples(5, 5),
        || {
            std::hint::black_box(
                hybrid_public
                    .verify(
                        std::hint::black_box(message.as_bytes()),
                        std::hint::black_box(&hybrid_signature),
                        common::crypto::VerifyMode::Strict,
                    )
                    .is_ok(),
            );
        },
    );

    // Encode of the record is the last publisher-side step before the request
    // leaves; summing the three gives a per-publish preparation rate.
    let encode = ctx.time(
        "package",
        "publish_record_encode",
        profile.iters(20, 200),
        profile.samples(5, 10),
        || {
            let bytes = serde_json::to_vec(std::hint::black_box(&rec)).expect("record encodes");
            std::hint::black_box(bytes);
        },
    );
    let total_ns = build.median + sign.median + encode.median;
    ctx.scalar(
        "package",
        "publish_prepare_per_sec",
        "publishes/s",
        1e9 / total_ns.max(1.0),
        json!({
            "note": "message build + Ed25519 sign + record encode, excluding payload hashing",
            "components_ns": {
                "message_build": build.median,
                "sign": sign.median,
                "record_encode": encode.median
            }
        }),
    );

    // Correctness: decode returns the same record, the signature verifies, and
    // record size does not shrink as the manifest grows.
    let decoded: ChainRecord = serde_json::from_slice(
        &serde_json::to_vec(&rec).expect("record encodes"),
    )
    .expect("record decodes");
    ctx.check(
        "package",
        "record_decode_roundtrip",
        decoded.id == rec.id && decoded.content_hash == rec.content_hash,
        "decoded record keeps its id and content hash",
    );
    ctx.check(
        "package",
        "publish_signature_verifies",
        signing
            .verifying_key()
            .verify(message.as_bytes(), &signature)
            .is_ok(),
        "the authorization signature verifies against the publisher key",
    );
    ctx.check(
        "package",
        "hybrid_signature_verifies",
        hybrid_public
            .verify(
                message.as_bytes(),
                &hybrid_signature,
                common::crypto::VerifyMode::Strict,
            )
            .is_ok(),
        "Ed25519 + ML-DSA-44 signature verifies under strict mode",
    );
    ctx.check(
        "package",
        "record_size_tracks_manifest",
        sizes[2].1 > sizes[1].1 && sizes[1].1 >= sizes[0].1,
        format!(
            "record bytes: 1 entry {}, 10 entries {}, 100 entries {}",
            sizes[0].1, sizes[1].1, sizes[2].1
        ),
    );
}
