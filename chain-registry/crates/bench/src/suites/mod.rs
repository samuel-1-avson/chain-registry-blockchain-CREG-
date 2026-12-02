//! Benchmark suites.
//!
//! Each suite measures one layer of the system and records its own correctness
//! checks. `run_selected` is the single entry point so the CLI and future CI
//! jobs agree on what "all suites" means.

pub mod chain;
pub mod consensus;
pub mod crypto;
pub mod key_strength;
pub mod network;
pub mod pipeline;
pub mod system;
pub mod threshold;

use crate::Ctx;

/// Every suite name, in run order (cheap/stable first).
pub const ALL: &[&str] = &[
    "system",
    "crypto",
    "key_strength",
    "threshold",
    "chain",
    "consensus",
    "pipeline",
    "network",
];

/// One-line description per suite, for `creg-bench list` and docs.
pub fn describe() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "system",
            "disk write/read throughput, available parallelism",
        ),
        (
            "crypto",
            "sha256, ed25519, hybrid ML-DSA, AES-256-GCM, ECDH, PBKDF2",
        ),
        (
            "key_strength",
            "RNG entropy quality, KDF work factor, reference parameters",
        ),
        (
            "threshold",
            "Shamir split/reconstruct, 3-of-5 package encrypt/decrypt",
        ),
        (
            "chain",
            "tx hash/encode, block hash/encode, Merkle tree and proofs",
        ),
        (
            "consensus",
            "full PBFT rounds at 4/7/10/50/100 validators, signature verification",
        ),
        (
            "pipeline",
            "1,000-tx block assembly + Merkle + hash + PBFT round, derived TPS",
        ),
        (
            "network",
            "loopback TCP RTT/connect/bulk, optional HTTP latency",
        ),
    ]
}

pub fn run_selected(ctx: &mut Ctx, names: &[String]) -> anyhow::Result<()> {
    let selected: Vec<String> = if names.is_empty() {
        ALL.iter().map(|s| s.to_string()).collect()
    } else {
        for name in names {
            anyhow::ensure!(
                ALL.contains(&name.as_str()),
                "unknown suite '{}' (available: {})",
                name,
                ALL.join(", ")
            );
        }
        names.to_vec()
    };

    for name in selected {
        eprintln!("[creg-bench] running suite: {}", name);
        match name.as_str() {
            "system" => system::run(ctx),
            "crypto" => crypto::run(ctx),
            "key_strength" => key_strength::run(ctx),
            "threshold" => threshold::run(ctx),
            "chain" => chain::run(ctx),
            "consensus" => consensus::run(ctx),
            "pipeline" => pipeline::run(ctx),
            "network" => network::run(ctx),
            other => anyhow::bail!("suite '{}' is listed but not dispatched", other),
        }
    }

    Ok(())
}
