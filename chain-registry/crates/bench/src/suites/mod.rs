//! Benchmark suites.
//!
//! Each suite measures one layer of the system and records its own correctness
//! checks. `run_selected` is the single entry point so the CLI and future CI
//! jobs agree on what "all suites" means.

pub mod chain;
pub mod consensus;
pub mod crypto;
#[cfg(feature = "import-suite")]
pub mod import;
pub mod key_strength;
pub mod network;
pub mod package;
pub mod pipeline;
pub mod system;
pub mod threshold;

use crate::Ctx;

/// Every suite name, in run order (cheap/stable first).
///
/// `import` is opt-in: it links the node crate, which builds RocksDB from
/// source and therefore needs a C++ toolchain plus LLVM for bindgen on Windows.
/// Enable it with `--features import-suite` on a machine that has both.
pub fn all_suites() -> Vec<&'static str> {
    let mut suites = vec![
        "system",
        "crypto",
        "key_strength",
        "threshold",
        "chain",
        "package",
        "consensus",
    ];
    #[cfg(feature = "import-suite")]
    suites.push("import");
    suites.extend(["pipeline", "network"]);
    suites
}

/// One-line description per suite, for `creg-bench list` and docs.
pub fn describe() -> Vec<(&'static str, &'static str)> {
    all_suites()
        .into_iter()
        .map(|name| (name, describe_one(name)))
        .collect()
}

fn describe_one(name: &'static str) -> &'static str {
    match name {
        "system" => "disk write/read throughput, available parallelism",
        "crypto" => "sha256, ed25519, hybrid ML-DSA, AES-256-GCM, ECDH, PBKDF2",
        "key_strength" => "RNG entropy quality, KDF work factor, reference parameters",
        "threshold" => "Shamir split/reconstruct, 3-of-5 package encrypt/decrypt",
        "chain" => "tx hash/encode, block hash/encode, Merkle tree and proofs",
        "package" => "publish cost and size: payload hash, manifest, signed message, record encode",
        "consensus" => "full PBFT rounds at 4/7/10/50/100 validators, signature verification",
        "import" => "1,000-tx block validation and storage against a live ChainStore",
        "pipeline" => "1,000-tx block assembly + Merkle + hash + PBFT round, derived TPS",
        "network" => "loopback TCP RTT/connect/bulk, optional HTTP latency",
        _ => "no description",
    }
}

pub fn run_selected(ctx: &mut Ctx, names: &[String]) -> anyhow::Result<()> {
    let available = all_suites();
    let selected: Vec<String> = if names.is_empty() {
        available.iter().map(|s| s.to_string()).collect()
    } else {
        for name in names {
            #[cfg(not(feature = "import-suite"))]
            if name == "import" {
                anyhow::bail!(
                    "suite 'import' needs --features import-suite: it links the node crate, \
                     which builds RocksDB from source and needs LLVM (LIBCLANG_PATH) on Windows"
                );
            }
            anyhow::ensure!(
                available.contains(&name.as_str()),
                "unknown suite '{}' (available: {})",
                name,
                available.join(", ")
            );
        }
        names.to_vec()
    };

    let total = selected.len();
    for (position, name) in selected.into_iter().enumerate() {
        let index = position + 1;
        ctx.emit(crate::events::BenchEvent::SuiteStarted {
            name: name.clone(),
            index,
            total,
        });
        ctx.note(format!("[creg-bench] running suite: {name}"));
        let suite_started = std::time::Instant::now();
        match name.as_str() {
            "system" => system::run(ctx),
            "crypto" => crypto::run(ctx),
            "key_strength" => key_strength::run(ctx),
            "threshold" => threshold::run(ctx),
            "chain" => chain::run(ctx),
            "package" => package::run(ctx),
            "consensus" => consensus::run(ctx),
            "pipeline" => pipeline::run(ctx),
            "network" => network::run(ctx),
            #[cfg(feature = "import-suite")]
            "import" => import::run(ctx),
            #[cfg(not(feature = "import-suite"))]
            "import" => anyhow::bail!(
                "suite 'import' needs --features import-suite: it links the node crate, which \
                 builds RocksDB from source and needs LLVM (LIBCLANG_PATH) on Windows"
            ),
            other => anyhow::bail!("suite '{}' is listed but not dispatched", other),
        }
        let elapsed_ms = suite_started.elapsed().as_secs_f64() * 1000.0;
        ctx.note(format!(
            "[creg-bench] suite {name} finished in {:.1}s",
            elapsed_ms / 1000.0
        ));
        ctx.emit(crate::events::BenchEvent::SuiteFinished {
            name,
            index,
            total,
            elapsed_ms,
        });
    }

    Ok(())
}
