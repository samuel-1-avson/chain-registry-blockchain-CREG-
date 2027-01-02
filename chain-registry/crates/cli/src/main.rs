// crates/cli/src/main.rs
// `creg` — the main CLI. Wraps the shim logic with a friendly interface.
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod ai_ops;
mod audit;
mod auth;
mod batch;
mod blocks;
mod chain_spec;
mod config_file;
mod diff;
mod doctor;
mod error_help;
mod evidence;
mod evidence_panel;
mod explorer_tui;
mod faucet_client;
mod graph;
mod info;
mod install;
mod intercept;
mod keygen;
mod lockfile;
pub mod lockfile_attestation;
mod multisig;
mod observer;
mod output;
mod policy;
mod profile;
mod publish;
mod recovery;
pub mod registry_proxy;
mod retry;
mod sbom;
mod search;
mod secret_input;
mod stake;
mod supply_chain;
mod testnet;
mod update;
mod validator_candidate;
mod validator_concentration;
mod validator_onboarding;
mod validator_ops;
mod validator_preflight;
mod validator_transition;
mod verify;
mod watch;
mod witness;
mod wizard;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
use colored::Colorize;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "creg",
    version = env!("CREG_EFFECTIVE_VERSION"),
    about = "Chain Registry — decentralised, consensus-verified package management"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Skip chain verification (same as --unverified on any sub-command).
    #[arg(long, global = true)]
    unverified: bool,

    /// Chain node URL to query. Overrides config file.
    #[arg(long, global = true, env = "CREG_NODE_URL")]
    node_url: Option<String>,

    /// gRPC endpoint for package submission. Overrides automatic host:50051 inference.
    #[arg(long, global = true, env = "CREG_GRPC_URL")]
    grpc_url: Option<String>,

    /// Disable colored output.
    #[arg(long, global = true)]
    no_color: bool,

    /// Output format: text (default) or json.
    #[arg(long, global = true, default_value = "text", value_name = "FORMAT")]
    output: OutputFormat,

    /// Require v4 quorum certificates even for packages published below hybrid activation.
    #[arg(long, global = true, env = "CREG_REQUIRE_V4_QUORUM")]
    require_v4_quorum: bool,

    /// Maximum accepted age (in seconds) of the proven chain tip block.
    /// The chain only produces blocks on activity, so an idle network's
    /// tip can be days old; raising this trades freshness for usability.
    #[arg(
        long,
        global = true,
        env = "CREG_MAX_TIP_AGE_SECS",
        value_name = "SECS",
        value_parser = clap::value_parser!(i64).range(1..)
    )]
    max_tip_age_secs: Option<i64>,

    /// Fail when the proven chain tip is older than the freshness limit.
    /// By default an idle chain warns and still reports the verified result
    /// (exit code 3); this makes staleness a hard error.
    #[arg(long, global = true)]
    strict_freshness: bool,
}

fn verify_options_from_cli(cli: &Cli) -> resolver::light_client::VerifyOptions {
    let mut opts = resolver::light_client::VerifyOptions::from_env();
    if cli.require_v4_quorum {
        opts.require_v4_quorum = true;
    }
    if let Some(secs) = cli.max_tip_age_secs {
        opts.max_tip_age_secs = secs;
    }
    opts
}

#[derive(Debug, Clone, clap::ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Commands {
    /// Install a package through the chain registry.
    Install {
        /// Package name and optional version (e.g. express@4.18.0)
        package: String,
        /// Ecosystem: npm | pypi (pip) | cargo | rubygems (gem) | maven
        /// (auto-detected from cwd if omitted)
        #[arg(short, long)]
        ecosystem: Option<String>,
        /// Allow installing unverified (pending-pool) packages with a warning.
        #[arg(long)]
        unverified: bool,
    },

    /// Look up the trust verdict for a package without installing.
    Status {
        package: String,
        #[arg(short, long)]
        ecosystem: Option<String>,
        /// Output raw JSON instead of formatted table.
        #[arg(long)]
        json: bool,
    },

    /// Inspect a validator's current performance_score (for committee selection bias).
    /// Higher score = better demonstrated ability to run verification (resources + reliability).
    Performance {
        /// Validator node id or EVM address
        id: String,
        /// Node API URL (default from CREG_NODE_URL or config)
        #[arg(long, env = "CREG_NODE_URL")]
        node_url: Option<String>,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },

    /// Dump a ChainRecord (verified package on chain).
    /// Pretty-prints the entire raw record (including all fields) plus a focused
    /// committee section showing members with at-finalization-time performance scores.
    ChainRecord {
        /// Package canonical id (e.g. npm:express@4.18.0)
        canonical: String,
        /// Node API URL
        #[arg(long, env = "CREG_NODE_URL")]
        node_url: Option<String>,
        /// Output raw JSON instead of pretty summary
        #[arg(long)]
        json: bool,
    },

    /// Publish a package: validate the tarball and authorization locally, save
    /// and announce it on IPFS, then sign and submit it to the pending pool.
    Publish {
        /// Path to the tarball.
        tarball: std::path::PathBuf,
        /// Path to the package manifest JSON (optional).
        #[arg(short, long)]
        manifest: Option<std::path::PathBuf>,
        /// Path to file containing publisher's Ed25519 private key (hex-encoded).
        /// Defaults to active profile key if omitted.
        #[arg(short, long = "key-file", env = "CREG_KEY_FILE")]
        key: Option<std::path::PathBuf>,
        /// Paths to additional Ed25519 private key files for 2-of-3 multi-sig publishing.
        #[arg(long = "extra-key-file")]
        extra_keys: Vec<std::path::PathBuf>,
        /// Experimental threshold encryption (requires CREG_SHIELDED_PUBLISH_ENABLED on CLI and node).
        #[arg(long, hide = true)]
        shield: bool,
        /// Publisher EVM address with active on-chain stake. The EVM signing
        /// key (CREG_PUBLISHER_EVM_KEY / CREG_PUBLISHER_EVM_SIGNATURE) must
        /// control this address.
        /// Defaults to active profile wallet address if omitted.
        #[arg(long, env = "CREG_PUBLISHER_ADDRESS")]
        publisher_address: Option<String>,
        /// IPFS API URL for upload/pin. Overrides `CREG_IPFS_URL` and config file.
        #[arg(long, env = "CREG_IPFS_URL")]
        ipfs_url: Option<String>,
        /// Ethereum RPC URL for the early on-chain publisher stake preflight
        /// (runs before any IPFS upload; when omitted, SEPOLIA_RPC_URL or
        /// CREG_ETH_RPC is used if set, otherwise the check is skipped with a warning).
        #[arg(long)]
        rpc_url: Option<String>,
        /// Offline signing: produce a signed JSON file instead of
        /// submitting to the node.  Use `creg submit-signed <file>` later.
        #[arg(long)]
        offline: Option<std::path::PathBuf>,
    },

    /// Submit a pre-signed publish request (from `creg publish --offline`).
    SubmitSigned {
        /// Path to the signed JSON file produced by `creg publish --offline`.
        signed_file: std::path::PathBuf,
    },

    /// Social recovery: split a key into Shamir guardian shares or reconstruct it.
    Recovery {
        #[command(subcommand)]
        action: RecoveryAction,
    },

    /// Install the PATH shims so `npm`, `pip`, etc. go through chain-registry.
    SetupShims {
        /// Directory to place shim binaries. Defaults to ~/.local/bin
        #[arg(long)]
        shim_dir: Option<std::path::PathBuf>,
    },

    /// Remove the PATH shims and restore the originals.
    RemoveShims {
        /// Directory the shims were installed into. Defaults to the
        /// standard shim directory (also removes it from PATH on Windows).
        #[arg(long)]
        shim_dir: Option<std::path::PathBuf>,
    },

    /// Show the contents of the local verification cache.
    Cache {
        #[arg(long)]
        clear: bool,
    },

    /// Generate a new keypair for publishing, validator, witness, or log-signer use.
    Keygen {
        /// Role: publisher | validator | witness | log-signer
        #[arg(default_value = "publisher")]
        role: String,
        /// Output file path (defaults to ~/.creg/<role>.key, or ~/.creg/<role>.hybrid.key for hybrid)
        #[arg(short = 'k', long = "key-path")]
        key_path: Option<std::path::PathBuf>,
        /// Signature scheme: ed25519 (default) | hybrid | hybrid-ed25519-mldsa44-v1
        #[arg(long, default_value = "ed25519")]
        scheme: String,
        /// Rotate an existing key instead of generating a fresh one.
        #[arg(long)]
        rotate: bool,
        /// Generate key from a BIP39 mnemonic phrase (12 or 24 words).
        /// If not provided, generates a new random key.
        #[arg(long)]
        mnemonic: bool,
        /// Restore key from an existing BIP39 mnemonic phrase.
        #[arg(long)]
        restore: bool,
        /// File containing the key-encryption passphrase (scripted use;
        /// prompts on the terminal when omitted).
        #[arg(long, value_name = "PATH", conflicts_with = "no_encrypt")]
        passphrase_file: Option<std::path::PathBuf>,
        /// Passphrase reference: `env:VAR` or `file:PATH`.
        #[arg(long, value_name = "env:VAR|file:PATH", conflicts_with = "no_encrypt")]
        passphrase_ref: Option<String>,
        /// Save the generated key without passphrase encryption.
        #[arg(long)]
        no_encrypt: bool,
        /// File containing the BIP39 mnemonic to restore from.
        #[arg(long, value_name = "PATH", requires = "restore")]
        mnemonic_file: Option<std::path::PathBuf>,
        /// Mnemonic reference: `env:VAR` or `file:PATH`.
        #[arg(long, value_name = "env:VAR|file:PATH", requires = "restore")]
        mnemonic_ref: Option<String>,
    },

    /// Manage the local pkg-lock.chain file.
    Lockfile {
        /// Directory containing the lockfile (defaults to cwd).
        #[arg(short, long)]
        dir: Option<std::path::PathBuf>,
        /// Clear the lockfile.
        #[arg(long)]
        clear: bool,
        /// Diff the lockfile against current chain state.
        #[arg(long)]
        diff: bool,
    },

    /// Audit all currently-installed packages against the chain.
    Audit {
        /// Ecosystem to audit (auto-detected if omitted).
        #[arg(short, long)]
        ecosystem: Option<String>,
        /// Exit non-zero if any packages are unverified.
        #[arg(long)]
        strict: bool,
        /// Output raw JSON.
        #[arg(long)]
        json: bool,
        /// Attempt to auto-remediate revoked packages.
        #[arg(long)]
        fix: bool,
    },

    /// Verify a single package and optionally save a proof checkpoint.
    Verify {
        package: String,
        #[arg(short, long)]
        ecosystem: Option<String>,
        /// Save proof to this file path.
        #[arg(long)]
        checkpoint: Option<std::path::PathBuf>,
        /// Output raw JSON.
        #[arg(long)]
        json: bool,
    },

    /// Independent transparency-log witness (not a validator; does not join PBFT).
    Witness {
        #[command(subcommand)]
        command: WitnessCommands,
    },

    /// Offline verification of proof-carrying evidence (`ECO-INV-03`).
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommands,
    },

    /// Stream real-time events from the chain node (SSE).
    Watch {
        /// Filter: "packages" | "blocks" | "votes" | all (default).
        #[arg(short, long)]
        filter: Option<String>,
        /// Override the node URL for this session.
        #[arg(long)]
        node_url: Option<String>,
        /// CI mode: exit 1 on any Critical security event.
        #[arg(long)]
        ci: bool,
    },

    /// Stake CREG tokens as a publisher or validator (ERC-20 approve + stake).
    Stake {
        /// Amount of CREG tokens as a plain decimal (e.g. "1" publisher, "100" validator).
        amount: String,
        /// Role to stake as.
        #[arg(short, long, value_enum, default_value_t = stake::StakeRole::Publisher)]
        role: stake::StakeRole,
        /// Staking contract address (0x…). Required via this flag or CREG_STAKING_ADDR; use contracts.staking from the signed chain spec (no built-in default).
        #[arg(long, env = "CREG_STAKING_ADDR")]
        staking_addr: Option<String>,
        /// tCREG (ERC-20) address for the approve step (0x…). Required via this flag or CREG_TOKEN_ADDR; must match the staking contract's cregToken().
        #[arg(long, env = "CREG_TOKEN_ADDR")]
        token_addr: Option<String>,
        /// EVM RPC URL.
        #[arg(long)]
        rpc_url: Option<String>,
        /// Path to file containing the EVM (secp256k1) private key (hex).
        #[arg(long = "key-file", env = "CREG_KEY_FILE")]
        key: Option<std::path::PathBuf>,
        /// Reference to the EVM private key: `env:VAR` or `file:PATH`.
        #[arg(long, value_name = "env:VAR|file:PATH")]
        key_ref: Option<String>,
        /// Print the equivalent `cast` commands instead of sending.
        #[arg(long)]
        print_commands: bool,
    },

    /// Launch the validator console.
    ///
    /// Interactive TUI: tab bar, command palette (`:` / Ctrl+P), list filter (`/`),
    /// copy selection (`y`), and a confirm-to-quit flow. Legacy commands remain as
    /// hidden aliases: `dashboard`, `dashboard-enhanced`, `dashboard-interactive`,
    /// `explorer`.
    #[command(
        alias = "dashboard",
        alias = "dashboard-enhanced",
        alias = "dashboard-interactive",
        alias = "explorer"
    )]
    Console,

    /// Non-interactive chain explorer.
    Blocks {
        /// Number of blocks to show.
        #[arg(short, long, default_value = "10")]
        limit: usize,
    },

    /// Generate shell completion scripts.
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: Shell,
    },

    /// Manage configuration file.
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },

    /// Batch operations for multiple packages.
    Batch {
        #[command(subcommand)]
        command: BatchCommands,
    },

    /// Check system prerequisites or run end-to-end local testnet checks.
    Doctor {
        /// Run the local bootstrap testnet checks (node, contracts, faucet, explorer, IPFS, Anvil).
        #[arg(long)]
        testnet: bool,
        /// Faucet base URL for `--testnet` checks.
        #[arg(long, env = "CREG_FAUCET_URL")]
        faucet_url: Option<String>,
        /// Ethereum RPC URL for `--testnet` checks.
        #[arg(long, env = "CREG_ETH_RPC")]
        eth_rpc_url: Option<String>,
        /// Explorer base URL for `--testnet` checks.
        #[arg(long, env = "CREG_EXPLORER_URL")]
        explorer_url: Option<String>,
        /// Skip the explorer HTTP probe in `--testnet` mode.
        #[arg(long)]
        skip_explorer: bool,
        /// Skip the faucet drip probe in `--testnet` mode.
        #[arg(long)]
        skip_drip: bool,
        /// Recipient address for the faucet drip probe. Defaults to a random throwaway address.
        #[arg(long)]
        recipient: Option<String>,
    },

    /// Search for packages in the chain registry.
    Search {
        /// Search query
        query: String,
        /// Ecosystem filter (npm, pip, cargo, …)
        #[arg(short, long)]
        ecosystem: Option<String>,
    },

    /// Show detailed information about a registered package.
    Info {
        /// Package canonical name or "name@version"
        package: String,
        /// Ecosystem
        #[arg(short, long)]
        ecosystem: Option<String>,
    },

    /// Visualize the dependency graph for a package.
    Graph {
        /// Package name (e.g. express@4.18.2)
        package: String,
        /// Ecosystem
        #[arg(short, long)]
        ecosystem: Option<String>,
        /// Maximum recursion depth
        #[arg(short, long, default_value = "3")]
        depth: u32,
    },

    /// Show file-level diff between two published package versions.
    Diff {
        /// First package version (e.g. express@4.17.0, or npm:express@4.17.0)
        pkg_a: String,
        /// Second package version (e.g. express@4.18.2)
        pkg_b: String,
        /// Ecosystem for bare names: npm | pypi | cargo | rubygems | maven
        #[arg(short, long)]
        ecosystem: Option<String>,
    },

    /// Policy management (policy-as-code).
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },

    /// Export a Software Bill of Materials (SBOM).
    Sbom {
        /// Package name (omit when using --workspace)
        package: Option<String>,
        /// Ecosystem
        #[arg(short, long)]
        ecosystem: Option<String>,
        /// SBOM format: spdx (default) or cyclonedx
        #[arg(short, long, default_value = "spdx")]
        format: String,
        /// Save to this file (defaults to stdout)
        #[arg(long, value_name = "FILE")]
        save: Option<std::path::PathBuf>,
        /// Inventory every crate in this repo's Cargo.lock (not a registry package)
        #[arg(long)]
        workspace: bool,
        /// Cargo.lock path (workspace mode)
        #[arg(long)]
        lockfile: Option<std::path::PathBuf>,
    },

    /// First-party Cargo.lock policy and provenance (not SLSA).
    SupplyChain {
        #[command(subcommand)]
        command: SupplyChainCommands,
    },

    /// Self-update the creg binary.
    Update {
        /// Only check for updates, don't install.
        #[arg(long)]
        check: bool,
        /// Install only after the release has been verified and explicitly confirmed.
        #[arg(long)]
        yes: bool,
        /// Update to a specific semver release tag (for rollback or rehearsal).
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
    },

    /// Multi-signature publish workflow (legacy: disabled by default —
    /// use `creg publish --extra-key-file` for authorization v4).
    Multisig {
        #[command(subcommand)]
        command: MultisigCommands,
    },

    /// Interactive setup wizard for new users
    Init,

    /// Testnet commands (drip, stake, status)
    Testnet {
        #[command(subcommand)]
        command: TestnetCommands,
    },

    /// Chain spec operations
    ChainSpec {
        #[command(subcommand)]
        command: chain_spec::ChainSpecCommands,
    },

    /// High-Availability Observer pool operations and failover verification
    Observer {
        #[command(subcommand)]
        command: ObserverCommands,
    },

    /// Authenticate your Ethereum wallet (MetaMask) and bind a locally generated CREG publisher key.
    Login {
        /// File holding the Ethereum private key (hex) for headless/CI login
        /// without a browser. Must not be group/world-readable on Unix.
        #[arg(long, value_name = "PATH")]
        private_key_file: Option<std::path::PathBuf>,

        /// Reference to the Ethereum private key: `env:VAR` or `file:PATH`.
        #[arg(long, value_name = "env:VAR|file:PATH")]
        private_key_ref: Option<String>,

        /// Deprecated: exposes the key on argv. Refused unless
        /// CREG_ALLOW_ARGV_SECRETS=1.
        #[arg(long, hide = true)]
        private_key: Option<String>,

        /// Base64 or JSON authorization token from the Web bridge.
        #[arg(long)]
        token: Option<String>,

        /// Local owner-only Ed25519 publisher key file (for `--token` verification
        /// or custom key output path; defaults to ~/.creg/publisher.key).
        #[arg(long, value_name = "PATH")]
        publisher_key_file: Option<std::path::PathBuf>,

        /// Local callback port for browser OAuth loopback (defaults to 18888).
        #[arg(long, default_value_t = 18888)]
        port: u16,

        /// Do not automatically open the browser; print the URL only.
        #[arg(long)]
        no_browser: bool,
    },

    /// Log out and clear the active authenticated profile.
    Logout,

    /// View or manage your authenticated CREG profile.
    Profile {
        #[command(subcommand)]
        command: Option<ProfileCommands>,
    },

    /// Inspect and probe validator AI provider configurations.
    Ai {
        #[command(subcommand)]
        command: AiCommands,
    },

    /// Validator operator diagnostics across the four runtime zones.
    Validator {
        #[command(subcommand)]
        command: ValidatorCommands,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum ProfileCommands {
    /// Show the active authenticated profile.
    Show,
    /// Clear the active authenticated profile.
    Clear,
}

#[derive(Subcommand, Debug, Clone)]
enum AiCommands {
    /// Offline static validation of validator-ai.toml (schema, SSRF URLs, secret refs, diversity).
    Check {
        /// Path to validator-ai.toml (defaults to CREG_AI_CONFIG or env fallback).
        #[arg(long, value_name = "PATH")]
        config: Option<std::path::PathBuf>,

        /// Emit machine-readable AiConfigCheckReportV1 JSON.
        #[arg(long)]
        json: bool,
    },
    /// Live delegated canary probe routed to creg-agent-runner over operator IPC.
    Probe {
        /// Specific provider name from validator-ai.toml (probes all active providers if omitted).
        #[arg(long, value_name = "NAME")]
        provider: Option<String>,

        /// Path to owner-only operator IPC key bundle (defaults to CREG_OPERATOR_IPC_KEY_FILE).
        #[arg(long, value_name = "PATH")]
        operator_key_file: Option<std::path::PathBuf>,

        /// Emit machine-readable ProviderProbeReportV1 JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum ValidatorCommands {
    /// Manage an R9.1 applicant identity and its local Linux runtime.
    Candidate {
        #[command(subcommand)]
        command: validator_candidate::Command,
    },
    /// Run the read-only R9.1 candidate preflight; legacy R7 is opt-in.
    Onboard {
        /// Open the legacy wallet flow for an explicitly selected R7 endpoint only.
        #[arg(long)]
        legacy_r7: bool,
        /// Existing operator node ID. Omit to derive an ID from the local validator key.
        #[arg(long, requires = "legacy_r7")]
        node_id: Option<String>,

        /// Existing runtime Ed25519 key file. The default is managed in your home directory.
        #[arg(long, value_name = "PATH", requires = "legacy_r7")]
        key_file: Option<std::path::PathBuf>,

        /// Override the automatically detected local validator HTTP origin.
        #[arg(long, value_name = "URL", requires = "legacy_r7")]
        local_node_url: Option<String>,

        /// Manage the selected identity using its existing key and local node.
        #[arg(long, requires_all = ["node_id", "local_node_url"])]
        manage_existing: bool,

        /// Rotate the certified ML-DSA-44 key (ADR-017): create
        /// `validator.pq.next.key` and register it with a rotation signed by
        /// the current `validator.pq.key`. Mount the new seed as
        /// `CREG_VALIDATOR_PQ_KEY_NEXT_FILE` before registering.
        #[arg(long, requires = "manage_existing")]
        rotate_pq_key: bool,

        /// Print the legacy session link without opening it.
        #[arg(long, requires = "legacy_r7")]
        no_browser: bool,
    },
    /// Check the pinned R9.1 public network and workstation without opening a wallet.
    Preflight {
        /// Opt in to disk, clock, L1, Kubo, P2P and isolated sandbox probes.
        #[arg(long, requires = "profile")]
        host_checks: bool,
        /// Candidate profile name. Host checks never unlock its signing material.
        #[arg(long, requires = "host_checks")]
        profile: Option<String>,
        /// Override the default candidate profile root.
        #[arg(long, requires = "host_checks")]
        profiles_dir: Option<std::path::PathBuf>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show live validator admission progress, approvals, Sepolia tx, activation height, and first vote.
    Status {
        /// Public or validator node HTTP URL (defaults to https://explorer.testnet.cregnet.dev or --node-url).
        #[arg(long, value_name = "URL")]
        node_url: Option<String>,

        /// Optional local validator/observer HTTP URL to inspect alongside the network API.
        #[arg(long, value_name = "URL")]
        local_node_url: Option<String>,

        /// Filter to a specific applicant EVM address (0x...).
        #[arg(long)]
        applicant: Option<String>,

        /// Filter to a specific validator node ID (e.g. ext-val-...).
        #[arg(long)]
        node_id: Option<String>,

        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Probe Gateway, Consensus, Sandbox, and AgentRunner zones via ZoneRequest::Capabilities.
    Doctor {
        /// Show detailed per-zone capability summaries.
        #[arg(long)]
        zones: bool,

        /// Path to owner-only operator IPC key bundle (defaults to CREG_OPERATOR_IPC_KEY_FILE).
        #[arg(long, value_name = "PATH")]
        operator_key_file: Option<std::path::PathBuf>,

        /// Path to validator-ai.toml (defaults to CREG_AI_CONFIG or env fallback).
        #[arg(long, value_name = "PATH")]
        config: Option<std::path::PathBuf>,

        /// Emit machine-readable ValidatorDoctorReportV1 JSON.
        #[arg(long)]
        json: bool,
    },
    /// Measure validator concentration against a placement file (R-01).
    ///
    /// Exit codes: 0 = no host reaches ceil(n/3); 1 = a host or operator can
    /// halt the chain; 2 = a host or operator can finalize alone.
    Concentration {
        /// Public or validator node HTTP URL (defaults to CREG_NODE_URL or the public API).
        #[arg(long, value_name = "URL")]
        node_url: Option<String>,

        /// Placement JSON: {"validator-1": {"host": "operator-pc", "operator": "maintainer"}, ...}
        #[arg(long, value_name = "PATH")]
        placement: std::path::PathBuf,

        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Build, witness-sign, combine, verify, and submit validator-set transitions.
    Transition {
        #[command(subcommand)]
        command: validator_transition::ValidatorTransitionCommands,
    },
}

#[derive(Subcommand)]
enum ObserverCommands {
    /// Probe observer load balancer and replica pool status
    Status {
        /// Load Balancer URL (defaults to http://localhost:8090)
        #[arg(long, default_value = "http://localhost:8090")]
        lb_url: String,
        /// Direct observer replica URLs (comma-separated or multiple flags)
        #[arg(short, long, value_delimiter = ',')]
        replicas: Vec<String>,
    },
    /// Run burst query drill against the observer load balancer to verify continuous routing
    Probe {
        /// Load Balancer URL (defaults to http://localhost:8090)
        #[arg(long, default_value = "http://localhost:8090")]
        lb_url: String,
        /// Number of queries to dispatch
        #[arg(short, long, default_value = "100")]
        count: usize,
    },
}

#[derive(Subcommand)]
enum WitnessCommands {
    /// Poll a log's signed tree head, detect split-view, and write witnessed-head.json.
    Run {
        /// Log node URL (the log operator, not this witness).
        #[arg(long, env = "CREG_NODE_URL")]
        node_url: Option<String>,
        /// Transparency log id.
        #[arg(long, env = "CREG_TRANSPARENCY_LOG_ID")]
        log_id: String,
        /// Log operator Ed25519 public key (hex).
        #[arg(long, env = "CREG_TRANSPARENCY_LOG_PUBKEY")]
        log_pubkey: String,
        /// This operator's witness id (must not equal the log signer id).
        #[arg(long, env = "CREG_WITNESS_ID")]
        witness_id: String,
        /// Path to this operator's witness secret (default ~/.creg/witness.key).
        #[arg(long, env = "CREG_WITNESS_KEY")]
        key_path: Option<std::path::PathBuf>,
        /// Persisted last-accepted head and split-view alert.
        #[arg(long)]
        state_path: Option<std::path::PathBuf>,
        /// Where to write WitnessedTreeHead JSON for clients to fetch.
        #[arg(long)]
        out_path: Option<std::path::PathBuf>,
        /// Fetch, sign, and exit (for tests and systemd oneshot).
        #[arg(long)]
        once: bool,
        /// Poll interval when not --once.
        #[arg(long, default_value_t = 30)]
        interval_secs: u64,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum EvidenceCommands {
    /// Offline `TriggerWitnessV1::verify` + wire budget + prover membership check (no replay/LLM).
    VerifyWitness {
        /// Witness JSON file path or 64-char hex digest (with `--package`).
        target: String,
        /// Signed chain spec path (or CREG_CHAIN_SPEC_PATH).
        #[arg(long, value_name = "PATH", env = "CREG_CHAIN_SPEC_PATH")]
        spec: Option<std::path::PathBuf>,
        /// Chain spec signature file path (defaults to `<spec>.sig`).
        #[arg(long, value_name = "PATH", env = "CREG_CHAIN_SPEC_SIG_PATH")]
        spec_sig: Option<std::path::PathBuf>,
        /// Expected chain-spec signer Ed25519 public key (hex).
        #[arg(long, value_name = "HEX", env = "CREG_SPEC_SIGNING_PUBKEY")]
        spec_pubkey: Option<String>,
        /// Canonical package ID when verifying by witness digest (e.g. npm:pkg@1.0.0).
        #[arg(long, value_name = "CANONICAL")]
        package: Option<String>,
        /// Block height at which to evaluate active prover membership and hybrid activation.
        #[arg(long)]
        height: Option<u64>,
        /// Emit machine-readable WitnessVerifyReportV1 JSON.
        #[arg(long)]
        json: bool,
    },
    /// Verify ADR-016 equivocation evidence against the signed chain spec and
    /// the certified validator-set history before a slashing proposal cites it.
    VerifyEquivocation {
        /// Evidence JSON file path, or a 64-char hex evidence id to fetch from the node.
        target: String,
        /// Signed chain spec path (or CREG_CHAIN_SPEC_PATH).
        #[arg(long, value_name = "PATH", env = "CREG_CHAIN_SPEC_PATH")]
        spec: Option<std::path::PathBuf>,
        /// Chain spec signature file path (defaults to `<spec>.sig`).
        #[arg(long, value_name = "PATH", env = "CREG_CHAIN_SPEC_SIG_PATH")]
        spec_sig: Option<std::path::PathBuf>,
        /// Expected chain-spec signer Ed25519 public key (hex).
        #[arg(long, value_name = "HEX", env = "CREG_SPEC_SIGNING_PUBKEY")]
        spec_pubkey: Option<String>,
        /// Certified validator-set transition history JSON; fetched from
        /// `/v1/public/validator-set-transitions` when omitted.
        #[arg(long, value_name = "PATH")]
        history: Option<std::path::PathBuf>,
        /// Emit machine-readable EquivocationVerifyReportV1 JSON.
        #[arg(long)]
        json: bool,
    },
    /// Verify ADR-016 equivocation evidence and build the Phase 1 Governance
    /// slash proposal payload offline (never signs, never sends a transaction).
    SlashProposal {
        /// Evidence JSON file path, or a 64-char hex evidence id to fetch from the node.
        target: String,
        /// Signed chain spec path (or CREG_CHAIN_SPEC_PATH).
        #[arg(long, value_name = "PATH", env = "CREG_CHAIN_SPEC_PATH")]
        spec: Option<std::path::PathBuf>,
        /// Chain spec signature file path (defaults to `<spec>.sig`).
        #[arg(long, value_name = "PATH", env = "CREG_CHAIN_SPEC_SIG_PATH")]
        spec_sig: Option<std::path::PathBuf>,
        /// Expected chain-spec signer Ed25519 public key (hex).
        #[arg(long, value_name = "HEX", env = "CREG_SPEC_SIGNING_PUBKEY")]
        spec_pubkey: Option<String>,
        /// Certified validator-set transition history JSON; fetched from
        /// `/v1/public/validator-set-transitions` when omitted.
        #[arg(long, value_name = "PATH")]
        history: Option<std::path::PathBuf>,
        /// Override the spec's Staking address (redeployment rehearsals).
        #[arg(long, value_name = "ADDRESS")]
        staking: Option<String>,
        /// Override the spec's Governance address (redeployment rehearsals).
        #[arg(long, value_name = "ADDRESS")]
        governance: Option<String>,
        /// `slashSeverity` severity for an Active accused (policy: critical).
        #[arg(long, value_name = "SEVERITY", default_value = "critical")]
        severity: String,
        /// Exact wei amount for `slash(...)` instead of a severity — required
        /// when the accused is already unbonding. Conflicts with `--severity`
        /// being set explicitly is fine; the exact amount wins.
        #[arg(long, value_name = "WEI")]
        exact_amount_wei: Option<String>,
        /// Emit machine-readable SlashProposalV1 JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCommands {
    /// Initialize a new configuration file
    Init,
    /// Show current configuration
    Show,
    /// Get a specific configuration value
    Get { key: String },
}

#[derive(Subcommand)]
enum BatchCommands {
    /// Verify multiple packages in parallel
    Verify {
        /// Package names to verify
        #[arg(required = true)]
        packages: Vec<String>,
        /// Ecosystem (npm, pip, cargo, etc.)
        #[arg(short, long)]
        ecosystem: Option<String>,
    },
    /// Install multiple packages with batch verification
    Install {
        /// Package names to install
        #[arg(required = true)]
        packages: Vec<String>,
        /// Ecosystem
        #[arg(short, long)]
        ecosystem: Option<String>,
        /// Allow unverified packages
        #[arg(long)]
        unverified: bool,
        /// Proceed past unknown/unverified packages without prompting
        /// (required for non-interactive use; revoked packages still abort)
        #[arg(long)]
        yes: bool,
    },
    /// Verify all dependencies from manifest file
    VerifyDeps {
        /// Path to manifest file (auto-detected if not specified)
        #[arg(short, long)]
        manifest: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Show active policy and insurance records
    Show {
        /// Publisher pubkey to query (defaults to CREG_PUBLISHER_PUBKEY env var)
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Apply a policy file as the active org policy
    Apply {
        /// Path to the policy TOML file
        policy_file: std::path::PathBuf,
        /// Validate the policy file without applying it
        #[arg(long)]
        dry_run: bool,
    },
    /// Print an example policy template
    Init,
}

#[derive(Subcommand)]
enum SupplyChainCommands {
    /// Verify Cargo.lock against config/supply-chain/policy.toml
    Check {
        #[arg(long)]
        lockfile: Option<std::path::PathBuf>,
        #[arg(long)]
        policy: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum MultisigCommands {
    /// Initialize a new multisig session for a tarball
    Init {
        /// Path to the package tarball
        tarball: std::path::PathBuf,
        /// Minimum number of signatures required (M-of-N)
        #[arg(short, long, default_value = "2")]
        threshold: usize,
        /// Output session file path
        #[arg(
            short = 's',
            long = "session-out",
            default_value = ".creg-multisig.json"
        )]
        session_out: std::path::PathBuf,
        /// Publisher EVM address with active on-chain stake.
        #[arg(long, env = "CREG_PUBLISHER_ADDRESS")]
        publisher_address: String,
    },
    /// Add your signature to a multisig session
    Sign {
        /// Path to the multisig session file
        session: std::path::PathBuf,
        /// Path to file containing your Ed25519 private key (hex)
        #[arg(short, long = "key-file", env = "CREG_KEY_FILE")]
        key: std::path::PathBuf,
    },
    /// Submit a completed multisig session to the chain
    Submit {
        /// Path to the multisig session file
        session: std::path::PathBuf,
        /// Optional manifest file
        #[arg(short, long)]
        manifest: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum TestnetCommands {
    /// Start a local multi-node testnet cluster
    Start {
        /// Number of validator nodes to launch (default: 4)
        #[arg(short, long, default_value = "4")]
        nodes: usize,
        /// Base port for cluster services (default: 8080)
        #[arg(short, long, default_value = "8080")]
        port_base: u16,
        /// Cluster data directory (defaults to ~/.creg/testnet)
        #[arg(long)]
        data_dir: Option<std::path::PathBuf>,
        /// Run cluster in background
        #[arg(long)]
        background: bool,
    },
    /// Stop running local multi-node testnet cluster
    Stop {
        /// Cluster data directory
        #[arg(long)]
        data_dir: Option<std::path::PathBuf>,
    },
    /// Request test tokens from the faucet
    Drip {
        /// Ethereum address to receive tokens
        address: String,
        /// Faucet URL (default: CREG_FAUCET_URL or http://127.0.0.1:8082)
        #[arg(long)]
        faucet_url: Option<String>,
    },
    /// Check testnet status
    Status {
        /// Node URL to check (default: http://localhost:8080)
        #[arg(long)]
        node_url: Option<String>,
    },
    /// Stake test tokens as a publisher
    StakePublisher {
        /// Amount to stake in tCREG, as a decimal (minimum 1)
        amount: String,
        /// File holding the staking private key (hex, with 0x prefix)
        #[arg(long, value_name = "PATH")]
        key_file: Option<std::path::PathBuf>,
        /// Reference to the staking private key: `env:VAR` or `file:PATH`
        #[arg(long, value_name = "env:VAR|file:PATH")]
        key_ref: Option<String>,
        /// Deprecated: exposes the key on argv. Refused unless
        /// CREG_ALLOW_ARGV_SECRETS=1.
        #[arg(short, long, hide = true)]
        key: Option<String>,
        /// RPC URL (default: http://localhost:8545)
        #[arg(long)]
        rpc_url: Option<String>,
    },
    /// Stake test tokens as a validator
    StakeValidator {
        /// Amount to stake in tCREG, as a decimal (minimum 100)
        amount: String,
        /// File holding the staking private key (hex, with 0x prefix)
        #[arg(long, value_name = "PATH")]
        key_file: Option<std::path::PathBuf>,
        /// Reference to the staking private key: `env:VAR` or `file:PATH`
        #[arg(long, value_name = "env:VAR|file:PATH")]
        key_ref: Option<String>,
        /// Deprecated: exposes the key on argv. Refused unless
        /// CREG_ALLOW_ARGV_SECRETS=1.
        #[arg(short, long, hide = true)]
        key: Option<String>,
        /// RPC URL (default: http://localhost:8545)
        #[arg(long)]
        rpc_url: Option<String>,
    },
    /// Show testnet documentation
    Docs,
    /// Delete the local testnet cluster data directory
    Reset {
        /// Data directory to clear
        #[arg(short, long)]
        data_dir: Option<std::path::PathBuf>,
        /// Confirm deletion of the cluster data directory
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RecoveryAction {
    /// Split a private key into Shamir guardian shares.
    Split {
        /// Path to the private key file to split.
        #[arg(long)]
        key: std::path::PathBuf,
        /// Guardian names (comma-separated, e.g. "alice,bob,carol").
        #[arg(long, value_delimiter = ',')]
        guardians: Vec<String>,
        /// Minimum number of shares needed to reconstruct (default: 2).
        #[arg(long, default_value = "2")]
        threshold: u8,
        /// Directory to write share files into.
        #[arg(long, default_value = "./recovery-shares")]
        output_dir: std::path::PathBuf,
        /// File containing the source key's decryption passphrase.
        #[arg(long, value_name = "PATH")]
        passphrase_file: Option<std::path::PathBuf>,
        /// Passphrase reference: `env:VAR` or `file:PATH`.
        #[arg(long, value_name = "env:VAR|file:PATH")]
        passphrase_ref: Option<String>,
    },
    /// Reconstruct a private key from guardian shares.
    Reconstruct {
        /// Paths to share JSON files.
        #[arg(required = true)]
        shares: Vec<std::path::PathBuf>,
        /// Output path for the reconstructed key.
        // Named `--output-path`, not `--output`: the global `--output
        // <FORMAT>` flag owns that clap value id; sharing it panicked (F-03).
        #[arg(long = "output-path", default_value = "./recovered-key.enc")]
        output_path: std::path::PathBuf,
        /// File containing the passphrase for the recovered key (for
        /// non-interactive use; prompts when omitted).
        #[arg(long, value_name = "PATH", conflicts_with = "no_encrypt")]
        passphrase_file: Option<std::path::PathBuf>,
        /// Passphrase reference: `env:VAR` or `file:PATH`.
        #[arg(long, value_name = "env:VAR|file:PATH", conflicts_with = "no_encrypt")]
        passphrase_ref: Option<String>,
        /// Save the recovered key without passphrase encryption.
        #[arg(long)]
        no_encrypt: bool,
    },
}

fn main() -> Result<()> {
    let builder = std::thread::Builder::new()
        .name("creg-main".into())
        .stack_size(16 * 1024 * 1024);

    let handler = builder.spawn(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_stack_size(16 * 1024 * 1024)
            .build()
            .expect("Failed to build Tokio runtime");
        rt.block_on(async_main())
    })?;

    match handler.join() {
        Ok(res) => res,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn async_main() -> Result<()> {
    let cli = Cli::parse();
    let filter = if matches!(
        &cli.command,
        Commands::Validator {
            command: ValidatorCommands::Preflight {
                host_checks: true,
                ..
            }
        }
    ) {
        // Transport diagnostics can include operator endpoints. Emit only the
        // fixed host-check report even if RUST_LOG requests a trace.
        EnvFilter::new("off")
    } else {
        EnvFilter::from_default_env()
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    if let Err(e) = Box::pin(run(cli)).await {
        error_help::print_error_with_help(&format!("{e:#}"));
        std::process::exit(1);
    }
    Ok(())
}

async fn run(cli: Cli) -> Result<()> {
    let json_out = matches!(cli.output, OutputFormat::Json);
    let verify_opts = verify_options_from_cli(&cli);

    match cli.command {
        Commands::Install {
            package,
            ecosystem,
            unverified,
        } => {
            let allow_unverified = unverified || cli.unverified;
            install::run_with_options(
                &package,
                ecosystem.as_deref(),
                allow_unverified,
                cli.node_url.as_deref(),
                &verify_opts,
            )
            .await?;
        }
        Commands::Status {
            package,
            ecosystem,
            json,
        } => {
            // Strict resolution (F-04): transport/proof failures are
            // errors with a non-zero exit, not an UNKNOWN verdict.
            // UNKNOWN from here means the node answered: no record.
            let mut stale_relaxed = None;
            let verdict = match resolver::resolve_strict_with_options(
                &package,
                ecosystem.as_deref(),
                cli.node_url.as_deref(),
                &verify_opts,
            )
            .await
            {
                Ok(verdict) => verdict,
                Err(err) => {
                    let Some(stale) = resolver::light_client::stale_tip_from_error(&err) else {
                        return Err(err);
                    };
                    if cli.strict_freshness {
                        anyhow::bail!(
                            "chain tip is stale ({}s old > {}s limit): pass --max-tip-age-secs <SECS> \
                             or set CREG_MAX_TIP_AGE_SECS to check against an older tip",
                            stale.age_secs,
                            stale.max_age_secs,
                        );
                    }
                    // An on-demand chain is quiet between publications, which
                    // is not a verification failure. Re-check against the
                    // proven tip and report the result with a warning.
                    let mut relaxed = verify_opts;
                    relaxed.max_tip_age_secs = stale.age_secs.saturating_add(60);
                    let verdict = resolver::resolve_strict_with_options(
                        &package,
                        ecosystem.as_deref(),
                        cli.node_url.as_deref(),
                        &relaxed,
                    )
                    .await?;
                    stale_relaxed = Some((stale.age_secs, stale.max_age_secs));
                    verdict
                }
            };
            if json || json_out {
                println!("{}", serde_json::to_string_pretty(&verdict)?);
            } else {
                output::print_verdict(&verdict);
            }
            if let Some((age_secs, max_age_secs)) = stale_relaxed {
                eprintln!(
                    "note: proven tip is {age_secs}s old, over the {max_age_secs}s freshness limit; \
                     result reported against the proven tip. Pass --strict-freshness to fail instead."
                );
                std::process::exit(3);
            }
        }

        Commands::Performance { id, node_url, json } => {
            let url =
                config_file::effective_node_url(node_url.as_deref().or(cli.node_url.as_deref()));
            let normalized = id.trim().to_ascii_lowercase();
            // Simple query to profile endpoint which now includes performance_score
            let client = reqwest::Client::new();
            let resp = client
                .get(format!(
                    "{}/v1/validators/{}",
                    url.trim_end_matches('/'),
                    normalized
                ))
                .send()
                .await?;
            if resp.status().is_success() {
                let val: serde_json::Value = resp.json().await?;
                if json || json_out {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    println!("Validator: {}", normalized);
                    println!(
                        "  performance_score: {}",
                        val.get("performance_score")
                            .unwrap_or(&serde_json::json!(0))
                    );
                    println!(
                        "  contribution_count: {}",
                        val.get("contribution_count")
                            .unwrap_or(&serde_json::json!(0))
                    );
                    println!(
                        "  stake: {}",
                        val.get("stake").unwrap_or(&serde_json::json!("?"))
                    );
                    println!(
                        "  reputation: {}",
                        val.get("reputation").unwrap_or(&serde_json::json!(0))
                    );
                    if let Some(inc) = val.get("incentives") {
                        println!("  incentives:");
                        println!(
                            "    rewards_contract: {}",
                            inc.get("validator_rewards_contract")
                                .unwrap_or(&serde_json::json!(""))
                        );
                        println!("    (See workflow.md §9.12 for emission on Verified, points, and selection feedback)");
                    }
                    println!("(Higher performance_score = preferred for mandatory analysis committees if resources/capable)");
                }
            } else {
                anyhow::bail!(
                    "Failed to fetch validator performance for {}: HTTP {}",
                    normalized,
                    resp.status()
                );
            }
        }

        Commands::ChainRecord {
            canonical,
            node_url,
            json,
        } => {
            let url =
                config_file::effective_node_url(node_url.as_deref().or(cli.node_url.as_deref()));
            let canon = urlencoding::encode(&canonical).into_owned();
            let client = reqwest::Client::new();
            // Fetch full package record; non-JSON mode pretty-prints the entire raw ChainRecord + committee details
            let resp = client
                .get(format!(
                    "{}/v1/packages/{}",
                    url.trim_end_matches('/'),
                    canon
                ))
                .send()
                .await?;
            if resp.status().is_success() {
                let val: serde_json::Value = resp.json().await?;
                if json || json_out {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    println!("ChainRecord for {}:", canonical);
                    // Pretty-print the entire raw ChainRecord (not just the committee part)
                    println!("{}", serde_json::to_string_pretty(&val)?);

                    // Additionally provide a focused committee breakdown with at-finalization scores
                    if let Some(committee) = val.get("analysis_committee") {
                        println!(
                            "\n=== Committee details (at-finalization performance scores) ==="
                        );
                        println!(
                            "  size: {}",
                            committee.get("size").unwrap_or(&serde_json::json!(0))
                        );
                        println!(
                            "  performance_bias: {}",
                            committee
                                .get("performance_bias")
                                .unwrap_or(&serde_json::json!(false))
                        );
                        if let Some(members) = committee.get("members").and_then(|m| m.as_array()) {
                            println!(
                                "  members (id + performance_score_at_finalization + current):"
                            );
                            for m in members {
                                println!("    - {}", serde_json::to_string(m).unwrap_or_default());
                            }
                        }
                        if let Some(scores) = committee.get("member_performance_at_finalization") {
                            println!(
                                "  member_performance_at_finalization: {}",
                                serde_json::to_string_pretty(scores).unwrap_or_default()
                            );
                        }
                    } else if let Some(size) = val.get("analysis_committee_size") {
                        println!("\n(legacy scalars) committee_size: {}", size);
                    }
                }
            } else {
                anyhow::bail!(
                    "Failed to fetch ChainRecord for {}: HTTP {}",
                    canonical,
                    resp.status()
                );
            }
        }
        Commands::Publish {
            tarball,
            manifest,
            key,
            extra_keys,
            shield,
            publisher_address,
            ipfs_url,
            rpc_url,
            offline,
        } => {
            let (key_str, resolved_publisher_address) = profile::resolve_publisher_credentials(
                key.as_deref(),
                publisher_address.as_deref(),
            )?;
            let extra_key_strs: Vec<String> = extra_keys
                .iter()
                .map(|p| {
                    std::fs::read_to_string(p)
                        .with_context(|| format!("Cannot read extra key file: {}", p.display()))
                        .map(|s| s.trim().to_string())
                })
                .collect::<Result<_>>()?;
            if let Some(output_path) = offline {
                publish::sign_offline(
                    &tarball,
                    manifest.as_deref(),
                    &key_str,
                    &extra_key_strs,
                    &resolved_publisher_address,
                    shield,
                    ipfs_url.as_deref(),
                    &output_path,
                    rpc_url.as_deref(),
                )
                .await?;
            } else {
                publish::run(
                    &tarball,
                    manifest.as_deref(),
                    &key_str,
                    &extra_key_strs,
                    &resolved_publisher_address,
                    cli.node_url.as_deref(),
                    cli.grpc_url.as_deref(),
                    ipfs_url.as_deref(),
                    shield,
                    rpc_url.as_deref(),
                )
                .await?;
            }
        }
        Commands::SubmitSigned { signed_file } => {
            publish::submit_signed(&signed_file, cli.node_url.as_deref()).await?;
        }
        Commands::Login {
            private_key_file,
            private_key_ref,
            private_key,
            token,
            publisher_key_file,
            port,
            no_browser,
        } => {
            let node_url = config_file::effective_node_url(cli.node_url.as_deref());
            let private_key = secret_input::resolve_secret(secret_input::SecretSources {
                file: private_key_file.as_deref(),
                reference: private_key_ref.as_deref(),
                argv: private_key.as_deref(),
                argv_flag: "--private-key",
                replacement: "--private-key-file <path> or --private-key-ref env:VAR|file:PATH",
            })?;

            let (identity, target_key_path) = if let Some(ref tok) = token {
                let key_path = publisher_key_file
                    .clone()
                    .unwrap_or_else(profile::default_publisher_key_path);
                let local_key = auth::load_local_publisher_key(&key_path)?;
                println!("  Verifying publisher key binding token...");
                let identity = auth::verify_binding_token(
                    tok,
                    &local_key,
                    None,
                    auth::DEFAULT_CHAIN_ID,
                    auth::DEFAULT_VERIFYING_CONTRACT,
                )?;
                (identity, Some(key_path))
            } else if let Some(ref pk) = private_key {
                println!(
                    "  Generating local Ed25519 publisher key and binding to Ethereum wallet..."
                );
                let identity = auth::bind_with_private_key(
                    pk,
                    auth::DEFAULT_CHAIN_ID,
                    auth::DEFAULT_VERIFYING_CONTRACT,
                )?;
                (identity, publisher_key_file)
            } else {
                let identity = auth::start_loopback_auth(
                    port,
                    no_browser,
                    auth::DEFAULT_CHAIN_ID,
                    auth::DEFAULT_VERIFYING_CONTRACT,
                )
                .await?;
                (identity, publisher_key_file)
            };

            let prof = profile::save_identity_to(&identity, &node_url, target_key_path.as_deref())?;
            println!();
            println!(
                "  {} Authentication & key binding successful!",
                "✓".green().bold()
            );
            profile::print_profile(&prof);
            println!("  You can now publish packages without any key flags:");
            println!("    {}", "creg publish <tarball.tgz>".cyan());
            println!();
        }
        Commands::Logout => {
            if profile::clear_profile()? {
                println!(
                    "  {} Successfully logged out. Active profile removed.",
                    "✓".green()
                );
            } else {
                println!("  No active profile found. You are already logged out.");
            }
        }
        Commands::Profile { command } => match command.unwrap_or(ProfileCommands::Show) {
            ProfileCommands::Show => {
                if let Some(prof) = profile::load_active_profile()? {
                    profile::print_profile(&prof);
                } else {
                    println!();
                    println!("  No active authenticated profile found.");
                    println!(
                        "  To link your Ethereum wallet, run: {}",
                        "creg login".cyan().bold()
                    );
                    println!();
                }
            }
            ProfileCommands::Clear => {
                if profile::clear_profile()? {
                    println!("  {} Active profile cleared.", "✓".green());
                } else {
                    println!("  No profile found to clear.");
                }
            }
        },
        Commands::Ai { command } => {
            let global_json = matches!(cli.output, OutputFormat::Json);
            match command {
                AiCommands::Check { config, json } => {
                    ai_ops::run_check(config.as_deref(), json || global_json)?;
                }
                AiCommands::Probe {
                    provider,
                    operator_key_file,
                    json,
                } => {
                    ai_ops::run_probe(
                        operator_key_file.as_deref(),
                        provider.as_deref(),
                        json || global_json,
                    )
                    .await?;
                }
            }
        }
        Commands::Validator { command } => {
            let global_json = matches!(cli.output, OutputFormat::Json);
            match command {
                ValidatorCommands::Candidate { command } => {
                    validator_candidate::run(command, global_json).await?;
                }
                ValidatorCommands::Onboard {
                    legacy_r7,
                    node_id,
                    key_file,
                    local_node_url,
                    manage_existing,
                    rotate_pq_key,
                    no_browser,
                } => {
                    if legacy_r7 {
                        validator_onboarding::run(
                            node_id,
                            key_file,
                            cli.node_url,
                            local_node_url,
                            manage_existing,
                            rotate_pq_key,
                            no_browser,
                        )
                        .await?;
                    } else {
                        validator_preflight::run(cli.node_url.as_deref(), global_json).await?;
                    }
                }
                ValidatorCommands::Preflight {
                    host_checks,
                    profile,
                    profiles_dir,
                    json,
                } => {
                    let json = json || global_json;
                    if host_checks {
                        let profile = profile.as_deref().context("missing candidate profile")?;
                        let code = validator_preflight::host_checks::run(
                            cli.node_url.as_deref(),
                            profile,
                            profiles_dir.as_deref(),
                            json,
                        )
                        .await?;
                        if code != 0 {
                            std::process::exit(code);
                        }
                    } else {
                        validator_preflight::run(cli.node_url.as_deref(), json).await?;
                    }
                }
                ValidatorCommands::Status {
                    node_url,
                    local_node_url,
                    applicant,
                    node_id,
                    json,
                } => {
                    let effective_url = node_url.or(cli.node_url);
                    validator_onboarding::show_status(
                        effective_url.as_deref(),
                        local_node_url.as_deref(),
                        applicant.as_deref(),
                        node_id.as_deref(),
                        json || global_json,
                    )
                    .await?;
                }
                ValidatorCommands::Doctor {
                    zones,
                    operator_key_file,
                    config,
                    json,
                } => {
                    validator_ops::run_doctor(
                        operator_key_file.as_deref(),
                        config.as_deref(),
                        zones,
                        json || global_json,
                    )
                    .await?;
                }
                ValidatorCommands::Concentration {
                    node_url,
                    placement,
                    json,
                } => {
                    let effective_url = node_url.or(cli.node_url);
                    let exit_code = validator_concentration::run(
                        effective_url.as_deref(),
                        &placement,
                        json || global_json,
                    )
                    .await?;
                    if exit_code != 0 {
                        std::process::exit(exit_code);
                    }
                }
                ValidatorCommands::Transition { command } => {
                    validator_transition::run(command, global_json).await?;
                }
            }
        }
        Commands::Recovery { action } => match action {
            RecoveryAction::Split {
                key,
                guardians,
                threshold,
                output_dir,
                passphrase_file,
                passphrase_ref,
            } => {
                let passphrase = secret_input::resolve_secret(secret_input::SecretSources {
                    file: passphrase_file.as_deref(),
                    reference: passphrase_ref.as_deref(),
                    argv: None,
                    argv_flag: "--passphrase",
                    replacement: "--passphrase-file <path> or --passphrase-ref env:VAR|file:PATH",
                })?;
                recovery::run_split(&key, &guardians, threshold, &output_dir, passphrase)?;
            }
            RecoveryAction::Reconstruct {
                shares,
                output_path,
                passphrase_file,
                passphrase_ref,
                no_encrypt,
            } => {
                let passphrase = if no_encrypt {
                    Some(String::new())
                } else {
                    secret_input::resolve_secret(secret_input::SecretSources {
                        file: passphrase_file.as_deref(),
                        reference: passphrase_ref.as_deref(),
                        argv: None,
                        argv_flag: "--passphrase",
                        replacement:
                            "--passphrase-file <path> or --passphrase-ref env:VAR|file:PATH",
                    })?
                };
                recovery::run_reconstruct(&shares, &output_path, passphrase)?;
            }
        },
        Commands::SetupShims { shim_dir } => {
            intercept::setup_shims(shim_dir.as_deref())?;
        }
        Commands::RemoveShims { shim_dir } => {
            intercept::remove_shims(shim_dir.as_deref())?;
        }
        Commands::Cache { clear } => {
            if clear {
                resolver::cache::clear()?;
                println!("Verification cache and freshness journal cleared.");
            } else {
                resolver::cache::print_entries()?;
            }
        }
        Commands::Keygen {
            role,
            key_path,
            scheme,
            rotate,
            mnemonic,
            restore,
            passphrase_file,
            passphrase_ref,
            no_encrypt,
            mnemonic_file,
            mnemonic_ref,
        } => {
            let passphrase = if no_encrypt {
                Some(String::new())
            } else {
                secret_input::resolve_secret(secret_input::SecretSources {
                    file: passphrase_file.as_deref(),
                    reference: passphrase_ref.as_deref(),
                    argv: None,
                    argv_flag: "--passphrase",
                    replacement: "--passphrase-file <path> or --passphrase-ref env:VAR|file:PATH",
                })?
            };
            let mnemonic_phrase = secret_input::resolve_secret(secret_input::SecretSources {
                file: mnemonic_file.as_deref(),
                reference: mnemonic_ref.as_deref(),
                argv: None,
                argv_flag: "--mnemonic",
                replacement: "--mnemonic-file <path> or --mnemonic-ref env:VAR|file:PATH",
            })?;
            match keygen::parse_keygen_scheme(&scheme)? {
                common::crypto::SignatureScheme::Ed25519 => {
                    if rotate {
                        keygen::rotate(key_path.as_deref(), &role, passphrase)?;
                    } else if mnemonic {
                        keygen::run_with_mnemonic(
                            key_path.as_deref(),
                            &role,
                            false,
                            passphrase,
                            None,
                        )?;
                    } else if restore {
                        keygen::run_with_mnemonic(
                            key_path.as_deref(),
                            &role,
                            true,
                            passphrase,
                            mnemonic_phrase,
                        )?;
                    } else {
                        keygen::run(key_path.as_deref(), &role, passphrase)?;
                    }
                }
                common::crypto::SignatureScheme::HybridEd25519MlDsa44V1 => {
                    if mnemonic || restore {
                        anyhow::bail!(
                            "BIP-39 mnemonic derivation is Ed25519-only; hybrid keys generate independent OS-random Ed25519 and ML-DSA-44 seeds (ADR-017 §4)."
                        );
                    }
                    if rotate {
                        anyhow::bail!("--rotate is not yet supported for --scheme hybrid");
                    }
                    keygen::run_hybrid(key_path.as_deref(), &role, passphrase)?;
                }
            }
        }
        Commands::Lockfile { clear, dir, diff } => {
            let d = dir.unwrap_or_else(|| {
                std::env::current_dir().expect("cannot determine current directory")
            });
            if clear {
                let path = d.join("pkg-lock.chain");
                if path.exists() {
                    std::fs::remove_file(&path)?;
                }
                println!("pkg-lock.chain cleared.");
            } else if diff {
                lockfile::diff(&d, cli.node_url.as_deref()).await?;
            } else {
                lockfile::print_lockfile(&d)?;
            }
        }
        Commands::Audit {
            ecosystem,
            strict,
            json,
            fix,
        } => {
            if fix {
                let code =
                    audit::run_fix(ecosystem.as_deref(), cli.node_url.as_deref(), &verify_opts)
                        .await?;
                std::process::exit(code);
            } else {
                let code = audit::run(
                    ecosystem.as_deref(),
                    cli.node_url.as_deref(),
                    strict,
                    json || json_out,
                    &verify_opts,
                )
                .await?;
                std::process::exit(code);
            }
        }
        Commands::Verify {
            package,
            ecosystem,
            checkpoint,
            json,
        } => {
            let checkpoint = checkpoint
                .as_ref()
                .and_then(|p: &std::path::PathBuf| p.to_str());
            let outcome = verify::run(
                &package,
                ecosystem.as_deref(),
                cli.node_url.as_deref(),
                checkpoint,
                json || json_out,
                &verify_opts,
            )
            .await;
            let (stale_age, stale_max) = match outcome {
                Err(err) => match resolver::light_client::stale_tip_from_error(&err) {
                    Some(stale) if !cli.strict_freshness => (stale.age_secs, stale.max_age_secs),
                    Some(stale) => anyhow::bail!(
                        "chain tip is stale ({}s old > {}s limit): pass --max-tip-age-secs <SECS> \
                         or set CREG_MAX_TIP_AGE_SECS to check against an older tip",
                        stale.age_secs,
                        stale.max_age_secs,
                    ),
                    None => return Err(err),
                },
                Ok(()) => return Ok(()),
            };
            let mut relaxed = verify_opts;
            relaxed.max_tip_age_secs = stale_age.saturating_add(60);
            verify::run(
                &package,
                ecosystem.as_deref(),
                cli.node_url.as_deref(),
                checkpoint,
                json || json_out,
                &relaxed,
            )
            .await?;
            eprintln!(
                "note: proven tip is {stale_age}s old, over the {stale_max}s freshness limit; \
                 result reported against the proven tip. Pass --strict-freshness to fail instead."
            );
            std::process::exit(3);
        }
        Commands::Witness { command } => match command {
            WitnessCommands::Run {
                node_url,
                log_id,
                log_pubkey,
                witness_id,
                key_path,
                state_path,
                out_path,
                once,
                interval_secs,
            } => {
                let node_url = config_file::effective_node_url(
                    node_url.as_deref().or(cli.node_url.as_deref()),
                );
                witness::run(witness::WitnessRunArgs {
                    node_url,
                    log_id,
                    log_public_key: log_pubkey,
                    witness_id,
                    key_path: key_path.unwrap_or_else(witness::default_witness_key_path),
                    state_path: state_path.unwrap_or_else(witness::default_state_path),
                    out_path: out_path.unwrap_or_else(witness::default_out_path),
                    once,
                    interval_secs,
                })
                .await?;
            }
        },
        Commands::Evidence { command } => match command {
            EvidenceCommands::VerifyWitness {
                target,
                spec,
                spec_sig,
                spec_pubkey,
                package,
                height,
                json,
            } => {
                evidence::run_verify_witness(evidence::VerifyWitnessArgs {
                    target: &target,
                    spec_path: spec.as_deref(),
                    spec_sig_path: spec_sig.as_deref(),
                    spec_pubkey: spec_pubkey.as_deref(),
                    package: package.as_deref(),
                    height,
                    node_url: cli.node_url.as_deref(),
                    json: json || json_out,
                })
                .await?;
            }
            EvidenceCommands::VerifyEquivocation {
                target,
                spec,
                spec_sig,
                spec_pubkey,
                history,
                json,
            } => {
                evidence::run_verify_equivocation(evidence::VerifyEquivocationArgs {
                    target: &target,
                    spec_path: spec.as_deref(),
                    spec_sig_path: spec_sig.as_deref(),
                    spec_pubkey: spec_pubkey.as_deref(),
                    history_path: history.as_deref(),
                    node_url: cli.node_url.as_deref(),
                    json: json || json_out,
                })
                .await?;
            }
            EvidenceCommands::SlashProposal {
                target,
                spec,
                spec_sig,
                spec_pubkey,
                history,
                staking,
                governance,
                severity,
                exact_amount_wei,
                json,
            } => {
                evidence::run_slash_proposal(evidence::SlashProposalArgs {
                    target: &target,
                    spec_path: spec.as_deref(),
                    spec_sig_path: spec_sig.as_deref(),
                    spec_pubkey: spec_pubkey.as_deref(),
                    history_path: history.as_deref(),
                    node_url: cli.node_url.as_deref(),
                    staking: staking.as_deref(),
                    governance: governance.as_deref(),
                    severity: &severity,
                    exact_amount_wei: exact_amount_wei.as_deref(),
                    json: json || json_out,
                })
                .await?;
            }
        },
        Commands::Watch {
            filter,
            node_url,
            ci,
        } => {
            let url = node_url.or(cli.node_url);
            watch::run(filter.as_deref(), url.as_deref(), ci).await?;
        }
        Commands::Stake {
            amount,
            role,
            staking_addr,
            token_addr,
            rpc_url,
            key,
            key_ref,
            print_commands,
        } => {
            let amount_wei = secret_input::parse_token_amount_wei(&amount)?;
            let key = secret_input::resolve_secret(secret_input::SecretSources {
                file: key.as_deref(),
                reference: key_ref.as_deref(),
                argv: None,
                argv_flag: "--key",
                replacement: "--key-file <path> or --key-ref env:VAR|file:PATH",
            })?;
            stake::run(
                amount_wei,
                role,
                key,
                rpc_url.as_deref(),
                staking_addr.as_deref(),
                token_addr.as_deref(),
                print_commands,
            )
            .await?;
        }
        Commands::Console => {
            explorer_tui::run(cli.node_url.as_deref()).await?;
        }
        Commands::Blocks { limit } => {
            blocks::run(cli.node_url.as_deref(), limit).await?;
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            let name = cmd.get_name().to_string();
            generate(shell, &mut cmd, name, &mut std::io::stdout());
        }
        Commands::Config { command } => match command {
            ConfigCommands::Init => {
                config_file::Config::init()?;
            }
            ConfigCommands::Show => {
                let config = config_file::Config::load()?;
                println!("{}", toml::to_string_pretty(&config)?);
            }
            ConfigCommands::Get { key } => {
                let config = config_file::Config::load()?;
                let value = match key.as_str() {
                    "node.url" => config.node.url,
                    "node.timeout" => config.node.timeout.to_string(),
                    "ipfs.url" => config.ipfs.url,
                    "display.colors" => config.display.colors.to_string(),
                    _ => {
                        eprintln!("Unknown config key: {}", key);
                        std::process::exit(1);
                    }
                };
                println!("{}", value);
            }
        },
        Commands::Batch { command } => match command {
            BatchCommands::Verify {
                packages,
                ecosystem,
            } => {
                let results = batch::verify_packages(
                    packages,
                    ecosystem.as_deref(),
                    cli.node_url.as_deref(),
                    &verify_opts,
                )
                .await;
                std::process::exit(batch::exit_code(&results));
            }
            BatchCommands::Install {
                packages,
                ecosystem,
                unverified,
                yes,
            } => {
                let allow_unverified = unverified || cli.unverified;
                batch::install_batch(
                    packages,
                    ecosystem.as_deref(),
                    allow_unverified,
                    cli.node_url.as_deref(),
                    &verify_opts,
                    yes,
                )
                .await?;
            }
            BatchCommands::VerifyDeps { manifest } => {
                let results = batch::verify_dependencies(
                    manifest.as_deref(),
                    cli.node_url.as_deref(),
                    &verify_opts,
                )
                .await?;
                std::process::exit(batch::exit_code(&results));
            }
        },

        // ── New commands ──────────────────────────────────────────────────────
        Commands::Doctor {
            testnet,
            faucet_url,
            eth_rpc_url,
            explorer_url,
            skip_explorer,
            skip_drip,
            recipient,
        } => {
            doctor::run(doctor::DoctorOptions {
                node_url: cli.node_url.as_deref(),
                json: json_out,
                testnet,
                faucet_url: faucet_url.as_deref(),
                eth_rpc_url: eth_rpc_url.as_deref(),
                explorer_url: explorer_url.as_deref(),
                skip_explorer,
                skip_drip,
                recipient: recipient.as_deref(),
            })
            .await?;
        }
        Commands::Search { query, ecosystem } => {
            search::run(
                &query,
                ecosystem.as_deref(),
                cli.node_url.as_deref(),
                json_out,
            )
            .await?;
        }
        Commands::Info { package, ecosystem } => {
            info::run(
                &package,
                ecosystem.as_deref(),
                cli.node_url.as_deref(),
                json_out,
            )
            .await?;
        }
        Commands::Graph {
            package,
            ecosystem,
            depth,
        } => {
            graph::run(
                &package,
                ecosystem.as_deref(),
                depth,
                cli.node_url.as_deref(),
                json_out,
            )
            .await?;
        }
        Commands::Diff {
            pkg_a,
            pkg_b,
            ecosystem,
        } => {
            diff::run(
                &pkg_a,
                &pkg_b,
                ecosystem.as_deref(),
                cli.node_url.as_deref(),
                json_out,
            )
            .await?;
        }
        Commands::Policy { command } => match command {
            PolicyCommands::Show { pubkey } => {
                policy::show(pubkey.as_deref(), cli.node_url.as_deref(), json_out).await?;
            }
            PolicyCommands::Apply {
                policy_file,
                dry_run,
            } => {
                policy::apply(&policy_file, dry_run).await?;
            }
            PolicyCommands::Init => {
                policy::show_policy_init()?;
            }
        },
        Commands::Sbom {
            package,
            ecosystem,
            format,
            save,
            workspace,
            lockfile,
        } => {
            let fmt: sbom::SbomFormat = format.parse()?;
            sbom::run(
                package.as_deref(),
                ecosystem.as_deref(),
                fmt,
                save.as_deref(),
                cli.node_url.as_deref(),
                workspace,
                lockfile.as_deref(),
            )
            .await?;
        }
        Commands::SupplyChain { command } => match command {
            SupplyChainCommands::Check { lockfile, policy } => {
                supply_chain::run_check(lockfile.as_deref(), policy.as_deref())?;
            }
        },
        Commands::Update {
            check,
            yes,
            version,
        } => {
            update::run(check, yes, version.as_deref()).await?;
        }
        Commands::Multisig { command } => match command {
            MultisigCommands::Init {
                tarball,
                threshold,
                session_out,
                publisher_address,
            } => {
                multisig::init(
                    &tarball,
                    threshold,
                    &publisher_address,
                    cli.node_url.as_deref(),
                    &session_out,
                )
                .await?;
            }
            MultisigCommands::Sign { session, key } => {
                let key_content = std::fs::read_to_string(&key)
                    .with_context(|| format!("Cannot read key file: {}", key.display()))?;
                multisig::sign(&session, key_content.trim())?;
            }
            MultisigCommands::Submit { session, manifest } => {
                multisig::submit(&session, manifest.as_deref(), cli.node_url.as_deref()).await?;
            }
        },
        Commands::Init => {
            wizard::run(cli.node_url).await?;
        }
        Commands::ChainSpec { command } => {
            chain_spec::run(command).await?;
        }
        Commands::Testnet { command } => match command {
            TestnetCommands::Start {
                nodes,
                port_base,
                data_dir,
                background,
            } => {
                testnet::start_cluster(nodes, port_base, data_dir, background).await?;
            }
            TestnetCommands::Stop { data_dir } => {
                testnet::stop_cluster(data_dir).await?;
            }
            TestnetCommands::Drip {
                address,
                faucet_url,
            } => {
                testnet::drip(&address, faucet_url.as_deref()).await?;
            }
            TestnetCommands::Status { node_url } => {
                testnet::status(node_url.as_deref()).await?;
            }
            TestnetCommands::StakePublisher {
                amount,
                key_file,
                key_ref,
                key,
                rpc_url,
            } => {
                let amount_wei = secret_input::parse_token_amount_wei(&amount)?;
                let key = secret_input::staking_key(
                    key_file.as_deref(),
                    key_ref.as_deref(),
                    key.as_deref(),
                )?;
                testnet::stake_publisher(amount_wei, &key, rpc_url.as_deref()).await?;
            }
            TestnetCommands::StakeValidator {
                amount,
                key_file,
                key_ref,
                key,
                rpc_url,
            } => {
                let amount_wei = secret_input::parse_token_amount_wei(&amount)?;
                let key = secret_input::staking_key(
                    key_file.as_deref(),
                    key_ref.as_deref(),
                    key.as_deref(),
                )?;
                testnet::stake_validator(amount_wei, &key, rpc_url.as_deref()).await?;
            }
            TestnetCommands::Docs => {
                testnet::docs();
            }
            TestnetCommands::Reset { data_dir, yes } => {
                testnet::reset(data_dir, yes)?;
            }
        },
        Commands::Observer { command } => match command {
            ObserverCommands::Status { lb_url, replicas } => {
                observer::status(&lb_url, &replicas).await?;
            }
            ObserverCommands::Probe { lb_url, count } => {
                observer::probe_drill(&lb_url, count).await?;
            }
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-03 regression guard: clap validates the whole command tree,
    /// including global-arg id collisions across subcommands (the
    /// `recovery reconstruct` `--output` panic class).
    #[test]
    fn cli_command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    /// Every leaf command must at least parse with its required
    /// arguments. A derive-level collision or a required-arg mistake
    /// then fails in CI instead of in a user's terminal.
    #[test]
    fn cli_parses_every_leaf_command() {
        let addr = "0x0000000000000000000000000000000000000001";
        let cases: &[&[&str]] = &[
            &["creg", "install", "express@4.18.0"],
            &["creg", "status", "express@4.18.0"],
            &["creg", "performance", "validator-1"],
            &["creg", "chain-record", "npm:express@4.18.0"],
            &["creg", "publish", "pkg.tgz"],
            &["creg", "submit-signed", "signed.json"],
            &[
                "creg",
                "recovery",
                "split",
                "--key",
                "k.hex",
                "--guardians",
                "a,b",
            ],
            &["creg", "recovery", "reconstruct", "s1.json", "s2.json"],
            &[
                "creg",
                "--output",
                "json",
                "recovery",
                "reconstruct",
                "s1.json",
                "s2.json",
                "--output-path",
                "out.enc",
                "--passphrase-ref",
                "env:CREG_TEST_PASS",
            ],
            &["creg", "setup-shims"],
            &["creg", "remove-shims"],
            &["creg", "cache"],
            &["creg", "cache", "--clear"],
            &["creg", "keygen"],
            &["creg", "keygen", "validator", "--scheme", "hybrid"],
            &["creg", "lockfile"],
            &["creg", "audit"],
            &["creg", "verify", "express@4.18.0"],
            &[
                "creg",
                "witness",
                "run",
                "--log-id",
                "log1",
                "--log-pubkey",
                "ab",
                "--witness-id",
                "w1",
            ],
            &["creg", "evidence", "verify-witness", "w.json"],
            &["creg", "evidence", "verify-equivocation", "e.json"],
            &["creg", "watch"],
            &["creg", "stake", "1"],
            &["creg", "console"],
            &["creg", "dashboard"],
            &["creg", "blocks"],
            &["creg", "completions", "bash"],
            &["creg", "config", "init"],
            &["creg", "config", "show"],
            &["creg", "config", "get", "node.url"],
            &["creg", "batch", "verify", "a@1.0.0"],
            &["creg", "batch", "install", "a@1.0.0"],
            &["creg", "batch", "verify-deps"],
            &["creg", "doctor"],
            &["creg", "search", "express"],
            &["creg", "info", "express@4.18.0"],
            &["creg", "graph", "express@4.18.0"],
            &["creg", "diff", "a@1.0.0", "b@2.0.0"],
            &["creg", "policy", "show"],
            &["creg", "policy", "apply", "p.toml"],
            &["creg", "policy", "init"],
            &["creg", "sbom"],
            &["creg", "supply-chain", "check"],
            &["creg", "update"],
            &[
                "creg",
                "multisig",
                "init",
                "t.tgz",
                "--publisher-address",
                addr,
            ],
            &["creg", "multisig", "sign", "s.json", "-k", "k.hex"],
            &["creg", "multisig", "submit", "s.json"],
            &["creg", "init"],
            &["creg", "testnet", "start"],
            &["creg", "testnet", "stop"],
            &["creg", "testnet", "drip", addr],
            &["creg", "testnet", "status"],
            &["creg", "testnet", "stake-publisher", "1"],
            &["creg", "testnet", "stake-validator", "100"],
            &["creg", "testnet", "docs"],
            &["creg", "testnet", "reset"],
            &["creg", "chain-spec", "validate", "spec.json"],
            &["creg", "chain-spec", "sign-hybrid", "spec.json"],
            &["creg", "chain-spec", "compute-genesis-hash", "spec.json"],
            &["creg", "chain-spec", "diff"],
            &[
                "creg",
                "chain-spec",
                "schedule-hybrid-activation",
                "spec.json",
                "--height",
                "100",
                "--out",
                "out.json",
            ],
            &["creg", "chain-spec", "publisher-sunset-readiness"],
            &["creg", "observer", "status"],
            &["creg", "observer", "probe"],
            &["creg", "login"],
            &["creg", "logout"],
            &["creg", "profile"],
            &["creg", "profile", "show"],
            &["creg", "profile", "clear"],
            &["creg", "ai", "check"],
            &["creg", "ai", "probe"],
            &["creg", "validator", "onboard"],
            &["creg", "validator", "status"],
            &["creg", "validator", "doctor"],
            &[
                "creg",
                "validator",
                "concentration",
                "--placement",
                "p.json",
            ],
        ];
        for args in cases {
            assert!(
                Cli::try_parse_from(*args).is_ok(),
                "leaf command must parse: {args:?}"
            );
        }
    }

    #[test]
    fn cli_parses_operator_diagnostics_and_login_binding_flags() {
        let ai_check = Cli::try_parse_from([
            "creg",
            "ai",
            "check",
            "--config",
            "/tmp/validator-ai.toml",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            ai_check.command,
            Commands::Ai {
                command: AiCommands::Check { json: true, .. }
            }
        ));

        let ai_probe = Cli::try_parse_from([
            "creg",
            "ai",
            "probe",
            "--provider",
            "fast",
            "--operator-key-file",
            "/tmp/operator-ipc-keys.json",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            ai_probe.command,
            Commands::Ai {
                command: AiCommands::Probe { json: true, .. }
            }
        ));

        let doc = Cli::try_parse_from([
            "creg",
            "validator",
            "doctor",
            "--zones",
            "--operator-key-file",
            "/tmp/operator-ipc-keys.json",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            doc.command,
            Commands::Validator {
                command: ValidatorCommands::Doctor {
                    zones: true,
                    json: true,
                    ..
                }
            }
        ));

        let val_status = Cli::try_parse_from([
            "creg",
            "validator",
            "status",
            "--node-id",
            "ext-val-test",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            val_status.command,
            Commands::Validator {
                command: ValidatorCommands::Status {
                    node_id: Some(_),
                    json: true,
                    ..
                }
            }
        ));

        let login = Cli::try_parse_from([
            "creg",
            "login",
            "--token",
            "e30=",
            "--publisher-key-file",
            "/tmp/publisher.key",
        ])
        .unwrap();
        assert!(matches!(
            login.command,
            Commands::Login {
                token: Some(_),
                publisher_key_file: Some(_),
                ..
            }
        ));

        let v4_verify = Cli::try_parse_from([
            "creg",
            "--require-v4-quorum",
            "verify",
            "npm:express@4.18.0",
            "--json",
        ])
        .unwrap();
        assert!(v4_verify.require_v4_quorum);
        assert!(matches!(
            v4_verify.command,
            Commands::Verify { json: true, .. }
        ));

        let ev_witness = Cli::try_parse_from([
            "creg",
            "evidence",
            "verify-witness",
            "/tmp/witness.json",
            "--spec",
            "/tmp/chain-spec.json",
            "--height",
            "10",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            ev_witness.command,
            Commands::Evidence {
                command: EvidenceCommands::VerifyWitness {
                    height: Some(10),
                    json: true,
                    ..
                }
            }
        ));

        let ev_equivocation = Cli::try_parse_from([
            "creg",
            "evidence",
            "verify-equivocation",
            "/tmp/evidence.json",
            "--spec",
            "/tmp/chain-spec.json",
            "--history",
            "/tmp/history.json",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            ev_equivocation.command,
            Commands::Evidence {
                command: EvidenceCommands::VerifyEquivocation {
                    history: Some(_),
                    json: true,
                    ..
                }
            }
        ));

        let slash_proposal = Cli::try_parse_from([
            "creg",
            "evidence",
            "slash-proposal",
            "/tmp/evidence.json",
            "--spec",
            "/tmp/chain-spec.json",
            "--history",
            "/tmp/history.json",
            "--exact-amount-wei",
            "30000000000000000000",
            "--json",
        ])
        .unwrap();
        match slash_proposal.command {
            Commands::Evidence {
                command:
                    EvidenceCommands::SlashProposal {
                        severity,
                        exact_amount_wei,
                        json,
                        ..
                    },
            } => {
                assert_eq!(severity, "critical");
                assert_eq!(exact_amount_wei.as_deref(), Some("30000000000000000000"));
                assert!(json);
            }
            _ => panic!("slash-proposal did not parse as an evidence subcommand"),
        }
    }

    #[test]
    fn cli_parses_validator_transition_workflow_commands() {
        let build = Cli::try_parse_from([
            "creg",
            "validator",
            "transition",
            "build",
            "--spec",
            "/tmp/chain-spec.json",
            "--node-url",
            "https://api.example.test",
            "--replace-validator",
            "r9-val-1",
            "--add-validator",
            "/tmp/new-member.json",
            "--effective-height",
            "5",
            "--previous-block-hash",
            "ab",
            "--out",
            "/tmp/transition-unsigned.json",
            "--json",
        ])
        .expect("build parses");
        match build.command {
            Commands::Validator {
                command:
                    ValidatorCommands::Transition {
                        command:
                            validator_transition::ValidatorTransitionCommands::Build {
                                spec,
                                node_url,
                                replace_validator,
                                add_validator,
                                effective_height,
                                json,
                                ..
                            },
                    },
            } => {
                assert_eq!(spec.to_string_lossy(), "/tmp/chain-spec.json");
                assert_eq!(node_url.as_deref(), Some("https://api.example.test"));
                assert_eq!(replace_validator.as_deref(), Some("r9-val-1"));
                assert_eq!(
                    add_validator
                        .as_deref()
                        .map(|path| path.to_string_lossy().into_owned()),
                    Some("/tmp/new-member.json".to_string())
                );
                assert_eq!(effective_height, 5);
                assert!(json);
            }
            _ => panic!("validator transition build did not parse"),
        }

        let combine = Cli::try_parse_from([
            "creg",
            "validator",
            "transition",
            "combine",
            "--snapshot",
            "/tmp/transition-unsigned.json",
            "--witness",
            "/tmp/w1.json",
            "--witness",
            "/tmp/w2.json",
            "--spec",
            "/tmp/chain-spec.json",
            "--history",
            "/tmp/history.json",
            "--out",
            "/tmp/transition-certified.json",
        ])
        .expect("combine parses");
        match combine.command {
            Commands::Validator {
                command:
                    ValidatorCommands::Transition {
                        command:
                            validator_transition::ValidatorTransitionCommands::Combine {
                                witness, ..
                            },
                    },
            } => assert_eq!(witness.len(), 2),
            _ => panic!("validator transition combine did not parse"),
        }

        let sign = Cli::try_parse_from([
            "creg",
            "validator",
            "transition",
            "sign",
            "--snapshot",
            "/tmp/transition-unsigned.json",
            "--validator-id",
            "r9-val-1",
            "--ed",
            "/run/creg/ed.key",
            "--pq",
            "/run/creg/pq.key",
            "--out",
            "/tmp/w1.json",
        ])
        .expect("sign parses");
        match sign.command {
            Commands::Validator {
                command:
                    ValidatorCommands::Transition {
                        command: validator_transition::ValidatorTransitionCommands::Sign { pq, .. },
                    },
            } => assert!(pq.is_some()),
            _ => panic!("validator transition sign did not parse"),
        }

        let verify = Cli::try_parse_from([
            "creg",
            "validator",
            "transition",
            "verify",
            "--certificate",
            "/tmp/transition-certified.json",
            "--spec",
            "/tmp/chain-spec.json",
            "--history",
            "/tmp/history.json",
            "--json",
        ])
        .expect("verify parses");
        assert!(matches!(
            verify.command,
            Commands::Validator {
                command: ValidatorCommands::Transition {
                    command: validator_transition::ValidatorTransitionCommands::Verify {
                        json: true,
                        ..
                    }
                }
            }
        ));

        let submit = Cli::try_parse_from([
            "creg",
            "validator",
            "transition",
            "submit",
            "--certificate",
            "/tmp/transition-certified.json",
            "--validator-url",
            "http://127.0.0.1:8081",
        ])
        .expect("submit parses");
        assert!(matches!(
            submit.command,
            Commands::Validator {
                command: ValidatorCommands::Transition {
                    command: validator_transition::ValidatorTransitionCommands::Submit { .. }
                }
            }
        ));

        let incomplete = Cli::try_parse_from([
            "creg",
            "validator",
            "transition",
            "build",
            "--spec",
            "/tmp/chain-spec.json",
            "--replace-validator",
            "r9-val-1",
        ]);
        assert!(
            incomplete.is_err(),
            "replace-validator requires add-validator"
        );
    }
}
