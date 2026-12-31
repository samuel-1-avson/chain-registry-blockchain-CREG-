//! Fail-closed pre-vote security gate (V05).
//!
//! Startup validates the configuration, host Docker-socket policy and sandbox
//! while an auto-activating candidate is still a non-voting observer, so it
//! skips what only applies to validators. Those checks must be evaluated
//! immediately before any activation path enables the signing role: startup
//! auto-activation in `main.rs` and in-process candidate promotion in
//! `consensus_admission::try_activate_candidate_validator`.

use crate::config::{missing_sync_peers_error, partition_config_errors, NodeConfig, PolicyEnv};
use std::time::Duration;
use validator::sandbox::SandboxStatus;

/// How long startup waits for a separate sandbox container to report its
/// self-test. Its first self-test hashes the whole rootfs and runs two
/// packages, so it can take a while on a small host.
pub const SANDBOX_STARTUP_WAIT: Duration = Duration::from_secs(180);

/// Host and runtime facts evaluated by the pre-vote gate. Kept as plain data
/// so known-ready and denied postures can be unit-tested without probing the
/// host running the tests.
#[derive(Debug, Clone)]
pub(crate) struct PreVoteGateFacts {
    pub env: PolicyEnv,
    /// Built with `phase-c-real-fleet`, like the published node image.
    pub fleet_build: bool,
    pub allow_docker_socket_opt_out: bool,
    pub docker_socket_present: bool,
    pub mountinfo: String,
    /// `None` when this node does not need an isolated sandbox to sign.
    pub sandbox: Option<SandboxStatus>,
}

#[cfg(test)]
impl PreVoteGateFacts {
    /// Clean private-validator host running a development build.
    pub(crate) fn isolated_test_default() -> Self {
        Self {
            env: PolicyEnv::default(),
            fleet_build: false,
            allow_docker_socket_opt_out: false,
            docker_socket_present: false,
            mountinfo: String::new(),
            sandbox: None,
        }
    }
}

/// A testnet candidate that has everything a validator needs.
#[cfg(test)]
pub(crate) fn candidate_test_config() -> NodeConfig {
    NodeConfig {
        validator_privkey: Some("aa".repeat(32).into()),
        is_testnet: true,
        staking_addr: format!("0x{:040x}", 1),
        eth_rpc_url: "http://127.0.0.1:8545".into(),
        ipfs_url: "http://127.0.0.1:5001".into(),
        p2p_seeds: vec!["/ip4/127.0.0.1/tcp/9000".into()],
        peers: vec!["http://127.0.0.1:8080".into()],
        block_interval_secs: 1,
        ..NodeConfig::default()
    }
}

#[cfg(test)]
pub(crate) fn ready_sandbox_status() -> SandboxStatus {
    SandboxStatus {
        engine: "nsjail".into(),
        dev_bypass: false,
        isolated: true,
        degraded: false,
        note: String::new(),
        cgroup_v2: Default::default(),
        self_test_error: None,
    }
}

#[cfg(test)]
tokio::task_local! {
    static TEST_PRE_VOTE_FACTS: PreVoteGateFacts;
}

/// Run `future` with the gate evaluating `facts` instead of host probes.
/// Unit-test builds default to [`PreVoteGateFacts::isolated_test_default`] so
/// activation tests are deterministic on hosts that expose a Docker socket.
#[cfg(test)]
pub(crate) async fn with_test_pre_vote_facts<F: std::future::Future>(
    facts: PreVoteGateFacts,
    future: F,
) -> F::Output {
    TEST_PRE_VOTE_FACTS.scope(facts, future).await
}

/// Whether a validator with this configuration must run packages in an isolated
/// sandbox.
///
/// `CREG_PUBLIC_VALIDATOR=true` always asks for it, but leaving that unset must
/// not turn the check off: fleet builds and every node outside testnet need the
/// sandbox too. Only a private testnet lab can opt out, by asking for the
/// sandbox bypass itself (`CREG_TESTNET=true` and `CREG_DEV_SANDBOX=true`).
fn isolated_sandbox_required(is_testnet: bool, fleet_build: bool, env: &PolicyEnv) -> bool {
    let lab_opt_out = is_testnet && env.dev_sandbox;
    env.public_validator || ((fleet_build || !is_testnet) && !lab_opt_out)
}

/// [`isolated_sandbox_required`] for this build and process environment.
pub fn requires_isolated_sandbox(is_testnet: bool) -> bool {
    isolated_sandbox_required(
        is_testnet,
        cfg!(feature = "phase-c-real-fleet"),
        &PolicyEnv::from_env(),
    )
}

/// MAL-001: why `sandbox` is not good enough for a validator that needs an
/// isolated one. Shared by startup and the pre-vote gate.
pub(crate) fn sandbox_error(sandbox: &SandboxStatus) -> Option<String> {
    let engine = &sandbox.engine;
    if sandbox.dev_bypass {
        return Some(format!(
            "MAL-001: validator detected sandbox dev bypass at runtime (engine={engine}). \
             Rebuild with the secure fleet image or unset CREG_DEV_SANDBOX."
        ));
    }
    if let Some(reason) = sandbox.self_test_error.as_deref() {
        return Some(format!(
            "MAL-001: validator sandbox self-test failed, so packages are not executed \
             (engine={engine}): {reason}"
        ));
    }
    if !sandbox.isolated {
        return Some(format!(
            "MAL-001: validator requires an isolated sandbox engine (got '{engine}'). \
             Install Firecracker/jailer (Tier 1) or hardened nsjail + pinned rootfs (Tier 2). \
             Isolated lab nodes may set CREG_TESTNET=true and CREG_DEV_SANDBOX=true."
        ));
    }
    if sandbox.degraded {
        return Some(format!(
            "MAL-001: validator sandbox is degraded (engine={engine}): {}",
            sandbox.note
        ));
    }
    None
}

/// Evaluate the fail-closed pre-vote security gate for a node about to assume
/// the validator signing role.
pub async fn pre_vote_gate_errors(config: &NodeConfig) -> Vec<String> {
    pre_vote_gate_errors_with(config, &host_pre_vote_facts(config.is_testnet).await)
}

/// Collect the facts the gate needs. This can take seconds when the sandbox
/// container is stuck, so do not call it while holding the node state lock.
#[cfg(not(test))]
pub(crate) async fn host_pre_vote_facts(is_testnet: bool) -> PreVoteGateFacts {
    let sandbox = if requires_isolated_sandbox(is_testnet) {
        // A single attempt: refusing is safe because activation is retried.
        Some(validator::sandbox_backend::probe_engine_status(Duration::ZERO).await)
    } else {
        None
    };
    PreVoteGateFacts {
        env: PolicyEnv::from_env(),
        fleet_build: cfg!(feature = "phase-c-real-fleet"),
        allow_docker_socket_opt_out: common::parse_env_bool("CREG_ALLOW_DOCKER_SOCKET"),
        docker_socket_present: std::path::Path::new("/var/run/docker.sock").exists(),
        mountinfo: std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
        sandbox,
    }
}

#[cfg(test)]
pub(crate) async fn host_pre_vote_facts(_is_testnet: bool) -> PreVoteGateFacts {
    TEST_PRE_VOTE_FACTS
        .try_with(Clone::clone)
        .unwrap_or_else(|_| PreVoteGateFacts::isolated_test_default())
}

/// Pure gate decision shared by every activation path.
///
/// The node is always evaluated as a validator: `config.is_validator` may
/// still be false because the candidate only becomes a signer after this gate
/// passes.
pub(crate) fn pre_vote_gate_errors_with(
    config: &NodeConfig,
    facts: &PreVoteGateFacts,
) -> Vec<String> {
    let mut voting = config.clone();
    voting.is_validator = true;

    let env = &facts.env;

    let (_, mut errors) = partition_config_errors(&voting.validate_with(env), true);
    errors.extend(voting.validate_production_security_with(env));
    errors.extend(missing_sync_peers_error(&voting, env));
    errors.extend(voting.mal001_public_validator_errors(env.public_validator, env.dev_sandbox));
    errors.extend(voting.no_docker_socket_errors(
        facts.docker_socket_present,
        &facts.mountinfo,
        facts.allow_docker_socket_opt_out,
    ));
    if isolated_sandbox_required(voting.is_testnet, facts.fleet_build, env) {
        match facts.sandbox.as_ref() {
            Some(sandbox) => errors.extend(sandbox_error(sandbox)),
            None => errors.push(
                "MAL-001: validator sandbox status unavailable; refusing pre-vote activation"
                    .into(),
            ),
        }
    }

    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NodeConfig;

    fn public_ready_facts() -> PreVoteGateFacts {
        PreVoteGateFacts {
            env: PolicyEnv {
                public_validator: true,
                ..PolicyEnv::default()
            },
            sandbox: Some(ready_sandbox_status()),
            ..PreVoteGateFacts::isolated_test_default()
        }
    }

    #[test]
    fn known_ready_public_validator_runtime_is_allowed_for_observer_config() {
        let config = candidate_test_config();
        assert!(!config.is_validator, "fixture must start as an observer");
        let errors = pre_vote_gate_errors_with(&config, &public_ready_facts());
        assert!(errors.is_empty(), "expected clean gate, got {errors:?}");
    }

    #[test]
    fn non_public_validator_without_sandbox_facts_is_allowed() {
        let config = candidate_test_config();
        let errors = pre_vote_gate_errors_with(&config, &PreVoteGateFacts::isolated_test_default());
        assert!(errors.is_empty(), "expected clean gate, got {errors:?}");
    }

    #[test]
    fn denied_when_sandbox_engine_is_not_isolated() {
        let config = NodeConfig::default();
        let mut facts = public_ready_facts();
        facts.sandbox = Some(SandboxStatus {
            engine: "none".into(),
            isolated: false,
            ..ready_sandbox_status()
        });
        let errors = pre_vote_gate_errors_with(&config, &facts);
        assert!(
            errors
                .iter()
                .any(|error| error.contains("requires an isolated sandbox engine")),
            "got {errors:?}"
        );
    }

    #[test]
    fn denied_when_sandbox_self_test_fails_or_rootfs_is_missing() {
        let config = NodeConfig::default();
        let mut facts = public_ready_facts();
        facts.sandbox = Some(SandboxStatus {
            isolated: false,
            self_test_error: Some("nsjail self-test failed: pinned rootfs digest mismatch".into()),
            ..ready_sandbox_status()
        });
        let errors = pre_vote_gate_errors_with(&config, &facts);
        assert!(
            errors.iter().any(|error| {
                error.contains("self-test failed") && error.contains("rootfs digest mismatch")
            }),
            "got {errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|error| error.contains("requires an isolated sandbox engine")),
            "self-test failure must be reported as the primary reason: {errors:?}"
        );
    }

    #[test]
    fn denied_when_the_sandbox_container_gives_no_status() {
        let mut facts = public_ready_facts();
        facts.sandbox = Some(SandboxStatus {
            engine: "unavailable".into(),
            isolated: false,
            degraded: true,
            self_test_error: Some("the separate sandbox container gave no usable status".into()),
            ..ready_sandbox_status()
        });
        let errors = pre_vote_gate_errors_with(&NodeConfig::default(), &facts);
        assert!(
            errors
                .iter()
                .any(|error| error.starts_with("MAL-001") && error.contains("no usable status")),
            "got {errors:?}"
        );
    }

    #[test]
    fn denied_when_runtime_uses_dev_bypass() {
        let config = NodeConfig::default();
        let mut facts = public_ready_facts();
        facts.sandbox = Some(SandboxStatus {
            engine: "dev-bypass".into(),
            dev_bypass: true,
            isolated: false,
            ..ready_sandbox_status()
        });
        let errors = pre_vote_gate_errors_with(&config, &facts);
        assert!(
            errors.iter().any(|error| error.contains("dev bypass")),
            "got {errors:?}"
        );
    }

    #[test]
    fn denied_when_sandbox_status_is_unavailable_for_public_validator() {
        let config = NodeConfig::default();
        let mut facts = public_ready_facts();
        facts.sandbox = None;
        let errors = pre_vote_gate_errors_with(&config, &facts);
        assert!(
            errors
                .iter()
                .any(|error| error.contains("sandbox status unavailable")),
            "got {errors:?}"
        );
    }

    #[test]
    fn denied_when_public_validator_requests_dev_sandbox_bypass() {
        let config = NodeConfig::default();
        let mut facts = public_ready_facts();
        facts.env.dev_sandbox = true;
        let errors = pre_vote_gate_errors_with(&config, &facts);
        assert!(
            errors
                .iter()
                .any(|error| error.contains("CREG_DEV_SANDBOX=true is forbidden")),
            "got {errors:?}"
        );
    }

    #[test]
    fn denied_when_docker_socket_is_present_or_mounted() {
        let config = NodeConfig::default();
        let mut present = public_ready_facts();
        present.docker_socket_present = true;
        let errors = pre_vote_gate_errors_with(&config, &present);
        assert!(
            errors.iter().any(|error| error.contains("SBX-01")),
            "got {errors:?}"
        );

        let mut mounted = public_ready_facts();
        mounted.mountinfo =
            "115 81 0:54 / /var/run/docker.sock rw,nosuid,nodev - tmpfs tmpfs rw\n".into();
        let errors = pre_vote_gate_errors_with(&config, &mounted);
        assert!(
            errors.iter().any(|error| error.contains("SBX-01")),
            "got {errors:?}"
        );

        // The mount policy applies to non-public validators too: the signing
        // role is about to be enabled regardless of the public-validator flag.
        let mut private_validator = PreVoteGateFacts::isolated_test_default();
        private_validator.docker_socket_present = true;
        let errors = pre_vote_gate_errors_with(&config, &private_validator);
        assert!(
            errors.iter().any(|error| error.contains("SBX-01")),
            "got {errors:?}"
        );
    }

    #[test]
    fn docker_socket_opt_out_requires_explicit_isolated_testnet_lab() {
        let testnet = candidate_test_config();
        let facts = PreVoteGateFacts {
            docker_socket_present: true,
            allow_docker_socket_opt_out: true,
            ..PreVoteGateFacts::isolated_test_default()
        };
        assert!(pre_vote_gate_errors_with(&testnet, &facts).is_empty());

        // Opt-out flag without testnet mode is still denied in production.
        let mainnet = NodeConfig::default();
        let errors = pre_vote_gate_errors_with(&mainnet, &facts);
        assert!(
            errors.iter().any(|error| error.contains("SBX-01")),
            "got {errors:?}"
        );
    }

    #[track_caller]
    fn assert_refused(config: &NodeConfig, facts: &PreVoteGateFacts, reason: &str) {
        let errors = pre_vote_gate_errors_with(config, facts);
        assert!(
            errors.iter().any(|error| error.contains(reason)),
            "expected a refusal that names {reason:?}, got {errors:?}"
        );
    }

    #[track_caller]
    fn assert_allowed(config: &NodeConfig, facts: &PreVoteGateFacts) {
        let errors = pre_vote_gate_errors_with(config, facts);
        assert!(errors.is_empty(), "expected clean gate, got {errors:?}");
    }

    /// What an operator gets from the published image when nothing about the
    /// sandbox is set: `CREG_PUBLIC_VALIDATOR` is unset.
    fn fleet_facts(sandbox: Option<SandboxStatus>) -> PreVoteGateFacts {
        PreVoteGateFacts {
            fleet_build: true,
            sandbox,
            ..PreVoteGateFacts::isolated_test_default()
        }
    }

    fn no_sandbox_engine() -> SandboxStatus {
        SandboxStatus {
            engine: "none".into(),
            isolated: false,
            degraded: true,
            ..ready_sandbox_status()
        }
    }

    #[test]
    fn fleet_build_needs_an_isolated_sandbox_without_the_public_validator_flag() {
        let config = candidate_test_config();
        assert_refused(
            &config,
            &fleet_facts(Some(no_sandbox_engine())),
            "requires an isolated sandbox engine",
        );
        assert_refused(&config, &fleet_facts(None), "sandbox status unavailable");
        assert_allowed(&config, &fleet_facts(Some(ready_sandbox_status())));
    }

    #[test]
    fn node_outside_testnet_needs_an_isolated_sandbox_in_any_build() {
        let config = NodeConfig {
            is_testnet: false,
            ..candidate_test_config()
        };
        let mut facts = PreVoteGateFacts::isolated_test_default();
        assert_refused(&config, &facts, "sandbox status unavailable");
        facts.sandbox = Some(ready_sandbox_status());
        assert_allowed(&config, &facts);
    }

    #[test]
    fn only_a_private_testnet_lab_can_opt_out_of_the_isolated_sandbox() {
        let testnet = candidate_test_config();
        let mut facts = fleet_facts(None);
        facts.env.dev_sandbox = true;
        assert_allowed(&testnet, &facts);

        let mainnet = NodeConfig {
            is_testnet: false,
            ..candidate_test_config()
        };
        assert_refused(&mainnet, &facts, "sandbox status unavailable");

        facts.env.public_validator = true;
        assert_refused(&testnet, &facts, "sandbox status unavailable");
    }

    #[test]
    fn denied_when_the_sandbox_is_degraded() {
        let sandbox = SandboxStatus {
            degraded: true,
            ..ready_sandbox_status()
        };
        assert_refused(
            &candidate_test_config(),
            &fleet_facts(Some(sandbox)),
            "degraded",
        );
    }

    #[test]
    fn denied_when_the_validator_api_accepts_any_web_origin() {
        let config = candidate_test_config();
        let mut facts = PreVoteGateFacts::isolated_test_default();
        facts.env.wildcard_cors = true;
        assert_refused(&config, &facts, "CREG_CORS_ALLOWED_ORIGINS=*");
        facts.env.allow_wildcard_cors = true;
        assert_allowed(&config, &facts);
    }

    #[test]
    fn denied_without_p2p_seeds_or_sync_peers() {
        let no_seeds = NodeConfig {
            p2p_seeds: Vec::new(),
            ..candidate_test_config()
        };
        let no_peers = NodeConfig {
            peers: Vec::new(),
            ..candidate_test_config()
        };
        let mut facts = PreVoteGateFacts::isolated_test_default();
        assert_refused(&no_seeds, &facts, "dialable P2P seed");
        assert_refused(&no_peers, &facts, "CREG_PEERS");

        facts.env.allow_empty_p2p_seeds = true;
        assert_allowed(&no_seeds, &facts);
        assert_allowed(&no_peers, &facts);
    }

    #[test]
    fn denied_when_the_configuration_is_only_good_enough_for_an_observer() {
        let facts = PreVoteGateFacts::isolated_test_default();
        let no_staking_address = NodeConfig {
            staking_addr: String::new(),
            ..candidate_test_config()
        };
        assert_refused(&no_staking_address, &facts, "CREG_STAKING_ADDR");

        // Votes are hybrid from the activation height, so a validator needs
        // its ML-DSA-44 seed; an observer starts without one.
        let no_hybrid_key = NodeConfig {
            vote_v4_activation_height: Some(1),
            ..candidate_test_config()
        };
        assert_refused(&no_hybrid_key, &facts, "CREG_VALIDATOR_PQ_KEY");
    }

    #[test]
    fn denied_when_production_policy_is_violated_outside_testnet() {
        let config = NodeConfig {
            is_testnet: false,
            ..candidate_test_config()
        };
        let mut facts = fleet_facts(Some(ready_sandbox_status()));
        facts.env.small_cluster_quorum = true;
        facts.env.production_secrets_errors = vec!["CREG_SECRETS_BACKEND=env".into()];
        assert_refused(&config, &facts, "CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM");
        assert_refused(&config, &facts, "CREG_SECRETS_BACKEND");
        assert_allowed(&candidate_test_config(), &facts);
    }
}
