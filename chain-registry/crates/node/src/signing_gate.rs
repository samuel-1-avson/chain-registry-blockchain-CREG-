//! Fail-closed pre-vote security gate (V05).
//!
//! Startup validates the public-validator sandbox policy, host Docker-socket
//! policy and runtime sandbox self-test while an auto-activating candidate is
//! still a non-voting observer. Those checks must be re-evaluated immediately
//! before any activation path enables the signing role: startup
//! auto-activation in `main.rs` and in-process candidate promotion in
//! `consensus_admission::try_activate_candidate_validator`.

use crate::config::NodeConfig;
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
    pub public_validator: bool,
    pub dev_sandbox_requested: bool,
    pub allow_docker_socket_opt_out: bool,
    pub docker_socket_present: bool,
    pub mountinfo: String,
    /// `None` when the node is not a public validator (the sandbox posture is
    /// only policy-enforced for public validators).
    pub sandbox: Option<SandboxStatus>,
}

#[cfg(test)]
impl PreVoteGateFacts {
    /// Clean private-validator host (no public-validator policy applies).
    pub(crate) fn isolated_test_default() -> Self {
        Self {
            public_validator: false,
            dev_sandbox_requested: false,
            allow_docker_socket_opt_out: false,
            docker_socket_present: false,
            mountinfo: String::new(),
            sandbox: None,
        }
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

/// Evaluate the fail-closed pre-vote security gate for a node about to assume
/// the validator signing role.
pub async fn pre_vote_gate_errors(config: &NodeConfig) -> Vec<String> {
    pre_vote_gate_errors_with(config, &host_pre_vote_facts().await)
}

/// Collect the facts the gate needs. This can take seconds when the sandbox
/// container is stuck, so do not call it while holding the node state lock.
#[cfg(not(test))]
pub(crate) async fn host_pre_vote_facts() -> PreVoteGateFacts {
    let public_validator = crate::config::creg_public_validator();
    let sandbox = if public_validator {
        // A single attempt: refusing is safe because activation is retried.
        Some(validator::sandbox_backend::probe_engine_status(Duration::ZERO).await)
    } else {
        None
    };
    PreVoteGateFacts {
        public_validator,
        dev_sandbox_requested: common::parse_env_bool("CREG_DEV_SANDBOX"),
        allow_docker_socket_opt_out: common::parse_env_bool("CREG_ALLOW_DOCKER_SOCKET"),
        docker_socket_present: std::path::Path::new("/var/run/docker.sock").exists(),
        mountinfo: std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
        sandbox,
    }
}

#[cfg(test)]
pub(crate) async fn host_pre_vote_facts() -> PreVoteGateFacts {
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

    let mut errors =
        voting.mal001_public_validator_errors(facts.public_validator, facts.dev_sandbox_requested);
    errors.extend(voting.no_docker_socket_errors(
        facts.docker_socket_present,
        &facts.mountinfo,
        facts.allow_docker_socket_opt_out,
    ));

    if facts.public_validator {
        match facts.sandbox.as_ref() {
            Some(sandbox) => {
                if sandbox.dev_bypass {
                    errors.push(format!(
                        "MAL-001: public validator detected sandbox dev bypass at runtime \
                         (engine={}). Rebuild with the secure fleet image or unset \
                         CREG_DEV_SANDBOX.",
                        sandbox.engine
                    ));
                } else if let Some(reason) = sandbox.self_test_error.as_deref() {
                    errors.push(format!(
                        "MAL-001: public validator sandbox self-test failed (engine={}): {}",
                        sandbox.engine, reason
                    ));
                } else if !sandbox.isolated {
                    errors.push(format!(
                        "MAL-001: public validator requires an isolated sandbox engine (got '{}'). \
                         Install Firecracker/jailer (Tier 1) or hardened nsjail + pinned rootfs \
                         (Tier 2) before serving public traffic.",
                        sandbox.engine
                    ));
                }
            }
            None => errors.push(
                "MAL-001: public validator sandbox status unavailable; refusing pre-vote \
                 activation"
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
            public_validator: true,
            dev_sandbox_requested: false,
            allow_docker_socket_opt_out: false,
            docker_socket_present: false,
            mountinfo: String::new(),
            sandbox: Some(ready_sandbox_status()),
        }
    }

    #[test]
    fn known_ready_public_validator_runtime_is_allowed_for_observer_config() {
        let config = NodeConfig::default();
        assert!(!config.is_validator, "fixture must start as an observer");
        let errors = pre_vote_gate_errors_with(&config, &public_ready_facts());
        assert!(errors.is_empty(), "expected clean gate, got {errors:?}");
    }

    #[test]
    fn non_public_validator_without_sandbox_facts_is_allowed() {
        let config = NodeConfig::default();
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
        facts.dev_sandbox_requested = true;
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
        let testnet = NodeConfig {
            is_testnet: true,
            ..NodeConfig::default()
        };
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
}
