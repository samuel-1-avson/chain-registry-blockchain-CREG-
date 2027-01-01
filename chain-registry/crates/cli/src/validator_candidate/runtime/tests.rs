use super::*;
use std::cell::{Cell, RefCell};

#[derive(Default)]
struct Fake {
    running: Cell<bool>,
    replaced: Cell<bool>,
    fail: Cell<bool>,
    calls: RefCell<Vec<String>>,
}
fn id() -> String {
    "a".repeat(64)
}

impl Engine for Fake {
    async fn command(&self, args: &[&str]) -> Result<String> {
        self.calls.borrow_mut().push(args.join(" "));
        match args[0] {
            "ps" => Ok(if self.running.get() {
                id()
            } else {
                String::new()
            }),
            "create" => Ok(id()),
            "start" => {
                self.running.set(true);
                Ok(id())
            }
            "stop" => {
                assert_eq!(args.last().copied(), Some(id().as_str()));
                self.running.set(false);
                Ok(id())
            }
            "inspect" => Ok(format!(
                "{} {} {} no",
                id(),
                if self.running.get() {
                    "running"
                } else {
                    "exited"
                },
                if self.replaced.get() {
                    "foreign"
                } else {
                    "binding"
                }
            )),
            _ => panic!("unexpected Docker operation"),
        }
    }
    async fn health(&self, _: &str, _: &str) -> Result<bool> {
        ensure!(!self.fail.get(), "wrong node");
        Ok(false)
    }
}

#[tokio::test]
async fn refuses_foreign_or_duplicate_runtimes_without_stopping_them() {
    let docker = Fake::default();
    docker.running.set(true);
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap().join("profile");
    private_dir(&dir).unwrap();
    let runtime = Runtime {
        engine: &docker,
        dir: &dir,
        binding: "binding",
        node: "one",
    };
    assert!(runtime.current().await.is_err());
    runtime.record(&id()).unwrap();
    assert!(runtime.ensure_stopped().await.is_err());
    docker.replaced.set(true);
    assert!(runtime.stop(None).await.is_err());
    assert!(docker.running.get());
    docker.replaced.set(false);
    assert!(runtime.stop(Some(&"b".repeat(64))).await.is_err());
    assert!(docker.running.get());
    runtime.stop(Some(&id())).await.unwrap();
    assert!(!docker.running.get());
    assert!(runtime.ensure_stopped().await.is_ok());
    assert!(!docker.calls.borrow().iter().any(|s| s.starts_with("rm ")));
}

#[tokio::test]
async fn failed_health_stops_only_the_just_created_container() {
    let docker = Fake::default();
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap().join("profile");
    private_dir(&dir).unwrap();
    let runtime = Runtime {
        engine: &docker,
        dir: &dir,
        binding: "binding",
        node: "one",
    };
    docker.fail.set(true);
    assert!(runtime.launch(&["create"], || Ok(())).await.is_err());
    assert!(!docker.running.get());
    assert!(docker.calls.borrow().iter().any(|s| s.starts_with("stop ")));
    docker.fail.set(false);
    assert_eq!(
        runtime.launch(&["create"], || Ok(())).await.unwrap().state,
        "observer"
    );
}

#[test]
fn lock_is_exclusive_and_released_on_drop() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("profile.enc");
    fs::write(&file, "fixture").unwrap();
    let guard = lock(&file).unwrap();
    assert!(lock(&file).is_err());
    drop(guard);
    assert!(lock(&file).is_ok());
}

#[test]
fn operator_settings_cannot_supply_signer_or_override_observer() {
    let required = [
        "CREG_P2P_SEEDS",
        "CREG_PEERS",
        "CREG_IPFS_URL",
        "CREG_ETH_RPC",
        "CREG_OPERATOR_API_KEY",
        "CREG_SCANNER_PROFILE_DIGEST",
    ];
    let env = required.map(|name| format!("{name}=fixture")).join("\n");
    check_env(&env).unwrap();
    for name in [
        "CREG_IS_VALIDATOR",
        "CREG_VALIDATOR_KEY",
        "CREG_VALIDATOR_PQ_KEY_FILE",
        "CREG_CHAIN_ID",
        "CREG_DEV_SANDBOX",
        "CREG_PEERS",
        "CREG_ADMISSION_AUTO_ACTIVATE",
        "CREG_NODE_ID",
    ] {
        assert!(
            check_env(&format!("{env}\n{name}=override")).is_err(),
            "{name}"
        );
    }
}

#[test]
fn receipt_requires_full_container_id_and_local_health_checks_both_network_pins() {
    assert!(!valid_id("short"));
    assert!(valid_id(&id()));
    let mut stats = serde_json::json!({"chain_id":CHAIN_ID,"spec_signature_verified":true,
       "genesis_hash":crate::validator_preflight::API_BLOCK_ZERO,"tip_height":2,"finalized_height":1});
    let health = serde_json::json!({"status":"ok","node_id":"one","is_validator":false});
    assert!(!checked_health("one", &health, &stats).unwrap());
    assert!(checked_health("two", &health, &stats).is_err());
    stats["genesis_hash"] = SPEC_GENESIS.into();
    assert!(checked_health("one", &health, &stats).is_err());
}
