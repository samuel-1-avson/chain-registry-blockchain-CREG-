use std::process::Command;

fn creg() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_creg"));
    command.env_remove("CREG_NODE_URL");
    command
}

#[test]
fn default_onboarding_rejects_unpinned_node_without_starting_a_session() {
    let home = tempfile::tempdir().unwrap();
    let output = creg()
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .args(["validator", "onboard", "--node-url", "http://127.0.0.1:1"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("pinned R9.1 public API"));
    assert!(output.stdout.is_empty());
    assert!(!home.path().join(".creg-validator").exists());
}

#[test]
fn legacy_wallet_options_require_explicit_opt_in() {
    let output = creg()
        .args(["validator", "onboard", "--key-file", "never-read.key"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--legacy-r7"));
    assert!(output.stdout.is_empty());
}

#[test]
fn legacy_onboarding_has_no_default_endpoint() {
    let output = creg()
        .args(["validator", "onboard", "--legacy-r7", "--no-browser"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Select an R7 node with --node-url"));
    assert!(output.stdout.is_empty());
}
