use std::process::Command;

#[test]
fn a_failed_command_prints_the_cause_and_not_only_the_outer_error() {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_creg"))
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        // Public Anvil test key.
        .env(
            "CREG_TEST_STAKE_KEY",
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        )
        .args(["stake", "1", "--key-ref", "env:CREG_TEST_STAKE_KEY"])
        .args(["--rpc-url", "http://127.0.0.1:1"])
        .args([
            "--staking-addr",
            "0x1111111111111111111111111111111111111111",
        ])
        .args(["--token-addr", "0x2222222222222222222222222222222222222222"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("staking preflight"), "{stderr}");
    assert!(stderr.contains("read chain id from RPC"), "{stderr}");
}
