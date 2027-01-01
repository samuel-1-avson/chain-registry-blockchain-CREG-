use std::process::Command;

fn candidate(verb: &str, name: &str, expected: &str) {
    let home = tempfile::tempdir().unwrap();
    let profiles = home.path().join("profiles");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_creg"));
    cmd.current_dir(home.path())
        .args([
            "validator",
            "candidate",
            verb,
            "--profile",
            name,
            "--profiles-dir",
        ])
        .arg(&profiles)
        .args(["--passphrase-file", "absent", "--json"]);
    if verb == "init" {
        std::fs::write(home.path().join("spec"), "{}").unwrap();
        std::fs::write(home.path().join("signature"), "invalid").unwrap();
        cmd.args([
            "--node-id",
            "candidate-one",
            "--evm-key-file",
            "absent-wallet",
            "--spec",
            "spec",
            "--signature",
            "signature",
        ]);
    }
    if verb == "export" {
        cmd.args(["--out", "public.json"]);
    }
    let output = cmd.output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains(expected), "{error}");
    assert!(!profiles.exists());
    assert!(!home.path().join("public.json").exists());
}

#[test]
fn init_checks_spec_before_accessing_credentials_or_creating_files() {
    candidate("init", "local", "Invalid R9.1 chain spec");
}

#[test]
fn profile_name_cannot_redirect_storage() {
    candidate("init", "../other", "Invalid profile name");
}

#[test]
fn existing_identity_commands_never_create_replacement_keys() {
    for verb in ["verify", "show", "export"] {
        candidate(verb, "local", "Candidate profile unavailable");
    }
}

#[test]
fn reject_parent_components_before_absolute_path_normalization() {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_creg"))
        .current_dir(home.path())
        .args([
            "validator",
            "candidate",
            "show",
            "--profile",
            "local",
            "--profiles-dir",
            "child/../profiles",
            "--passphrase-file",
            "absent",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Invalid candidate file path"));
}

#[test]
fn lifecycle_commands_never_create_a_new_profile_or_fall_back_to_r7() {
    for verb in ["start", "inspect", "stop"] {
        candidate(verb, "absent", "Candidate profile unavailable");
    }
}

#[test]
fn launch_rejects_conflicting_signing_configuration_before_unlock() {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_creg"))
        .current_dir(home.path())
        .env("CREG_IS_VALIDATOR", "true")
        .args([
            "validator",
            "candidate",
            "start",
            "--profile",
            "one",
            "--profiles-dir",
            "profiles",
            "--passphrase-file",
            "missing",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Conflicting validator environment"));
    assert!(!home.path().join("profiles").exists());
}
