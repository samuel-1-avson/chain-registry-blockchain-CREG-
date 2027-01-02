use super::*;
use rand::RngCore;

pub(super) fn wallet_file(path: &Path) {
    let mut secret = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(secret.as_mut());
    private_write(path, &Zeroizing::new(hex::encode(*secret))).unwrap();
}

#[test]
fn restart_preserves_identity_and_export_contains_only_public_fields() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("profiles");
    private_dir(&root).unwrap();
    let wallet = root.join("external");
    wallet_file(&wallet);
    let dir = root.join("operator-one");
    let pass = "fixture passphrase";
    let original = create(&dir, "node-one", &wallet, pass).unwrap();
    for name in [PROFILE, IDENTITY] {
        let text = fs::read_to_string(dir.join(name)).unwrap();
        assert!(text.starts_with("CREG-ENC-V1\n"));
        assert!(!text.contains("node-one"));
        assert!(!text.contains("external"));
    }
    assert!(create(&dir, "another", &wallet, pass).is_err());
    let loaded = unlock(&dir, pass).unwrap();
    assert!(loaded == original);
    let output = root.join("enrollment.json");
    export(&loaded, &output).unwrap();
    assert!(export(&loaded, &output).is_err());
    let exported: serde_json::Value = serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
    let fields = exported.as_object().unwrap();
    assert_eq!(fields.len(), 8);
    for field in [
        "schema_version",
        "chain_id",
        "genesis_commitment",
        "node_id",
        "eth_address",
        "ed25519_pubkey",
        "pq_pubkey",
        "pq_binding_signature",
    ] {
        assert!(fields.contains_key(field), "missing {field}");
    }
    assert!(unlock(&dir, "incorrect").is_err());
    fs::remove_file(&wallet).unwrap();
    wallet_file(&wallet);
    assert!(unlock(&dir, pass).is_err());
    let mut encrypted = fs::read(dir.join(PROFILE)).unwrap();
    let last = encrypted
        .iter_mut()
        .rev()
        .find(|b| b.is_ascii_hexdigit())
        .unwrap();
    *last = if *last == b'0' { b'1' } else { b'0' };
    fs::write(dir.join(PROFILE), encrypted).unwrap();
    assert!(read_encrypted(&dir.join(PROFILE), pass).is_err());
    assert!(unlock(&dir, pass).is_err());
}

#[test]
fn endpoints_must_be_public_and_have_a_port() {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    for addr in [
        SocketAddr::from((Ipv4Addr::LOCALHOST, 9001)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 9001)),
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 9001)),
        SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 9001)),
        SocketAddr::from(([8, 8, 8, 8], 0)),
    ] {
        assert!(endpoint(&addr.to_string()).is_err());
    }
    assert!(endpoint(&SocketAddr::from(([8, 8, 8, 8], 9001)).to_string()).is_ok());
}

#[test]
fn proof_and_network_must_match_the_actual_signer() {
    let signer = SigningKey::generate(SignatureScheme::HybridEd25519MlDsa44V1, &mut OsRng);
    let other = SigningKey::generate(SignatureScheme::HybridEd25519MlDsa44V1, &mut OsRng);
    let public = Enrollment::new("node-one", &signer, String::new()).unwrap();
    public.verify(&signer).unwrap();
    assert!(public.verify(&other).is_err());
    for field in [
        "node_id",
        "chain_id",
        "genesis_commitment",
        "ed25519_pubkey",
        "pq_pubkey",
        "pq_binding_signature",
    ] {
        let mut modified = serde_json::to_value(&public).unwrap();
        modified[field] = "changed".into();
        let altered: Enrollment = serde_json::from_value(modified).unwrap();
        assert!(altered.verify(&signer).is_err(), "{field}");
    }
}

#[test]
fn storage_refuses_plaintext_incomplete_and_redirected_profiles() {
    let temp = tempfile::tempdir().unwrap();
    // Joining ".." to a Windows verbatim path silently removes the tested component.
    #[cfg(windows)]
    let dir = temp.path().join("candidate");
    #[cfg(not(windows))]
    let dir = temp.path().canonicalize().unwrap().join("candidate");
    private_dir(&dir).unwrap();
    private_write(&dir.join(PROFILE), "{}").unwrap();
    assert!(unlock(&dir, "fixture").is_err());
    assert!(read_encrypted(&dir.join(PROFILE), "fixture").is_err());
    assert!(validate_path(&dir.join("../other")).is_err());
    fs::create_dir(dir.join(".git")).unwrap();
    assert!(validate_path(&dir.join("other")).is_err());
}

#[cfg(unix)]
#[test]
fn private_inputs_reject_links_and_group_readable_files() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let file = dir.join("source");
    wallet_file(&file);
    let link = dir.join("link");
    symlink(&file, &link).unwrap();
    assert!(read_input(&link).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(read_input(&file).is_err());
}

#[test]
fn host_inputs_never_unlock_the_candidate_or_read_key_material() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("profiles");
    let dir = root.join("candidate");
    private_dir(&root).unwrap();
    private_dir(&dir).unwrap();
    private_write(&dir.join(PROFILE), "this envelope cannot be decrypted").unwrap();
    let image = format!("example/observer@sha256:{}", "a".repeat(64));
    let config = serde_json::json!({"image":image,"p2p_port":9001});
    private_write(&dir.join("runtime.json"), &config.to_string()).unwrap();
    private_write(
        &dir.join("node.env"),
        "CREG_ETH_RPC=https://rpc.example\nCREG_PEERS=https://peer.example\n\
         CREG_P2P_SEEDS=/dns4/seed.example/tcp/9001\nCREG_IPFS_URL=http://kubo.example\n\
         CREG_OPERATOR_API_KEY=redacted-fixture\nCREG_SCANNER_PROFILE_DIGEST=fixture\n",
    )
    .unwrap();
    let (data, pinned, env) = host_inputs("candidate", Some(&root)).unwrap();
    assert_eq!(data, dir.join("data"));
    assert_eq!(pinned, image);
    assert!(env.contains("CREG_IPFS_URL="));
    assert!(!dir.join(IDENTITY).exists());
    assert!(host_inputs("../candidate", Some(&root)).is_err());
}
