use super::*;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    image: String,
    p2p_port: std::num::NonZeroU16,
}

pub(super) struct Plan {
    pub args: Vec<String>,
    // Keep files until the engine has established the read-only mounts.
    pub staging: tempfile::TempDir,
}

const REQUIRED: &[&str] = &[
    "CREG_ETH_RPC",
    "CREG_PEERS",
    "CREG_P2P_SEEDS",
    "CREG_IPFS_URL",
    "CREG_OPERATOR_API_KEY",
    "CREG_SCANNER_PROFILE_DIGEST",
];
const OPTIONAL: &[&str] = &[
    "CREG_ETH_RPC_FALLBACKS",
    "CREG_P2P_MAX_PEERS_PER_SUBNET",
    "CREG_OSV_SNAPSHOT_EPOCH",
    "CREG_OSV_CONSENSUS",
    "CREG_OSV_BLOCK_CRITICAL",
];

pub(super) fn check_env(text: &str) -> Result<()> {
    let mut seen = HashSet::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .context("Expected explicit settings in node.env")?;
        ensure!(
            (REQUIRED.contains(&name) || OPTIONAL.contains(&name))
                && seen.insert(name)
                && !value.trim().is_empty()
                && !value.chars().any(char::is_control),
            "Unexpected, empty or duplicate setting in node.env"
        );
    }
    ensure!(
        REQUIRED.iter().all(|name| seen.contains(name)),
        "Missing required candidate settings"
    );
    Ok(())
}

fn mount(path: &Path, target: &str, readonly: bool) -> Result<String> {
    let source = path.to_str().context("Invalid mount path")?;
    ensure!(
        !source.contains([',', '"']) && !source.chars().any(char::is_control),
        "Unsafe bind mount path"
    );
    let mode = if readonly { ",readonly" } else { "" };
    Ok(format!("type=bind,source={source},target={target}{mode}"))
}

fn tmpfs() -> Result<tempfile::TempDir> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            rustix::process::geteuid().as_raw() == 10002,
            "Run as the dedicated Linux node user (UID 10002)"
        );
        let root = Path::new("/dev/shm");
        validate_path(root)?;
        ensure!(
            rustix::fs::statfs(root)?.f_type as u64 == 0x01021994,
            "Memory-backed tmpfs required"
        );
        let temp = tempfile::Builder::new()
            .prefix("creg-candidate-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(root)?;
        check_private(temp.path(), true)?;
        Ok(temp)
    }
    #[cfg(not(target_os = "linux"))]
    anyhow::bail!("Local Linux tmpfs required")
}

pub(crate) fn runtime_container_args() -> Vec<String> {
    [
        "create",
        "--pull=never",
        "--restart=no",
        "--read-only",
        "--user",
        "10002:10002",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        "512",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=512m",
        "--tmpfs",
        "/run:rw,nosuid,nodev,size=64m",
        "--tmpfs",
        "/var/lib/creg-sandbox-scratch:rw,nosuid,nodev,size=1g,uid=10002,gid=10002,mode=0700",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

pub(crate) fn runtime_seccomp() -> &'static str {
    include_str!("../../../../../config/sandbox/zone3-docker-seccomp.json")
}

fn configuration(dir: &Path) -> Result<(Settings, Zeroizing<String>)> {
    let config = dir.join("runtime.json");
    check_private(&config, false)?;
    let settings: Settings = serde_json::from_slice(&bounded_read(&config, 8192)?)
        .map_err(|_| anyhow::anyhow!("Invalid runtime.json"))?;
    let (repo, digest) = settings
        .image
        .split_once("@sha256:")
        .context("Pinned image digest required")?;
    ensure!(
        valid_id(digest)
            && !repo.is_empty()
            && !repo.starts_with('-')
            && repo
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"./-_:".contains(&c)),
        "Invalid pinned image"
    );
    let env_path = dir.join("node.env");
    check_private(&env_path, false)?;
    let raw = Zeroizing::new(bounded_read(&env_path, 64 * 1024)?);
    let env = std::str::from_utf8(&raw).map_err(|_| anyhow::anyhow!("Invalid node.env UTF-8"))?;
    check_env(env)?;
    Ok((settings, Zeroizing::new(env.to_owned())))
}

pub(in crate::validator_candidate) fn host_configuration(
    dir: &Path,
) -> Result<(String, Zeroizing<String>)> {
    let (settings, env) = configuration(dir)?;
    Ok((settings.image, env))
}

pub(in crate::validator_candidate) fn verify_data_mount_path(path: &Path) -> Result<()> {
    mount(path, "/data", false)?;
    Ok(())
}

pub(super) fn prepare(
    dir: &Path,
    profile: &Profile,
    identity: &KeyFileV2,
    passfile: Option<&Path>,
    binding: &str,
) -> Result<Plan> {
    let (settings, env) = configuration(dir)?;
    let scanner = dir.join("scanner");
    validate_path(&scanner)?;
    for name in [
        "rules/supply_chain.yar",
        "known_malicious_hashes.json",
        "osv_snapshot.json",
    ] {
        let file = scanner.join(name);
        validate_path(&file)?;
        ensure!(file.is_file(), "Incomplete scanner bundle");
    }
    let data = dir.join(&profile.data_dir);
    for secret in std::iter::once(profile.evm_key_file.as_path()).chain(passfile) {
        let path = secret.canonicalize()?;
        ensure!(
            !path.starts_with(data.canonicalize()?) && !path.starts_with(scanner.canonicalize()?),
            "Credentials must be outside mounted directories"
        );
    }
    stage(
        tmpfs()?,
        &settings,
        &profile.enrollment.node_id,
        (
            &Zeroizing::new(hex::encode(identity.ed25519_seed().as_slice())),
            &Zeroizing::new(hex::encode(identity.mldsa44_seed().as_slice())),
        ),
        binding,
        (&data, &scanner),
        &env,
    )
}

fn stage(
    temp: tempfile::TempDir,
    settings: &Settings,
    node: &str,
    seeds: (&str, &str),
    binding: &str,
    (data, scanner): (&Path, &Path),
    env: &str,
) -> Result<Plan> {
    let file = |name: &str| temp.path().join(name);
    let ed = file("ed");
    let pq = file("pq");
    private_write(&ed, seeds.0)?;
    private_write(&pq, seeds.1)?;
    private_write(&file("node.env"), env)?;
    private_write(&file("seccomp.json"), runtime_seccomp())?;
    let mut args = runtime_container_args();
    args.extend([
        "--security-opt".into(),
        format!("seccomp={}", file("seccomp.json").display()),
        "--label".into(),
        format!("dev.creg.candidate={binding}"),
        "--publish".into(),
        format!("{}::8081", std::net::Ipv4Addr::LOCALHOST),
        "--publish".into(),
        format!("{}:9001/tcp", settings.p2p_port),
        "--env-file".into(),
        file("node.env").display().to_string(),
        "--mount".into(),
        mount(&ed, "/keys/ed", true)?,
        "--mount".into(),
        mount(&pq, "/keys/pq", true)?,
        "--mount".into(),
        mount(data, "/data", false)?,
        "--mount".into(),
        mount(scanner, "/scanner", true)?,
    ]);
    for value in [
        format!("CREG_NODE_ID={node}"),
        format!("CREG_CHAIN_ID={CHAIN_ID}"),
        format!("CREG_CHAIN_SPEC_URL={}", crate::validator_preflight::SPEC),
        "CREG_TESTNET=true".into(),
        "CREG_IS_VALIDATOR=false".into(),
        "CREG_ADMISSION_AUTO_ACTIVATE=true".into(),
        "CREG_DATA_DIR=/data".into(),
        "CREG_VALIDATOR_KEY_FILE=/keys/ed".into(),
        "CREG_VALIDATOR_PQ_KEY_FILE=/keys/pq".into(),
        format!("CREG_LISTEN={}:8081", std::net::Ipv4Addr::UNSPECIFIED),
        format!(
            "CREG_P2P_LISTEN=/ip4/{}/tcp/9001",
            std::net::Ipv4Addr::UNSPECIFIED
        ),
        "CREG_YARA_RULES_DIR=/scanner/rules".into(),
        "CREG_THREAT_DB_PATH=/scanner/known_malicious_hashes.json".into(),
        "CREG_OSV_SNAPSHOT_PATH=/scanner/osv_snapshot.json".into(),
        "CREG_OSV_LIVE_FALLBACK=false".into(),
        "CREG_EXPOSE_PUBLIC_METRICS_DOCS=false".into(),
    ] {
        args.extend(["--env".into(), value]);
    }
    args.push(settings.image.clone());
    Ok(Plan {
        args,
        staging: temp,
    })
}

#[test]
fn staged_material_is_file_only_and_removed_on_success_and_error() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("private");
    private_dir(&root).unwrap();
    let config = Settings {
        image: format!("local/node@sha256:{}", "a".repeat(64)),
        p2p_port: 9001.try_into().unwrap(),
    };
    let scanner = root.join("scanner");
    for data in [root.join("data"), root.join("bad,mount")] {
        let scratch = tempfile::tempdir_in(&root).unwrap();
        let path = scratch.path().to_owned();
        // Intentionally invalid, non-key markers. No usable material on disk.
        let plan = stage(
            scratch,
            &config,
            "one",
            ("marker-ed", "marker-pq"),
            "binding",
            (&data, &scanner),
            "marker-env",
        );
        if data.ends_with("data") {
            let plan = plan.unwrap();
            for name in ["ed", "pq", "node.env", "seccomp.json"] {
                check_private(&path.join(name), false).unwrap();
            }
            let cmd = plan.args.join(" ");
            assert!(!cmd.contains("marker-") && !cmd.contains("docker.sock"));
            for expected in [
                "--pull=never",
                "--restart=no",
                "--read-only",
                "CREG_IS_VALIDATOR=false",
                "CREG_ADMISSION_AUTO_ACTIVATE=true",
                "CREG_VALIDATOR_KEY_FILE=/keys/ed",
                "CREG_VALIDATOR_PQ_KEY_FILE=/keys/pq",
                "target=/keys/ed,readonly",
                "target=/keys/pq,readonly",
                "target=/scanner,readonly",
                "target=/data",
            ] {
                assert!(cmd.contains(expected), "missing {expected}");
            }
            plan.staging.close().unwrap();
        } else {
            assert!(plan.is_err());
        }
        assert!(!path.exists());
    }
}
