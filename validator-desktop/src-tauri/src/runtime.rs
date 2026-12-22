use anyhow::{Context, Result};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::admission::{fetch_admission_view, AdmissionTarget, R7AdmissionView};
use crate::chain_client::{
    fetch_r7_certified_identity, fetch_r7_health, R7CertifiedIdentity, R7NodeHealth,
};
use crate::command::{background_command, docker_available, run_bounded, BoundedOutput};
use crate::http::now_unix_ms;
use crate::zones::default_operator_key_file;

pub(crate) const R7_CHAIN_ID: &str = "creg-phase-c-testnet-2026-09-26-r7";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentInfo {
    pub repo_root: Option<String>,
    pub compose_file: Option<String>,
    pub docker_available: bool,
    pub supervisor_binary: Option<String>,
    pub creg_cli_available: bool,
    pub default_operator_key_file: String,
    pub default_ai_config_path: String,
}

#[derive(Debug, Serialize)]
pub struct R7RuntimeStatus {
    pub container_name: String,
    pub node_id: String,
    pub container_state: String,
    /// Ed25519 key from the `dev.creg.validator` label, when the container has one.
    pub label_pubkey: Option<String>,
    pub http_url: Option<String>,
    /// Workstation time when this row's health was read.
    pub observed_at_unix_ms: i64,
    pub health: Option<R7NodeHealth>,
    pub health_error: Option<String>,
}

/// One R7 container from the Docker inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct R7Container<'a> {
    pub name: &'a str,
    pub node_id: String,
    pub state: &'a str,
    pub label_pubkey: Option<String>,
}

fn parse_r7_container(line: &str) -> Option<R7Container<'_>> {
    let mut fields = line.split_whitespace();
    let name = fields.next()?;
    let state = fields.next()?;
    if let Some(label) = fields.next() {
        let node_id = name.strip_prefix("creg-validator-")?;
        let (chain_id, public_key) = label.split_once('/')?;
        return (fields.next().is_none()
            && !node_id.is_empty()
            && chain_id == R7_CHAIN_ID
            && public_key.len() == 64
            && public_key.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| R7Container {
            name,
            node_id: node_id.to_owned(),
            state,
            label_pubkey: Some(public_key.to_ascii_lowercase()),
        });
    }

    let live_name = name.split_once("-before-").map_or(name, |(base, _)| base);
    if let Some(index) = live_name.strip_prefix("creg-phase-c-r7-v") {
        return index.parse::<u16>().ok().map(|index| R7Container {
            name,
            node_id: format!("validator-{index}"),
            state,
            label_pubkey: None,
        });
    }
    let node_id = live_name.strip_prefix("creg-validator-")?;
    node_id.strip_prefix("ext-val-cli-")?.parse::<u16>().ok()?;
    Some(R7Container {
        name,
        node_id: node_id.to_owned(),
        state,
        label_pubkey: None,
    })
}

fn r7_loopback_port(output: &str) -> Option<u16> {
    ["127.0.0.1:", "0.0.0.0:"].into_iter().find_map(|binding| {
        output.lines().find_map(|line| {
            let port = line.trim().strip_prefix(binding)?.parse::<u16>().ok()?;
            (port != 0).then_some(port)
        })
    })
}

async fn docker_status_output(args: &[&str]) -> Result<BoundedOutput> {
    let output = run_bounded("docker", args, Duration::from_secs(4), 256 * 1024)
        .await
        .context("Docker could not report the local R7 node status")?;
    anyhow::ensure!(
        output.success,
        "Docker could not report the local R7 node status: {}",
        output.stderr_summary()
    );
    Ok(output)
}

async fn r7_container_inventory() -> Result<String> {
    let output = docker_status_output(&[
        "container",
        "ls",
        "-a",
        "--filter",
        "name=creg-",
        "--format",
        r#"{{.Names}} {{.State}} {{.Label "dev.creg.validator"}}"#,
    ])
    .await?;
    Ok(output.stdout)
}

/// Names of the R7 validator containers Docker currently reports.
pub async fn r7_container_names() -> Result<Vec<String>> {
    let inventory = r7_container_inventory().await?;
    Ok(inventory
        .lines()
        .filter_map(parse_r7_container)
        .map(|container| container.name.to_string())
        .collect())
}

/// Loopback port mappings are stable while a container runs, so they are
/// cached instead of launching `docker port` for every node on every tick
/// (audit finding 10). A failed health check evicts the entry.
fn port_cache() -> &'static std::sync::Mutex<HashMap<String, (Instant, u16)>> {
    static CACHE: OnceLock<std::sync::Mutex<HashMap<String, (Instant, u16)>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

const PORT_CACHE_TTL: Duration = Duration::from_secs(300);
/// At most this many validators are probed at once.
const R7_PROBE_CONCURRENCY: usize = 4;

fn forget_port(name: &str) {
    if let Ok(mut cache) = port_cache().lock() {
        cache.remove(name);
    }
}

async fn r7_http_port(name: &str) -> Option<u16> {
    if let Ok(cache) = port_cache().lock() {
        if let Some((at, port)) = cache.get(name) {
            if at.elapsed() < PORT_CACHE_TTL {
                return Some(*port);
            }
        }
    }
    let output = docker_status_output(&["port", name, "8080/tcp"])
        .await
        .ok()?;
    let port = r7_loopback_port(&output.stdout)?;
    if let Ok(mut cache) = port_cache().lock() {
        cache.insert(name.to_string(), (Instant::now(), port));
    }
    Some(port)
}

/// The admission target for one validator, plus any disagreement between the
/// container label and the node's certified identity.
fn admission_target(
    node_id: &str,
    label_pubkey: Option<&str>,
    certified: Option<&R7CertifiedIdentity>,
) -> (AdmissionTarget, Vec<String>) {
    let mut conflicts = Vec::new();
    if let (Some(label), Some(cert)) = (label_pubkey, certified) {
        if !label.eq_ignore_ascii_case(&cert.ed25519_pubkey) {
            conflicts.push(
                "the container label key differs from the node's certified identity key"
                    .to_string(),
            );
        }
    }
    let target = AdmissionTarget {
        chain_id: R7_CHAIN_ID.to_string(),
        node_id: node_id.to_string(),
        ed25519_pubkey: label_pubkey
            .map(str::to_string)
            .or_else(|| certified.map(|cert| cert.ed25519_pubkey.to_ascii_lowercase())),
        wallet: certified.map(|cert| cert.evm_address.to_ascii_lowercase()),
    };
    (target, conflicts)
}

/// Owned copy of an inventory row, so probes can run as independent futures.
#[derive(Clone)]
struct OwnedContainer {
    name: String,
    node_id: String,
    state: String,
    label_pubkey: Option<String>,
}

async fn r7_inventory_owned() -> Result<Vec<OwnedContainer>> {
    let stdout = r7_container_inventory().await?;
    Ok(stdout
        .lines()
        .filter_map(parse_r7_container)
        .map(|c| OwnedContainer {
            name: c.name.to_string(),
            node_id: c.node_id,
            state: c.state.to_string(),
            label_pubkey: c.label_pubkey,
        })
        .collect())
}

/// Port plus verified health for one running container.
async fn probe_health(container: &OwnedContainer) -> (Option<u16>, Result<R7NodeHealth, String>) {
    let Some(port) = r7_http_port(&container.name).await else {
        return (
            None,
            Err("no loopback port is published for 8080/tcp".to_string()),
        );
    };
    match fetch_r7_health(port, &container.node_id, R7_CHAIN_ID).await {
        Ok(health) => (Some(port), Ok(health)),
        Err(err) => {
            forget_port(&container.name);
            (Some(port), Err(format!("{err:#}")))
        }
    }
}

/// Fast local health for every R7 container. Admission is fetched separately
/// (see [`get_r7_admission`]) so slow remote queries never delay this view.
pub async fn get_r7_runtime_status() -> Result<Vec<R7RuntimeStatus>> {
    let containers = r7_inventory_owned().await?;
    let mut runtimes: Vec<R7RuntimeStatus> = futures_util::stream::iter(containers)
        .map(|container| async move {
            let (port, health) = if container.state == "running" {
                let (port, health) = probe_health(&container).await;
                (port, Some(health))
            } else {
                (None, None)
            };
            let (health, health_error) = match health {
                Some(Ok(h)) => (Some(h), None),
                Some(Err(e)) => (None, Some(e)),
                None => (None, None),
            };
            R7RuntimeStatus {
                container_name: container.name,
                node_id: container.node_id,
                container_state: container.state,
                label_pubkey: container.label_pubkey,
                http_url: port.map(|p| format!("http://127.0.0.1:{p}")),
                observed_at_unix_ms: now_unix_ms(),
                health,
                health_error,
            }
        })
        .buffer_unordered(R7_PROBE_CONCURRENCY)
        .collect()
        .await;
    runtimes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    Ok(runtimes)
}

/// Admission and certified identity for one running, verified validator.
#[derive(Debug, Serialize)]
pub struct R7AdmissionRow {
    pub container_name: String,
    pub node_id: String,
    pub certified_identity: Option<R7CertifiedIdentity>,
    pub admission: Option<R7AdmissionView>,
    pub error: Option<String>,
    pub observed_at_unix_ms: i64,
}

/// Admission for every running R7 validator, on its own (slower) cadence.
/// Each node's identity is verified again before it is queried, so a row is
/// always about the validator it names.
pub async fn get_r7_admission() -> Result<Vec<R7AdmissionRow>> {
    let containers = r7_inventory_owned().await?;
    let mut rows: Vec<R7AdmissionRow> =
        futures_util::stream::iter(containers.into_iter().filter(|c| c.state == "running"))
            .map(|container| async move {
                let (port, health) = probe_health(&container).await;
                let mut row = R7AdmissionRow {
                    container_name: container.name.clone(),
                    node_id: container.node_id.clone(),
                    certified_identity: None,
                    admission: None,
                    error: None,
                    observed_at_unix_ms: now_unix_ms(),
                };
                match (port, health) {
                    (Some(port), Ok(_)) => {
                        let certified = fetch_r7_certified_identity(port, &container.node_id).await;
                        let (target, conflicts) = admission_target(
                            &container.node_id,
                            container.label_pubkey.as_deref(),
                            certified.as_ref(),
                        );
                        let base = format!("http://127.0.0.1:{port}");
                        row.admission =
                            Some(fetch_admission_view(target, Some(&base), conflicts).await);
                        row.certified_identity = certified;
                    }
                    (_, Err(err)) => row.error = Some(format!("validator not verified: {err}")),
                    (None, Ok(_)) => row.error = Some("no loopback port".to_string()),
                }
                row.observed_at_unix_ms = now_unix_ms();
                row
            })
            .buffer_unordered(R7_PROBE_CONCURRENCY)
            .collect()
            .await;
    rows.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    Ok(rows)
}

pub fn find_repo_root() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.to_path_buf());
        }
    }
    // A local build can find its source checkout when launched from Explorer.
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")));

    for start in candidates {
        let mut cursor = Some(start.as_path());
        while let Some(dir) = cursor {
            if dir
                .join("chain-registry")
                .join("docker-compose.validator-v2.yml")
                .exists()
            {
                return Some(dir.to_path_buf());
            }
            if dir.join("docker-compose.validator-v2.yml").exists() {
                if let Some(parent) = dir.parent() {
                    return Some(parent.to_path_buf());
                }
            }
            cursor = dir.parent();
        }
    }
    None
}

fn find_binary_on_disk(repo_root: Option<&Path>, names: &[&str]) -> Option<String> {
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    let mut dirs_to_check = Vec::new();
    if let Ok(target) = std::env::var("CARGO_TARGET_DIR") {
        let p = PathBuf::from(target);
        dirs_to_check.push(p.join("release"));
        dirs_to_check.push(p.join("debug"));
    }
    if let Some(home) = dirs::home_dir() {
        let creg_target = home.join(".cargo-targets").join("creg");
        dirs_to_check.push(creg_target.join("release"));
        dirs_to_check.push(creg_target.join("debug"));
    }
    if let Some(root) = repo_root {
        // A checkout that has built the CLI must use its own build first: the
        // shipped `dist-bin` copy can predate flags the console passes, e.g.
        // `validator onboard --manage-existing` (WP-6.1 tab check).
        dirs_to_check.push(root.join("chain-registry").join("target").join("release"));
        dirs_to_check.push(root.join("chain-registry").join("target").join("debug"));
        dirs_to_check.push(root.join("chain-registry").join("dist-bin"));
    }

    for name in names {
        let file_name = format!("{name}{exe_suffix}");
        for dir in &dirs_to_check {
            let candidate = dir.join(&file_name);
            if candidate.is_file() {
                return Some(candidate.display().to_string());
            }
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for entry in std::env::split_paths(&path_var) {
                let candidate = entry.join(&file_name);
                if candidate.is_file() {
                    return Some(candidate.display().to_string());
                }
            }
        }
    }
    None
}

pub async fn detect_environment() -> EnvironmentInfo {
    let repo_root = find_repo_root();
    let compose_file = repo_root
        .as_ref()
        .map(|r| {
            r.join("chain-registry")
                .join("docker-compose.validator-v2.yml")
        })
        .filter(|p| p.exists())
        .map(|p| p.display().to_string());

    let docker_available = docker_available().await;

    // Only the supervisor owns and contains all four zones; a bare
    // creg-consensusd is not offered as a stand-in (audit finding 4).
    let supervisor_binary = find_binary_on_disk(repo_root.as_deref(), &["creg-node-supervisor"]);
    let creg_cli_available = find_binary_on_disk(repo_root.as_deref(), &["creg"]).is_some();

    let default_ai = std::env::var("CREG_AI_CONFIG")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            dirs::home_dir()
                .map(|h| h.join(".creg").join("validator-ai.toml"))
                .unwrap_or_else(|| PathBuf::from(ai_config::DEFAULT_AI_CONFIG_PATH))
                .display()
                .to_string()
        });

    EnvironmentInfo {
        repo_root: repo_root.map(|r| r.display().to_string()),
        compose_file,
        docker_available,
        supervisor_binary,
        creg_cli_available,
        default_operator_key_file: default_operator_key_file().display().to_string(),
        default_ai_config_path: default_ai,
    }
}

/// A `creg` CLI from a local build directory or PATH (development fallback
/// when no CLI is bundled next to the console).
pub fn creg_cli_on_disk() -> Option<PathBuf> {
    find_binary_on_disk(find_repo_root().as_deref(), &["creg"]).map(PathBuf::from)
}

pub async fn open_validator_onboarding(container_name: Option<&str>) -> Result<Option<String>> {
    let repo_root = find_repo_root();
    let bundled_cli = crate::buildinfo::bundled_cli_path();
    let is_bundled = bundled_cli.is_some();
    let cli = bundled_cli
        .or_else(|| find_binary_on_disk(repo_root.as_deref(), &["creg"]).map(PathBuf::from))
        .context("Install a CREG CLI build that includes 'creg validator preflight'")?;
    // A release console only drives the CLI from the same release (audit finding 8).
    if let Some(release) = crate::buildinfo::static_info().release_version {
        let probe = crate::buildinfo::probe_cli(&cli, is_bundled, Some(&release)).await;
        if probe.matches_app != Some(true) {
            anyhow::bail!(
                "This console is release {release}, but {} reports {}. Reinstall the console so its bundled CREG CLI matches.",
                cli.display(),
                probe
                    .version
                    .map_or_else(|| "no usable version".to_string(), |v| format!("version {v}"))
            );
        }
    }
    let mut command = background_command(cli);
    command
        .env_remove("CREG_NODE_URL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let Some(container_name) = container_name else {
        // A distinct verb is essential: an older PATH binary would interpret
        // `onboard` as R7 wallet enrollment, not the read-only R9.1 check.
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            command.args(["validator", "preflight"]).output(),
        )
        .await
        .context("R9.1 validator preflight timed out")?
        .context("Could not run R9.1 validator preflight")?;
        if !output.status.success() {
            let reason: String = String::from_utf8_lossy(&output.stderr)
                .chars()
                .filter(|ch| !ch.is_control())
                .take(400)
                .collect();
            anyhow::bail!("R9.1 preflight failed. {reason}");
        }
        return Ok(Some(String::from_utf8(output.stdout)?.trim().to_owned()));
    };
    {
        let inventory = r7_container_inventory().await?;
        let R7Container { name, node_id, .. } = inventory
            .lines()
            .filter_map(parse_r7_container)
            .find(|container| container.name == container_name && container.state == "running")
            .context("The selected R7 validator is no longer running")?;
        let port = r7_http_port(name)
            .await
            .context("The selected validator has no local HTTP port")?;
        fetch_r7_health(port, &node_id, R7_CHAIN_ID)
            .await
            .context("Could not verify the selected validator and signed R7 network")?;
        let local = format!("http://127.0.0.1:{port}");
        command.args([
            "validator",
            "onboard",
            "--legacy-r7",
            "--node-url",
            &local,
            "--manage-existing",
            "--node-id",
            &node_id,
            "--local-node-url",
            &local,
        ]);
    }
    if let Some(root) = &repo_root {
        command.current_dir(root);
    }
    let mut child = command
        .spawn()
        .context("Could not start CREG validator onboarding")?;
    let stdout = child
        .stdout
        .take()
        .context("Onboarding output unavailable")?;
    let mut lines = BufReader::new(stdout).lines();
    let started = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
        .await
        .context("Timed out starting CREG validator onboarding")??;
    if !started.is_some_and(|line| line.starts_with("Validator onboarding: http://127.0.0.1:")) {
        let output = child.wait_with_output().await?;
        let reason: String = String::from_utf8_lossy(&output.stderr)
            .chars()
            .filter(|ch| !ch.is_control())
            .take(400)
            .collect();
        anyhow::bail!("Could not start validator onboarding. {reason}");
    }
    tokio::spawn(async move {
        while let Ok(Some(_)) = lines.next_line().await {}
        let _ = child.wait().await;
    });
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container<'a>(
        name: &'a str,
        node_id: &str,
        state: &'a str,
        label_pubkey: Option<String>,
    ) -> Option<R7Container<'a>> {
        Some(R7Container {
            name,
            node_id: node_id.to_owned(),
            state,
            label_pubkey,
        })
    }

    #[test]
    fn repo_target_build_wins_over_the_shipped_dist_bin() {
        let root = std::env::temp_dir().join(format!("creg-cli-search-{}", std::process::id()));
        let dist = root.join("chain-registry").join("dist-bin");
        let debug = root.join("chain-registry").join("target").join("debug");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::create_dir_all(&debug).unwrap();
        let name = "creg-cli-search-probe";
        let exe = format!("{name}{}", if cfg!(windows) { ".exe" } else { "" });
        std::fs::write(dist.join(&exe), b"stale").unwrap();
        std::fs::write(debug.join(&exe), b"fresh").unwrap();
        assert_eq!(
            find_binary_on_disk(Some(&root), &[name]),
            Some(debug.join(&exe).display().to_string())
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn r7_status_discovers_managed_and_manually_launched_r7_nodes() {
        let public_key = "F".repeat(64);
        let entry = format!("creg-validator-example running {R7_CHAIN_ID}/{public_key}");
        // The label key is kept (normalized) so admission rows can be scoped to it.
        assert_eq!(
            parse_r7_container(&entry),
            container(
                "creg-validator-example",
                "example",
                "running",
                Some("f".repeat(64))
            )
        );
        assert!(
            parse_r7_container(&format!("creg-validator-example running old/{public_key}"))
                .is_none()
        );
        assert_eq!(
            parse_r7_container("creg-phase-c-r7-v1 running"),
            container("creg-phase-c-r7-v1", "validator-1", "running", None)
        );
        assert_eq!(
            parse_r7_container("creg-validator-ext-val-cli-2 running"),
            container(
                "creg-validator-ext-val-cli-2",
                "ext-val-cli-2",
                "running",
                None
            )
        );
        assert!(parse_r7_container("bench-v1 running").is_none());
        assert!(parse_r7_container("creg-validator-unlabeled running").is_none());
        assert_eq!(
            r7_loopback_port("0.0.0.0:8080\n127.0.0.1:59567\n"),
            Some(59567)
        );
        assert_eq!(
            r7_loopback_port("0.0.0.0:18084\n127.0.0.1:0\n"),
            Some(18084)
        );
        assert_eq!(r7_loopback_port("192.0.2.1:8080\n"), None);
    }

    #[test]
    fn r7_inventory_lists_all_five_workstation_validators() {
        // Shape of `docker container ls` on the audited workstation: two
        // labeled enrollments, one legacy CLI node, and two fleet nodes.
        // Unlabeled rows end with the empty label column.
        let inventory = format!(
            "creg-validator-ext-val-metamask-f4c0bdbb running {R7_CHAIN_ID}/8306578eb40500e18e78e901a72271b8ee254e4ff5c9e30b89a6e4c883722fcd\n\
             creg-validator-ext-val-cli-2 running \n\
             creg-validator-ext-val-7397213e390c833a5fc6 running {R7_CHAIN_ID}/7397213e390c833a5fc6ad7ecf26f0a244d4cba6b10207396495c3beab058a62\n\
             creg-phase-c-r7-v2 running \n\
             creg-phase-c-r7-v1 running \n\
             creg-indexer running \n"
        );
        let nodes: Vec<String> = inventory
            .lines()
            .filter_map(parse_r7_container)
            .map(|container| container.node_id)
            .collect();
        assert_eq!(
            nodes,
            vec![
                "ext-val-metamask-f4c0bdbb",
                "ext-val-cli-2",
                "ext-val-7397213e390c833a5fc6",
                "validator-2",
                "validator-1"
            ]
        );
    }

    #[test]
    fn admission_target_prefers_label_key_and_flags_certified_mismatch() {
        let certified = R7CertifiedIdentity {
            node_id: "example".into(),
            evm_address: "0xABCDEF0000000000000000000000000000000001".into(),
            ed25519_pubkey: "B".repeat(64),
        };
        let label = "a".repeat(64);
        let (target, conflicts) = admission_target("example", Some(&label), Some(&certified));
        assert_eq!(target.ed25519_pubkey.as_deref(), Some(label.as_str()));
        assert_eq!(
            target.wallet.as_deref(),
            Some("0xabcdef0000000000000000000000000000000001")
        );
        assert_eq!(conflicts.len(), 1);

        let (target, conflicts) = admission_target("example", None, Some(&certified));
        assert_eq!(target.ed25519_pubkey, Some("b".repeat(64)));
        assert!(conflicts.is_empty());

        let (target, conflicts) = admission_target("example", None, None);
        assert!(target.ed25519_pubkey.is_none() && target.wallet.is_none());
        assert!(conflicts.is_empty());
    }
}
