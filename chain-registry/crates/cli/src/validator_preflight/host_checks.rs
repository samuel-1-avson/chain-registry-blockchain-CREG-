//! Opt-in workstation readiness. Do not echo runtime settings or subprocess output.
use super::{check_network, ChainSpec};
use crate::validator_candidate::{
    host_inputs, runtime_container_args, runtime_seccomp, verify_data_dir,
};
use anyhow::{bail, ensure, Context, Result};
use futures::StreamExt;
use libp2p::{multiaddr::Protocol, swarm::SwarmEvent, Multiaddr};
use reqwest::{Client, Url};
use serde::Serialize;
use serde_json::{json, Value};
use std::{future::Future, path::Path, time::Duration};

#[cfg(any(target_os = "linux", test))]
const MIN_FREE: u64 = 10 * 1024 * 1024 * 1024;
#[cfg(target_os = "linux")]
const RECOMMENDED_CAPACITY: u64 = 50_000_000_000;
const L1_LOG_SPAN: u64 = 10_000;
const MAX_SEEDS: usize = 16;
const FIXTURE_CID: &str = "bafkreifs2exwbpl3gukaisczp63wdwt3aixrltuf4awioojzlqljiyfbom";
const FIXTURE_SHA256: &str = "b2d12f60bd7b35140448597fb761da7b022f15ce85e02c8739395c169460a173";
#[cfg(test)]
const FIXTURE: &[u8] = b"creg-r91-host-check-v1\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Pass,
    Fail,
    Unknown,
}

#[derive(Serialize)]
struct Check {
    check: &'static str,
    status: Status,
    reason: &'static str,
    advice: &'static str,
}

const CHECKS: [&str; 6] = ["disk", "clock", "sepolia_logs", "ipfs", "p2p", "sandbox"];

#[derive(Serialize)]
struct HostReport {
    chain_id: &'static str,
    network_verified: bool,
    recommended_disk_capacity_met: Option<bool>,
    checks: Vec<Check>,
}

impl HostReport {
    fn with_all(status: Status, reason: &'static str) -> Self {
        Self {
            chain_id: super::CHAIN_ID,
            network_verified: status == Status::Pass,
            recommended_disk_capacity_met: None,
            checks: CHECKS
                .iter()
                .map(|name| Check {
                    check: name,
                    status,
                    reason,
                    advice:
                        "Run on a dedicated Linux x86_64 candidate host with its local settings.",
                })
                .collect(),
        }
    }

    fn exit_code(&self) -> i32 {
        i32::from(!self.network_verified || self.checks.iter().any(|c| c.status != Status::Pass))
    }

    fn print(&self, json: bool) -> Result<()> {
        if json {
            println!("{}", serde_json::to_string_pretty(self)?);
        } else {
            println!("R9.1 candidate host preflight");
            println!("Signed network and API verified  {}", self.network_verified);
            for c in &self.checks {
                println!("{}  {:?}  {}", c.check, c.status, c.reason);
                if c.status != Status::Pass {
                    println!("  {}", c.advice);
                }
            }
            if self.recommended_disk_capacity_met == Some(false) {
                println!("Disk capacity is below the 50 GB recommendation.");
            }
            println!("Host checks do not establish admission, quorum readiness or voting.");
        }
        Ok(())
    }
}

async fn checked(
    name: &'static str,
    probe: impl Future<Output = Result<()>>,
    passed: &'static str,
    advice: &'static str,
) -> Check {
    match probe.await {
        Ok(()) => Check {
            check: name,
            status: Status::Pass,
            reason: passed,
            advice: "",
        },
        Err(_) => Check {
            check: name,
            status: Status::Fail,
            reason: "Probe did not verify the requirement.",
            advice,
        },
    }
}

#[cfg(any(target_os = "linux", test))]
fn disk_verdict(persistent: bool, available: u64) -> Status {
    if persistent && available >= MIN_FREE {
        Status::Pass
    } else {
        Status::Fail
    }
}

fn disk(path: &Path) -> (Check, Option<bool>) {
    let result = (|| -> Result<_> {
        verify_data_dir(path)?;
        #[cfg(target_os = "linux")]
        {
            ensure!(
                rustix::process::geteuid().as_raw() == 10002,
                "wrong candidate UID"
            );
            let fs_type = rustix::fs::statfs(path)?.f_type as u32;
            // Linux local persistent filesystem types supported for this initial check.
            let persistent = matches!(
                fs_type,
                0xef53 | 0x5846_5342 | 0x9123_683e | 0x2fc1_2fc1 | 0xf2f5_2010
            );
            let stat = rustix::fs::statvfs(path)?;
            let total = stat.f_blocks.saturating_mul(stat.f_frsize);
            let free = stat.f_bavail.saturating_mul(stat.f_frsize);
            let status = disk_verdict(persistent, free);
            if status == Status::Pass {
                use std::io::Write;
                let mut probe = tempfile::NamedTempFile::new_in(path)?;
                probe.write_all(b"CREG host preflight\n")?;
                probe.as_file().sync_all()?;
                probe.close()?;
            }
            Ok((status, Some(total >= RECOMMENDED_CAPACITY)))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok((Status::Unknown, None))
        }
    })();
    let (status, capacity) = result.unwrap_or((Status::Fail, None));
    (
        Check {
            check: "disk",
            status,
            reason: if status == Status::Pass {
                "Private writable data directory on a supported local filesystem with at least 10 GiB free."
            } else {
                "Data path, ownership, persistence, available space or write probe did not pass."
            },
            advice: "Run as UID 10002 and use a private writable persistent data mount with at least 10 GiB free.",
        },
        capacity,
    )
}

fn clock_status(tracking: &str) -> Status {
    let field = |name: &str| {
        tracking.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == name).then_some(value.trim())
        })
    };
    match field("Leap status") {
        Some("Normal") => (),
        Some(_) => return Status::Fail,
        None => return Status::Unknown,
    }
    let reference = field("Reference ID").and_then(|id| id.split_whitespace().next());
    match reference {
        Some("00000000") => return Status::Fail,
        Some(id) if id.eq_ignore_ascii_case("7F7F0101") => return Status::Fail,
        Some(id) if id.len() == 8 && id.bytes().all(|byte| byte.is_ascii_hexdigit()) => (),
        _ => return Status::Unknown,
    }
    let stratum = field("Stratum").and_then(|v| v.parse::<u8>().ok());
    if !matches!(stratum, Some(1..=15)) {
        return if stratum.is_some() {
            Status::Fail
        } else {
            Status::Unknown
        };
    }
    let offset = field("System time").and_then(|time| {
        let (number, suffix) = time.split_once(' ')?;
        matches!(
            suffix,
            "seconds fast of NTP time" | "seconds slow of NTP time"
        )
        .then(|| number.parse::<f64>().ok())
        .flatten()
    });
    match offset.filter(|number| number.is_finite() && *number >= 0.0) {
        Some(number) if number <= 1.0 => Status::Pass,
        Some(_) => Status::Fail,
        None => Status::Unknown,
    }
}

async fn clock() -> Check {
    let mut command = tokio::process::Command::new("chronyc");
    command.env("LC_ALL", "C").args(["-n", "tracking"]);
    let status = output(command, Duration::from_secs(3), 4096)
        .await
        .ok()
        .map_or(Status::Unknown, |text| clock_status(&text));
    Check {
        check: "clock",
        status,
        reason: match status {
            Status::Pass => "chrony reports synchronization and at most one second of offset.",
            Status::Fail => "chrony reports an unsynchronized clock or excessive offset.",
            Status::Unknown => "No usable chrony tracking measurement.",
        },
        advice: "Check that chronyd has selected a reliable time source and the host offset is at most one second.",
    }
}

fn http_client() -> Result<Client> {
    Ok(Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?)
}

fn endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw.trim()).context("invalid endpoint")?;
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.has_host() && url.fragment().is_none(),
        "unsupported endpoint"
    );
    Ok(url)
}

async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(response.status().is_success(), "unsuccessful HTTP probe");
    let mut body = Vec::new();
    while let Some(part) = response.chunk().await? {
        ensure!(part.len() <= limit - body.len(), "probe response too large");
        body.extend_from_slice(&part);
    }
    Ok(body)
}

async fn rpc(client: &Client, url: &Url, method: &str, params: Value) -> Result<Value> {
    let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
    let response = client.post(url.clone()).json(&request).send().await?;
    let body: Value = serde_json::from_slice(&bounded_body(response, 256 * 1024).await?)?;
    ensure!(
        body["jsonrpc"] == "2.0" && body["id"] == 1 && body.get("error").is_none(),
        "invalid JSON-RPC response"
    );
    body.get("result")
        .cloned()
        .context("missing JSON-RPC result")
}

fn hex_quantity(value: &Value) -> Result<u64> {
    let digits = value
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .context("missing RPC quantity")?;
    ensure!(
        !digits.is_empty() && digits.len() <= 16 && (digits.len() == 1 || !digits.starts_with('0')),
        "invalid RPC quantity"
    );
    Ok(u64::from_str_radix(digits, 16)?)
}

fn hex_data(value: &Value, size: Option<usize>) -> bool {
    value
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .is_some_and(|digits| {
            !digits.is_empty()
                && digits.len() % 2 == 0
                && size.is_none_or(|bytes| digits.len() == bytes * 2)
                && digits.bytes().all(|x| x.is_ascii_hexdigit())
        })
}

async fn l1_history(client: &Client, url: &Url, staking: &str, epoch: u64, lag: u64) -> Result<()> {
    ensure!(
        hex_quantity(&rpc(client, url, "eth_chainId", json!([])).await?)?
            == super::SEPOLIA_CHAIN_ID,
        "wrong L1"
    );
    let head = hex_quantity(&rpc(client, url, "eth_blockNumber", json!([])).await?)?;
    let safe = head
        .checked_sub(lag)
        .filter(|safe| *safe >= epoch)
        .context("RPC is behind the signed epoch")?;
    let code = rpc(
        client,
        url,
        "eth_getCode",
        json!([staking, format!("0x{safe:x}")]),
    )
    .await?;
    ensure!(
        hex_data(&code, None) && code != "0x00",
        "staking contract missing"
    );
    let block = rpc(
        client,
        url,
        "eth_getBlockByNumber",
        json!([format!("0x{epoch:x}"), false]),
    )
    .await?;
    ensure!(
        !block["hash"].is_null()
            && hex_quantity(&block["number"])? == epoch
            && hex_data(&block["hash"], Some(32)),
        "historical block unavailable"
    );
    let old_end = epoch.saturating_add(L1_LOG_SPAN - 1).min(safe);
    let new_start = safe.saturating_sub(L1_LOG_SPAN - 1).max(epoch);
    let ranges = if old_end == safe {
        vec![(epoch, safe)]
    } else {
        vec![(epoch, old_end), (new_start, safe)]
    };
    // Sample both ends of the history. A successful empty response describes the
    // provider's API availability only, so the report never claims completeness.
    for (from, to) in ranges {
        let result = rpc(client, url, "eth_getLogs", json!([{
            "address": staking, "fromBlock": format!("0x{from:x}"), "toBlock": format!("0x{to:x}")
        }])).await?;
        let logs = result
            .as_array()
            .context("missing historical logs result")?;
        for row in logs {
            let height = hex_quantity(&row["blockNumber"])?;
            ensure!(
                (from..=to).contains(&height)
                    && row["address"]
                        .as_str()
                        .is_some_and(|addr| addr.eq_ignore_ascii_case(staking))
                    && hex_data(&row["blockHash"], Some(32))
                    && row["removed"] != true,
                "unexpected staking log"
            );
        }
    }
    Ok(())
}

async fn ipfs_fetch(client: &Client, base: &Url) -> Result<()> {
    let mut url = base.clone();
    let path = format!("{}/api/v0/cat", base.path().trim_end_matches('/'));
    url.set_path(&path);
    url.query_pairs_mut().append_pair("arg", FIXTURE_CID);
    let response = client.post(url).send().await?;
    let bytes = bounded_body(response, 256).await?;
    ensure!(
        common::sha256_hex(&bytes) == FIXTURE_SHA256,
        "IPFS fixture content mismatch"
    );
    Ok(())
}

fn seed_address(raw: &str) -> Result<Multiaddr> {
    let addr: Multiaddr = raw.trim().parse().context("invalid seed address")?;
    let mut proto = addr.iter();
    ensure!(
        matches!(
            proto.next(),
            Some(
                Protocol::Ip4(_)
                    | Protocol::Ip6(_)
                    | Protocol::Dns(_)
                    | Protocol::Dns4(_)
                    | Protocol::Dns6(_)
            )
        ),
        "expected seed host"
    );
    ensure!(
        matches!(proto.next(), Some(Protocol::Tcp(1..=u16::MAX))),
        "expected nonzero TCP port"
    );
    ensure!(
        matches!(proto.next(), None | Some(Protocol::P2p(_))) && proto.next().is_none(),
        "unexpected seed protocol"
    );
    Ok(addr)
}

async fn p2p_dial(seeds: &[Multiaddr]) -> Result<()> {
    let mut swarm = libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default(),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )?
        .with_dns()?
        .with_behaviour(|_| libp2p::swarm::dummy::Behaviour)?
        .build();
    let mut pending = 0;
    for seed in seeds {
        // Swarm::dial enforces the peer ID in a trailing /p2p component.
        if swarm.dial(seed.clone()).is_ok() {
            pending += 1;
        }
    }
    let dial = async {
        while pending > 0 {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished { .. } => return Ok(()),
                SwarmEvent::OutgoingConnectionError { .. } => pending -= 1,
                _ => {}
            }
        }
        bail!("no seed completed a P2P handshake");
    };
    tokio::time::timeout(Duration::from_secs(8), dial).await?
}

fn sandbox_args(image: &str) -> Vec<String> {
    let mut args = runtime_container_args();
    args.extend(
        [
            "--network",
            "none",
            "--entrypoint",
            "/app/creg-node",
            image,
            "--sandbox-self-test",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    args
}

async fn output(
    mut command: tokio::process::Command,
    timeout: Duration,
    limit: usize,
) -> Result<String> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    let mut process = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = process.stdout.take().context("no probe stdout")?;
    let read = async {
        let mut data = Vec::new();
        stdout.take(limit as u64 + 1).read_to_end(&mut data).await?;
        ensure!(data.len() <= limit, "probe output too large");
        ensure!(process.wait().await?.success(), "probe command failed");
        Ok::<_, anyhow::Error>(String::from_utf8(data)?)
    };
    tokio::time::timeout(timeout, read).await?
}

async fn sandbox(image: &str) -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let policy = scratch.path().join("seccomp.json");
    std::fs::write(&policy, runtime_seccomp())?;
    let docker = |args: &[String]| {
        let mut command = tokio::process::Command::new("docker");
        command
            .env_remove("DOCKER_HOST")
            .env_remove("DOCKER_CONTEXT")
            .env_remove("DOCKER_TLS_VERIFY")
            .env_remove("DOCKER_CERT_PATH")
            .args(["--host", "unix:///var/run/docker.sock", "--config"])
            .arg(scratch.path())
            .args(args);
        command
    };
    let mut args = sandbox_args(image);
    args.splice(
        1..1,
        [
            "--security-opt".to_owned(),
            format!("seccomp={}", policy.display()),
        ],
    );
    let id = output(docker(&args), Duration::from_secs(20), 256).await?;
    let id = id.trim();
    ensure!(
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid disposable container ID"
    );
    let start_args = ["start".to_owned(), "--attach".into(), id.into()];
    let result = output(docker(&start_args), Duration::from_secs(200), 4096).await;
    let remove_args = ["rm", "--force", "--volumes", id].map(str::to_owned);
    // Clean up by exact ID only, including a timed out self-test.
    output(docker(&remove_args), Duration::from_secs(20), 4096).await?;
    ensure!(
        result?
            .lines()
            .any(|line| line == "CREG isolated sandbox self-test passed"),
        "missing isolated sandbox proof"
    );
    Ok(())
}

struct Targets {
    rpc: Url,
    ipfs: Url,
    seeds: Vec<Multiaddr>,
}

fn targets(env: &str) -> Result<Targets> {
    let value = |key: &str| {
        env.lines()
            .filter_map(|line| line.split_once('='))
            .find_map(|(name, value)| (name == key).then_some(value))
            .context("missing candidate probe input")
    };
    let rpc = endpoint(value("CREG_ETH_RPC")?)?;
    let ipfs = endpoint(value("CREG_IPFS_URL")?)?;
    let raw = value("CREG_P2P_SEEDS")?;
    let seeds = raw
        .split(',')
        .take(MAX_SEEDS + 1)
        .map(seed_address)
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !seeds.is_empty() && seeds.len() <= MAX_SEEDS,
        "invalid seed count"
    );
    Ok(Targets { rpc, ipfs, seeds })
}

async fn history_probe(client: &Client, rpc_url: &Url, spec: Option<&ChainSpec>) -> Check {
    const ACTION: &str = "Check that the primary RPC serves Sepolia and retains the staking contract history from the signed validator epoch.";
    let Some(spec) = spec else {
        return Check {
            check: "sepolia_logs",
            status: Status::Unknown,
            reason: "Signed network and API verification did not pass.",
            advice: ACTION,
        };
    };
    checked("sepolia_logs", async {
        let staking = spec.contract("staking").context("missing staking address")?;
        l1_history(client, rpc_url, staking, spec.validator_set.epoch_block_height, u64::from(spec.l1.min_finality_blocks)).await
    }, "Primary Sepolia RPC returned the historical anchor, staking bytecode and sampled logs at both ends of the requested range.", ACTION).await
}

pub(crate) async fn run(
    node_url: Option<&str>,
    profile: &str,
    profiles_dir: Option<&Path>,
    json: bool,
) -> Result<i32> {
    // Always validate the name before touching the profile directory, even on console-only hosts.
    if !super::valid_node_url(node_url) {
        eprintln!("Host checks use the pinned R9.1 public API.");
        return Ok(2);
    }
    if !crate::validator_candidate::valid_name(profile) {
        eprintln!("Invalid candidate profile name.");
        return Ok(2);
    }
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        let report = HostReport::with_all(
            Status::Unknown,
            "Unsupported local platform for candidate host checks.",
        );
        report.print(json)?;
        return Ok(report.exit_code());
    }
    let (data_dir, image, env) = match host_inputs(profile, profiles_dir) {
        Ok(inputs) => inputs,
        Err(_) => {
            eprintln!("Invalid or unavailable candidate runtime configuration. Check the profile, runtime.json and node.env.");
            return Ok(2);
        }
    };
    let targets = match targets(&env) {
        Ok(targets) => targets,
        Err(_) => {
            eprintln!("Invalid candidate RPC, Kubo or P2P settings. Check node.env.");
            return Ok(2);
        }
    };
    drop(env);
    let client = http_client()?;
    let network = check_network(node_url).await.ok();
    let spec = network.as_ref().map(|(spec, _)| spec);
    let (disk, recommended_disk_capacity_met) = disk(&data_dir);
    let (clock, l1, ipfs, p2p, sandbox) = tokio::join!(
        clock(),
        history_probe(&client, &targets.rpc, spec),
        checked("ipfs", ipfs_fetch(&client, &targets.ipfs), "Kubo returned the expected fixture content.", "Make the known fixture CID available to the configured Kubo endpoint."),
        checked("p2p", p2p_dial(&targets.seeds), "At least one seed completed the authenticated libp2p handshake.", "Check the seed addresses, optional peer IDs, and outbound connectivity."),
        checked("sandbox", sandbox(&image), "The pinned local image passed the isolated node sandbox self-test.", "Verify the local image supports --sandbox-self-test and the node sandbox can run with the shipped container restrictions."),
    );
    let report = HostReport {
        chain_id: super::CHAIN_ID,
        network_verified: spec.is_some(),
        recommended_disk_capacity_met,
        checks: vec![disk, clock, l1, ipfs, p2p, sandbox],
    };
    report.print(json)?;
    Ok(report.exit_code())
}

#[cfg(test)]
#[path = "host_checks_tests.rs"]
mod tests;
