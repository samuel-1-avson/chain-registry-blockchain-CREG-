use super::*;
use axum::{extract::State, routing::post, Json, Router};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[test]
fn only_opt_in_requires_a_named_profile() {
    use clap::{error::ErrorKind, Parser};

    let parse = |args: &[&str]| {
        crate::Cli::try_parse_from(
            ["creg", "validator", "preflight"]
                .into_iter()
                .chain(args.iter().copied()),
        )
    };
    assert!(parse(&[]).is_ok());
    assert!(parse(&["--host-checks", "--profile", "operator-one"]).is_ok());
    assert!(parse(&["--host-checks", "--profile", "operator-one", "--json"]).is_ok());
    for args in [
        &["--host-checks"][..],
        &["--profile", "one"],
        &["--profiles-dir", "fixtures"],
    ] {
        assert_eq!(
            parse(args).err().unwrap().kind(),
            ErrorKind::MissingRequiredArgument
        );
    }
}

#[test]
fn host_gates_require_persistent_storage_and_real_available_space() {
    let minimum = 10 * 1024_u64.pow(3);
    assert_eq!(disk_verdict(false, minimum), Status::Fail);
    assert_eq!(disk_verdict(true, minimum - 1), Status::Fail);
    assert_eq!(disk_verdict(true, minimum), Status::Pass);
}

#[test]
fn clock_requires_a_synchronized_source_and_a_finite_offset() {
    fn tracking(offset: &str, leap: &str) -> String {
        format!("Reference ID : A1B2C3D4 (clock)\nStratum : 2\nSystem time : {offset} seconds slow of NTP time\nLeap status : {leap}\n")
    }
    assert_eq!(clock_status(&tracking("1.0", "Normal")), Status::Pass);
    assert_eq!(
        clock_status(&tracking("0.0", "Normal").replace("A1B2C3D4", "7F7F0101")),
        Status::Fail
    );
    assert_eq!(clock_status(&tracking("1.001", "Normal")), Status::Fail);
    assert_eq!(
        clock_status(&tracking("0.001", "Not synchronised")),
        Status::Fail
    );
    assert_eq!(clock_status(&tracking("NaN", "Normal")), Status::Unknown);
    assert_eq!(
        clock_status("System time : 0.001 seconds slow of NTP time"),
        Status::Unknown
    );
}

#[test]
fn readiness_requires_every_probe_and_omits_raw_errors() {
    let mut report = HostReport::with_all(Status::Pass, "verified");
    assert_eq!(report.exit_code(), 0);
    report.checks[0].status = Status::Unknown;
    assert_eq!(report.exit_code(), 1);
    let outcome = checked(
        "network",
        async { anyhow::bail!("credential-marker") },
        "failed",
        "retry",
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let output = serde_json::to_string(&rt.block_on(outcome)).unwrap();
    assert!(!output.contains("credential-marker"));
}

#[derive(Default)]
struct Rpc {
    calls: Mutex<Vec<Value>>,
    wrong_chain: bool,
    pruned: bool,
}

#[tokio::test]
async fn l1_probes_the_signed_epoch_and_bounded_recent_logs() {
    async fn server(State(state): State<Arc<Rpc>>, Json(request): Json<Value>) -> Json<Value> {
        state.calls.lock().unwrap().push(request.clone());
        let args = &request["params"];
        let result = match request["method"].as_str().unwrap() {
            "eth_chainId" => json!(if state.wrong_chain { "0x1" } else { "0xaa36a7" }),
            "eth_blockNumber" => json!("0x10000"),
            "eth_getCode" => json!("0x6000"),
            "eth_getBlockByNumber" if state.pruned => Value::Null,
            "eth_getBlockByNumber" => {
                json!({"number": args[0], "hash": format!("0x{}", "a".repeat(64))})
            }
            "eth_getLogs" => json!([]),
            _ => panic!("unexpected RPC method"),
        };
        Json(json!({"jsonrpc":"2.0","id":request["id"],"result":result}))
    }
    for variant in [
        Rpc::default(),
        Rpc {
            wrong_chain: true,
            ..Rpc::default()
        },
        Rpc {
            pruned: true,
            ..Rpc::default()
        },
    ] {
        let expected = !variant.wrong_chain && !variant.pruned;
        let state = Arc::new(variant);
        let (url, handle) = serve(
            Router::new()
                .route("/", post(server))
                .with_state(state.clone()),
        )
        .await;
        let staking = format!("0x{}", "ab".repeat(20));
        assert_eq!(
            l1_history(&http_client().unwrap(), &url, &staking, 1024, 6)
                .await
                .is_ok(),
            expected
        );
        handle.abort();
        if expected {
            let requests = state.calls.lock().unwrap();
            let logs: Vec<_> = requests
                .iter()
                .filter(|r| r["method"] == "eth_getLogs")
                .collect();
            assert_eq!(logs.len(), 2);
            assert_eq!(logs[0]["params"][0]["fromBlock"], "0x400");
            assert_eq!(logs[1]["params"][0]["toBlock"], "0xfffa");
            for req in logs {
                let f = &req["params"][0];
                assert_eq!(f["address"], staking);
                assert!(
                    hex_quantity(&f["toBlock"]).unwrap() - hex_quantity(&f["fromBlock"]).unwrap()
                        < 10_000
                );
            }
        }
    }
}

async fn serve(router: Router) -> (reqwest::Url, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let handle = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, handle)
}

#[tokio::test]
async fn ipfs_rejects_wrong_bytes_and_oversized_replies() {
    for (bytes, succeeds) in [
        (FIXTURE.to_vec(), true),
        (b"wrong".to_vec(), false),
        (vec![0; 257], false),
    ] {
        let router = Router::new().route(
            "/api/v0/cat",
            post(
                move |axum::extract::Query(q): axum::extract::Query<
                    std::collections::HashMap<String, String>,
                >| async move {
                    assert_eq!(q.get("arg").map(String::as_str), Some(FIXTURE_CID));
                    bytes
                },
            ),
        );
        let (url, handle) = serve(router).await;
        assert_eq!(
            ipfs_fetch(&http_client().unwrap(), &url).await.is_ok(),
            succeeds
        );
        handle.abort();
    }
}

#[test]
fn sandbox_has_no_network_key_mounts_or_restart() {
    let image = format!("local/example@sha256:{}", "a".repeat(64));
    let args = sandbox_args(&image);
    assert!(args.windows(2).any(|w| w == ["--network", "none"]));
    assert!(args.contains(&"--pull=never".to_owned()));
    assert!(args.contains(&"--read-only".to_owned()));
    assert!(args.contains(&"--restart=no".to_owned()));
    assert!(args.contains(&"--sandbox-self-test".to_owned()));
    assert!(args.windows(2).any(|pair| pair
        == [
            "--tmpfs",
            "/var/lib/creg-sandbox-scratch:rw,nosuid,nodev,size=1g,uid=10002,gid=10002,mode=0700",
        ]));
    for arg in &args {
        assert!(!matches!(
            arg.as_str(),
            "--privileged" | "--mount" | "--volume" | "--env-file" | "-v" | "--publish"
        ));
    }
}

#[test]
fn p2p_seeds_accept_only_tcp_and_reject_bad_peer_ids() {
    assert!(seed_address("/dns4/seed.example/tcp/9001").is_ok());
    assert!(seed_address("/dns4/seed.example/tcp/9001/p2p/invalid").is_err());
    assert!(seed_address("/dns4/seed.example/udp/9001/quic-v1").is_err());
    assert!(seed_address("/dns4/seed.example/tcp/0").is_err());
}

#[tokio::test]
async fn p2p_requires_a_real_handshake_and_the_configured_peer() {
    let mut server = libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default(),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| libp2p::swarm::dummy::Behaviour)
        .unwrap()
        .build();
    let peer = *server.local_peer_id();
    let loopback = std::net::Ipv4Addr::LOCALHOST;
    server
        .listen_on(format!("/ip4/{loopback}/tcp/0").parse().unwrap())
        .unwrap();
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
            break address;
        }
    };
    let task = tokio::spawn(async move { while server.next().await.is_some() {} });
    let wrong_peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    assert!(p2p_dial(&[address.clone().with(Protocol::P2p(wrong_peer))])
        .await
        .is_err());
    assert!(p2p_dial(&[address.with(Protocol::P2p(peer))]).await.is_ok());
    task.abort();
}
