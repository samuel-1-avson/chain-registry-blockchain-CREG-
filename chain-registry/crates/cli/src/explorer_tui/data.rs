// data (moved verbatim from explorer_tui.rs, WP-5.2).

use super::*;

#[derive(Clone, Copy)]
pub(crate) enum ApiRouteScope {
    Public,
    Operator,
    Validator,
}

pub(crate) fn operator_api_key() -> Option<String> {
    std::env::var("CREG_OPERATOR_API_KEY")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub(crate) fn is_legacy_fallback_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 404 | 405 | 501)
}

pub(crate) fn scoped_get(
    client: &reqwest::Client,
    url: String,
    scope: ApiRouteScope,
) -> reqwest::RequestBuilder {
    let request = client.get(url);
    match scope {
        ApiRouteScope::Operator => match operator_api_key() {
            Some(api_key) => request.header("X-Operator-Key", api_key),
            None => request,
        },
        ApiRouteScope::Public | ApiRouteScope::Validator => request,
    }
}

pub(crate) async fn get_json_with_fallback(
    client: &reqwest::Client,
    grouped_url: String,
    legacy_url: Option<String>,
    scope: ApiRouteScope,
) -> Result<Value> {
    let grouped = scoped_get(client, grouped_url, scope).send().await?;
    if grouped.status().is_success() {
        return Ok(grouped.json().await?);
    }

    if let Some(legacy_url) = legacy_url {
        if is_legacy_fallback_status(grouped.status()) {
            let legacy = scoped_get(client, legacy_url, scope).send().await?;
            return Ok(legacy.error_for_status()?.json().await?);
        }
    }

    Ok(grouped.error_for_status()?.json().await?)
}

pub(crate) async fn open_stream_with_fallback(
    client: &reqwest::Client,
    grouped_url: String,
    legacy_url: Option<String>,
    scope: ApiRouteScope,
) -> Result<reqwest::Response> {
    let grouped = scoped_get(client, grouped_url, scope)
        .header("Accept", "text/event-stream")
        .send()
        .await?;
    if grouped.status().is_success() {
        return Ok(grouped);
    }

    if let Some(legacy_url) = legacy_url {
        if is_legacy_fallback_status(grouped.status()) {
            let legacy = scoped_get(client, legacy_url, scope)
                .header("Accept", "text/event-stream")
                .send()
                .await?;
            return Ok(legacy.error_for_status()?);
        }
    }

    Ok(grouped.error_for_status()?)
}

/// Maximum pending SSE bytes buffered without a frame separator (`\n\n`) in `creg console` (`ECA-18`).
pub(crate) const MAX_TUI_SSE_PENDING_BYTES: usize = 256 * 1024;

/// Sanitise an untrusted node/SSE string for TUI rendering (`ECA-17`, `eco-adv-07`).
pub(crate) fn tui_text(input: &str, max_chars: usize) -> String {
    common::sanitize_for_terminal(input, max_chars)
}

pub(crate) async fn fetch_stats(client: &reqwest::Client, api_base: &str) -> Result<NetworkStats> {
    let json = get_json_with_fallback(
        client,
        format!("{}/v1/public/chain/stats", api_base),
        Some(format!("{}/v1/chain/stats", api_base)),
        ApiRouteScope::Public,
    )
    .await?;

    Ok(NetworkStats {
        chain_id: tui_text(json["chain_id"].as_str().unwrap_or("unknown"), 128),
        genesis_hash: json["genesis_hash"].as_str().map(|s| tui_text(s, 128)),
        spec_signature_verified: json["spec_signature_verified"].as_bool().unwrap_or(false),
        l1_rpc_configured: json["l1_rpc_configured"].as_bool().unwrap_or(false),
        tip_height: json["tip_height"].as_u64().unwrap_or(0),
        package_count: json["package_count"].as_u64().unwrap_or(0),
        _block_count: json["block_count"].as_u64().unwrap_or(0),
        validator_count: json["validator_count"].as_u64().unwrap_or(0) as usize,
        total_stake: json["total_stake"].as_u64().unwrap_or(0),
        peer_count: json["peer_count"].as_u64().unwrap_or(0) as usize,
        bridge_status: tui_text(json["bridge_status"].as_str().unwrap_or("Unknown"), 128),
        l1_block: json["l1_block"].as_u64().unwrap_or(0),
        finalized_height: json
            .get("finalization_source")
            .and_then(|_| json["finalized_height"].as_u64()),
        finalization_lag: json
            .get("finalization_source")
            .and_then(|_| json["finalization_lag"].as_u64()),
        validator_set_source: tui_text(
            json["validator_set_source"].as_str().unwrap_or("unknown"),
            64,
        ),
        validator_set_sync_state: tui_text(
            json["validator_set_sync_state"]
                .as_str()
                .unwrap_or("unknown"),
            64,
        ),
    })
}

pub(crate) async fn fetch_block(
    client: &reqwest::Client,
    api_base: &str,
    height: u64,
) -> Result<BlockInfo> {
    let json = get_json_with_fallback(
        client,
        format!("{}/v1/public/blocks/{}", api_base, height),
        Some(format!("{}/v1/blocks/{}", api_base, height)),
        ApiRouteScope::Public,
    )
    .await?;

    let header = &json["header"];
    let txs: Vec<TransactionInfo> = json["transactions"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|t| {
                    let record = t.get("record").unwrap_or(t);
                    let id = &record["id"];
                    let raw_id = t["package_canonical"]
                        .as_str()
                        .or_else(|| t["request"]["package_canonical"].as_str())
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            format!(
                                "{}:{}@{}",
                                id["ecosystem"].as_str().unwrap_or("?"),
                                id["name"].as_str().unwrap_or("?"),
                                id["version"].as_str().unwrap_or("?")
                            )
                        });
                    let tx_type = tui_text(t["type"].as_str().unwrap_or("unknown"), 64);
                    TransactionInfo {
                        _id: tui_text(&raw_id, 128),
                        package_name: id["name"].as_str().map(|s| tui_text(s, 128)),
                        package_version: id["version"].as_str().map(|s| tui_text(s, 64)),
                        publisher: record["publisher_pubkey"].as_str().map(|s| tui_text(s, 8)),
                        status: if tx_type == "revoke" || tx_type == "revoke_v2" {
                            "revoked".to_string()
                        } else {
                            tui_text(record["status"].as_str().unwrap_or("unknown"), 64)
                        },
                        tx_type,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(BlockInfo {
        height: header["height"].as_u64().unwrap_or(0),
        hash: tui_text(json["hash"].as_str().unwrap_or(""), 128),
        timestamp: tui_text(header["timestamp"].as_str().unwrap_or(""), 64),
        proposer: tui_text(header["proposer_id"].as_str().unwrap_or("unknown"), 128),
        tx_count: txs.len(),
        transactions: txs,
        merkle_root: tui_text(header["merkle_root"].as_str().unwrap_or(""), 128),
    })
}

pub(crate) async fn fetch_validators(
    client: &reqwest::Client,
    api_base: &str,
) -> Result<Vec<ValidatorInfo>> {
    let json = get_json_with_fallback(
        client,
        format!("{}/v1/validator/consensus/state", api_base),
        Some(format!("{}/v1/consensus/state", api_base)),
        ApiRouteScope::Validator,
    )
    .await?;
    let validators = json["validators"].as_array().cloned().unwrap_or_default();

    Ok(validators
        .iter()
        .map(|v| ValidatorInfo {
            id: tui_text(v["id"].as_str().unwrap_or("unknown"), 128),
            alias: tui_text(v["alias"].as_str().unwrap_or(""), 128),
            stake: v["stake"].as_u64().unwrap_or(0),
            reputation: v["reputation"].as_u64().unwrap_or(50) as u8,
            status: tui_text(v["status"].as_str().unwrap_or("unknown"), 64),
            is_active: true,
            pub_key: tui_text(v["pubkey"].as_str().unwrap_or(""), 128),
        })
        .collect())
}

pub(crate) async fn fetch_peers(client: &reqwest::Client, api_base: &str) -> Result<Vec<String>> {
    let json = get_json_with_fallback(
        client,
        format!("{}/v1/operator/p2p/status", api_base),
        Some(format!("{}/v1/p2p/status", api_base)),
        ApiRouteScope::Operator,
    )
    .await?;

    Ok(json["peers"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|p| p.as_str().map(|s| tui_text(s, 256)))
                .collect()
        })
        .unwrap_or_default())
}

/// Fetch packages from both the verified list and the pending pool, merge them.
///
/// `/v1/packages?limit=50` returns full package objects for finalized packages.
/// `/v1/pending` returns a bare list of canonical IDs still in the mempool.
/// We show verified packages first (richest data), then pending ones.
pub(crate) async fn fetch_pending_packages(
    client: &reqwest::Client,
    api_base: &str,
) -> Result<Vec<PackageInfo>> {
    let mut packages: Vec<PackageInfo> = Vec::new();

    // 1. Finalized/verified packages — full objects from the chain store.
    if let Ok(json) = get_json_with_fallback(
        client,
        format!("{}/v1/public/packages?limit=50", api_base),
        Some(format!("{}/v1/packages?limit=50", api_base)),
        ApiRouteScope::Public,
    )
    .await
    {
        if let Some(arr) = json["packages"].as_array() {
            for v in arr {
                let canonical = tui_text(v["canonical"].as_str().unwrap_or_default(), 256);
                if canonical.is_empty() {
                    continue;
                }
                // canonical is e.g. "npm/express@4.18.0"
                let parts: Vec<&str> = canonical.splitn(2, ':').collect();
                let ecosystem = tui_text(parts.first().copied().unwrap_or("?"), 32);
                let name_ver = parts.get(1).copied().unwrap_or(&canonical);
                let (pkg_name, version) = if let Some(pos) = name_ver.rfind('@') {
                    (&name_ver[..pos], &name_ver[pos + 1..])
                } else {
                    (name_ver, "?")
                };
                packages.push(PackageInfo {
                    name: tui_text(pkg_name, 128),
                    ecosystem,
                    version: tui_text(version, 64),
                    status: tui_text(v["status"].as_str().unwrap_or("verified"), 64),
                    publisher: tui_text(v["publisher"].as_str().unwrap_or(""), 16),
                    verified_at: v["published_at"].as_str().map(|s| tui_text(s, 64)),
                    content_hash: tui_text(v["content_hash"].as_str().unwrap_or(""), 128),
                });
            }
        }
    }

    // 2. Pending pool — bare canonical ID strings not yet in the chain store.
    if let Ok(json) = get_json_with_fallback(
        client,
        format!("{}/v1/operator/pending", api_base),
        Some(format!("{}/v1/pending", api_base)),
        ApiRouteScope::Operator,
    )
    .await
    {
        if let Some(arr) = json["packages"].as_array() {
            for v in arr {
                let canonical = tui_text(v.as_str().unwrap_or_default(), 256);
                if canonical.is_empty() {
                    continue;
                }
                // Skip if already present from the verified list.
                if packages
                    .iter()
                    .any(|p| format!("{}:{}@{}", p.ecosystem, p.name, p.version) == canonical)
                {
                    continue;
                }
                let parts: Vec<&str> = canonical.splitn(2, ':').collect();
                let ecosystem = tui_text(parts.first().copied().unwrap_or("?"), 32);
                let name_ver = parts.get(1).copied().unwrap_or(&canonical);
                let (pkg_name, version) = if let Some(pos) = name_ver.rfind('@') {
                    (&name_ver[..pos], &name_ver[pos + 1..])
                } else {
                    (name_ver, "?")
                };
                packages.push(PackageInfo {
                    name: tui_text(pkg_name, 128),
                    ecosystem,
                    version: tui_text(version, 64),
                    status: "pending".to_string(),
                    publisher: String::new(),
                    verified_at: None,
                    content_hash: String::new(),
                });
            }
        }
    }

    Ok(packages)
}

/// Fetch pending-pool entries for the Mempool view.
///
/// Calls `/v1/pending` which returns `{count, packages: ["npm/foo@1.0", …]}`.
/// Each canonical string is parsed into a `MempoolTx` for display.
pub(crate) async fn fetch_mempool(
    client: &reqwest::Client,
    api_base: &str,
) -> Result<Vec<MempoolTx>> {
    let json = get_json_with_fallback(
        client,
        format!("{}/v1/operator/pending", api_base),
        Some(format!("{}/v1/pending", api_base)),
        ApiRouteScope::Operator,
    )
    .await?;

    let mut txs = Vec::new();
    if let Some(arr) = json["packages"].as_array() {
        let now = Instant::now();
        for v in arr {
            let canonical = tui_text(v.as_str().unwrap_or_default(), 256);
            if canonical.is_empty() {
                continue;
            }
            // Parse "npm/express@4.18.0" → ecosystem + name + version
            let (ecosystem, rest) = canonical
                .split_once(':')
                .unwrap_or(("unknown", canonical.as_str()));
            let (_name, _version) = rest.rsplit_once('@').unwrap_or((rest, "?"));
            txs.push(MempoolTx {
                id: canonical.clone(),
                tx_type: format!("publish({})", tui_text(ecosystem, 32)),
                _size: canonical.len(), // approximate — no real size available
                timestamp: now,
            });
        }
    }
    Ok(txs)
}

/// Fetch PBFT consensus round state.
/// Tries `/v1/consensus/state`; if that returns an error or is not implemented,
/// derives a best-effort snapshot from `/v1/chain/stats` and `/v1/validators`.
pub(crate) async fn fetch_runtime_config(
    client: &reqwest::Client,
    api_base: &str,
) -> Result<RuntimeIdentity> {
    if operator_api_key().is_none() {
        let stats = get_json_with_fallback(
            client,
            format!("{api_base}/v1/public/chain/stats"),
            Some(format!("{api_base}/v1/chain/stats")),
            ApiRouteScope::Public,
        )
        .await?;
        let health = get_json_with_fallback(
            client,
            format!("{api_base}/v1/public/health"),
            Some(format!("{api_base}/v1/health")),
            ApiRouteScope::Public,
        )
        .await?;
        return Ok(RuntimeIdentity {
            node_id: tui_text(health["node_id"].as_str().unwrap_or("unknown"), 128),
            validator_pubkey: None,
            chain_id: tui_text(stats["chain_id"].as_str().unwrap_or("unknown"), 128),
            network: "unknown".into(),
            genesis_hash: stats["genesis_hash"].as_str().map(|s| tui_text(s, 128)),
            spec_signature_verified: stats["spec_signature_verified"].as_bool().unwrap_or(false),
            l1_rpc_configured: stats["l1_rpc_configured"].as_bool().unwrap_or(false),
            is_validator: health["is_validator"].as_bool().unwrap_or(false),
            validator_set_source: tui_text(
                stats["validator_set_source"].as_str().unwrap_or("unknown"),
                64,
            ),
            validator_set_sync_state: tui_text(
                stats["validator_set_sync_state"]
                    .as_str()
                    .unwrap_or("unknown"),
                64,
            ),
        });
    }
    let json = get_json_with_fallback(
        client,
        format!("{}/v1/operator/runtime/config", api_base),
        Some(format!("{}/v1/runtime/config", api_base)),
        ApiRouteScope::Operator,
    )
    .await?;

    Ok(RuntimeIdentity {
        node_id: tui_text(json["node_id"].as_str().unwrap_or("unknown"), 128),
        validator_pubkey: json["validator_pubkey"].as_str().map(|s| tui_text(s, 128)),
        chain_id: tui_text(json["chain_id"].as_str().unwrap_or("unknown"), 128),
        network: tui_text(json["network"].as_str().unwrap_or("unknown"), 64),
        genesis_hash: json["genesis_hash"].as_str().map(|s| tui_text(s, 128)),
        spec_signature_verified: json["spec_signature_verified"].as_bool().unwrap_or(false),
        l1_rpc_configured: json["l1_rpc_configured"].as_bool().unwrap_or(false),
        is_validator: json["is_validator"].as_bool().unwrap_or(false),
        validator_set_source: tui_text(
            json["validator_set_source"].as_str().unwrap_or("unknown"),
            64,
        ),
        validator_set_sync_state: tui_text(
            json["validator_set_sync_state"]
                .as_str()
                .unwrap_or("unknown"),
            64,
        ),
    })
}

pub(crate) async fn fetch_consensus_state(
    client: &reqwest::Client,
    api_base: &str,
) -> Result<ConsensusState> {
    // Try the dedicated endpoint first.
    if let Ok(json) = get_json_with_fallback(
        client,
        format!("{}/v1/validator/consensus/state", api_base),
        Some(format!("{}/v1/consensus/state", api_base)),
        ApiRouteScope::Validator,
    )
    .await
    {
        let total = json["total_validators"].as_u64().unwrap_or(0) as usize;
        let round = json["active_rounds"]
            .as_array()
            .and_then(|rounds| rounds.first());
        let round_data = round.unwrap_or(&json);
        return Ok(ConsensusState {
            round: round_data["height"]
                .as_u64()
                .or_else(|| round_data["round"].as_u64())
                .unwrap_or(0),
            phase: tui_text(
                round_data["phase"].as_str().unwrap_or(if round.is_some() {
                    "UNKNOWN"
                } else {
                    "IDLE"
                }),
                32,
            )
            .to_uppercase(),
            proposer: tui_text(round_data["proposer"].as_str().unwrap_or("unknown"), 16) + "…",
            prepare_votes: round_data["prepare_votes"].as_u64().unwrap_or(0) as usize,
            commit_votes: round_data["commit_votes"].as_u64().unwrap_or(0) as usize,
            quorum: json["quorum"]
                .as_u64()
                .unwrap_or((total * 2 / 3 + 1) as u64) as usize,
            total_validators: total,
            fetched_at: Instant::now(),
        });
    }

    // Fallback: derive from stats endpoint.
    let json = get_json_with_fallback(
        client,
        format!("{}/v1/public/chain/stats", api_base),
        Some(format!("{}/v1/chain/stats", api_base)),
        ApiRouteScope::Public,
    )
    .await?;

    let tip = json["tip_height"].as_u64().unwrap_or(0);
    let total = json["validator_count"].as_u64().unwrap_or(0) as usize;
    let quorum = if total > 0 { total * 2 / 3 + 1 } else { 1 };

    Ok(ConsensusState {
        round: tip.saturating_add(1),
        phase: "UNAVAILABLE".to_string(),
        proposer: "unknown".to_string(),
        prepare_votes: 0,
        commit_votes: 0,
        quorum,
        total_validators: total,
        fetched_at: Instant::now(),
    })
}

pub(crate) fn parse_and_sanitize_tui_sse_frame(message: &str) -> Option<(String, String)> {
    let mut event_type = String::from("Event");
    let mut data = String::new();

    for line in message.lines() {
        if let Some(t) = line.strip_prefix("event: ") {
            event_type = tui_text(t.trim(), 64);
        } else if let Some(d) = line.strip_prefix("data: ") {
            data = d.trim().to_string();
        }
    }

    if data.is_empty() {
        return None;
    }

    let raw_summary = if let Ok(json) = serde_json::from_str::<Value>(&data) {
        json["message"]
            .as_str()
            .or(json["reason"].as_str())
            .or(json["canonical"].as_str())
            .or(json["type"].as_str())
            .unwrap_or(&data)
            .to_string()
    } else {
        data
    };
    Some((event_type, tui_text(&raw_summary, 256)))
}

pub(crate) async fn sse_event_listener(
    _app: Arc<RwLock<App>>,
    api_base: String,
    tx: mpsc::Sender<DataUpdate>,
) {
    const RETRY_SECS: u64 = 5;
    let client = reqwest::Client::new();

    loop {
        let res = match open_stream_with_fallback(
            &client,
            format!("{}/v1/public/events", api_base),
            Some(format!("{}/v1/events", api_base)),
            ApiRouteScope::Public,
        )
        .await
        {
            Ok(r) => r,
            Err(_) => {
                // Connection refused / DNS failure — node is unreachable.
                let _ = tx
                    .send(DataUpdate::NodeDisconnected {
                        retry_in_secs: RETRY_SECS,
                    })
                    .await;
                tokio::time::sleep(Duration::from_secs(RETRY_SECS)).await;
                continue;
            }
        };

        // Successfully opened the stream — mark as connected.
        let _ = tx.send(DataUpdate::NodeConnected).await;

        let mut stream = res.bytes_stream();
        let mut buffer = String::new();

        while let Some(chunk) = stream.next().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(_) => break,
            };

            buffer.push_str(&String::from_utf8_lossy(&chunk));

            // Process complete SSE messages (double newline delimited)
            while let Some(pos) = buffer.find("\n\n") {
                let message = buffer[..pos].to_string();
                buffer = buffer[pos + 2..].to_string();

                if let Some((event_type, summary)) = parse_and_sanitize_tui_sse_frame(&message) {
                    let _ = tx.send(DataUpdate::Event(event_type, summary)).await;
                }
            }

            if buffer.len() > MAX_TUI_SSE_PENDING_BYTES {
                // ECA-18 / eco-adv-08: drop stream when pending bytes exceed 256 KiB without a frame separator.
                break;
            }
        }

        // Stream closed — notify UI and schedule reconnect.
        let _ = tx
            .send(DataUpdate::NodeDisconnected {
                retry_in_secs: RETRY_SECS,
            })
            .await;
        tokio::time::sleep(Duration::from_secs(RETRY_SECS)).await;
    }
}

pub(crate) fn refresh_preflight(app: &mut App) {
    let mut checks = Vec::with_capacity(9);
    let identity = app.runtime_identity.as_ref();
    let spec_verified = identity
        .map(|id| id.spec_signature_verified)
        .unwrap_or(app.stats.spec_signature_verified);

    checks.push(PreflightCheck {
        name: "Signed chain spec".into(),
        status: if spec_verified {
            PreflightStatus::Pass
        } else if identity.is_none() && app.last_api_success_at.is_some() {
            PreflightStatus::Warn
        } else if identity.is_some() {
            PreflightStatus::Fail
        } else {
            PreflightStatus::Pending
        },
        detail: if spec_verified {
            "detached signature verified at node startup".into()
        } else if identity.is_none() && app.last_api_success_at.is_some() {
            "public API did not expose signature status; operator auth may be required".into()
        } else if identity.is_some() {
            "node did not report a verified chain-spec signature".into()
        } else {
            "waiting for node API".into()
        },
    });

    let genesis_hash = identity
        .and_then(|id| id.genesis_hash.as_deref())
        .or(app.stats.genesis_hash.as_deref());
    match genesis_hash {
        Some(hash) if !hash.trim().is_empty() => checks.push(PreflightCheck {
            name: "Genesis identity".into(),
            status: PreflightStatus::Pass,
            detail: short_hash(hash).to_string(),
        }),
        Some(_) => checks.push(PreflightCheck {
            name: "Genesis identity".into(),
            status: PreflightStatus::Fail,
            detail: "node reported an empty genesis hash".into(),
        }),
        None => checks.push(PreflightCheck {
            name: "Genesis identity".into(),
            status: PreflightStatus::Pending,
            detail: "waiting for runtime configuration".into(),
        }),
    }

    let l1_rpc_configured = identity
        .map(|id| id.l1_rpc_configured)
        .unwrap_or(app.stats.l1_rpc_configured);
    checks.push(PreflightCheck {
        name: "L1 RPC".into(),
        status: if l1_rpc_configured {
            PreflightStatus::Pass
        } else if (identity.is_none() && app.last_api_success_at.is_some()) || identity.is_some() {
            PreflightStatus::Warn
        } else {
            PreflightStatus::Pending
        },
        detail: if l1_rpc_configured {
            "endpoint configured (URL hidden)".into()
        } else {
            "no L1 RPC endpoint reported".into()
        },
    });

    let peer_count = app.peer_ids.len().max(app.stats.peer_count);
    checks.push(PreflightCheck {
        name: "Peer connectivity".into(),
        status: if peer_count > 0 {
            PreflightStatus::Pass
        } else {
            PreflightStatus::Warn
        },
        detail: if peer_count > 0 {
            format!("{} peer(s) connected", peer_count)
        } else {
            "0 peers; configure independent validator/bootnode seeds".into()
        },
    });

    let api_status = if rest_api_ready(app) {
        PreflightStatus::Pass
    } else if app.last_api_error.is_some() {
        PreflightStatus::Fail
    } else {
        PreflightStatus::Pending
    };
    checks.push(PreflightCheck {
        name: "Node REST API".into(),
        status: api_status,
        detail: if rest_api_ready(app) {
            "live response received".into()
        } else if let Some(error) = &app.last_api_error {
            error.clone()
        } else if app.last_api_success_at.is_some() {
            "last successful response is stale".into()
        } else {
            "waiting for the first successful response".into()
        },
    });

    let consensus_status = match app.consensus_state.as_ref() {
        Some(consensus) if consensus.fetched_at.elapsed() <= Duration::from_secs(15) => {
            PreflightStatus::Pass
        }
        Some(_) => PreflightStatus::Warn,
        None => PreflightStatus::Pending,
    };
    checks.push(PreflightCheck {
        name: "Consensus health".into(),
        status: consensus_status,
        detail: app
            .consensus_state
            .as_ref()
            .map(|state| format!("round {} / {}", state.round, state.phase))
            .unwrap_or_else(|| "waiting for consensus snapshot".into()),
    });

    match identity {
        Some(id) if id.is_validator => {
            let has_pubkey = id
                .validator_pubkey
                .as_deref()
                .is_some_and(|key| !key.is_empty());
            let listed_by_key = id.validator_pubkey.as_deref().is_some_and(|key| {
                app.validators
                    .iter()
                    .any(|validator| validator.pub_key == key)
            });
            let listed_by_node_id = app
                .validators
                .iter()
                .any(|validator| validator.id == id.node_id && validator.is_active);
            let listed = if has_pubkey {
                listed_by_key
            } else {
                listed_by_node_id
            };
            checks.push(PreflightCheck {
                name: "Validator identity".into(),
                status: if has_pubkey && listed {
                    PreflightStatus::Pass
                } else {
                    PreflightStatus::Warn
                },
                detail: if !has_pubkey {
                    if listed_by_node_id {
                        "node ID matches an active validator; operator-only key details are unavailable".into()
                    } else {
                        "operator-only key details are unavailable; node ID is not in the active validator set".into()
                    }
                } else if listed {
                    "public identity is present in the active set".into()
                } else {
                    "public identity is configured but not in the observed active set".into()
                },
            });
        }
        Some(_) => checks.push(PreflightCheck {
            name: "Validator identity".into(),
            status: PreflightStatus::Warn,
            detail: "observer mode; validator signing is disabled".into(),
        }),
        None => checks.push(PreflightCheck {
            name: "Validator identity".into(),
            status: PreflightStatus::Pending,
            detail: "waiting for runtime configuration".into(),
        }),
    }

    let sync_detail = identity
        .map(|id| {
            format!(
                "{} / {}",
                id.validator_set_source, id.validator_set_sync_state
            )
        })
        .unwrap_or_else(|| "waiting for validator-set status".into());
    let sync_status = match identity.map(|id| id.validator_set_sync_state.to_ascii_lowercase()) {
        Some(state) if ["ready", "synced", "healthy", "active"].contains(&state.as_str()) => {
            PreflightStatus::Pass
        }
        Some(state) if state == "unknown" => PreflightStatus::Pending,
        Some(_) => PreflightStatus::Warn,
        None => PreflightStatus::Pending,
    };
    checks.push(PreflightCheck {
        name: "Validator-set sync".into(),
        status: sync_status,
        detail: sync_detail,
    });

    checks.push(PreflightCheck {
        name: "Action safety".into(),
        status: PreflightStatus::Pass,
        detail: "read-only console; validator mutations require authenticated external tooling"
            .into(),
    });

    app.preflight = PreflightState {
        checks,
        updated_at: Instant::now(),
    };
}

pub(crate) fn short_hash(value: &str) -> String {
    if value.len() <= 18 {
        value.to_string()
    } else {
        format!(
            "{}…{}",
            &value[..10],
            &value[value.len().saturating_sub(8)..]
        )
    }
}

pub(crate) fn rest_api_ready(app: &App) -> bool {
    app.last_api_error.is_none()
        && app
            .last_api_success_at
            .is_some_and(|at| at.elapsed() <= Duration::from_secs(15))
}

pub(crate) fn apply_data_update(app: &mut App, update: DataUpdate) {
    match update {
        DataUpdate::ValidatorPreflight(result) => match result {
            Ok(summary) => app.push_toast(ToastKind::Info, summary),
            Err(error) => {
                app.push_toast(ToastKind::Error, format!("R9.1 preflight failed: {error}"))
            }
        },
        DataUpdate::Stats(stats) => {
            if stats.genesis_hash != app.stats.genesis_hash {
                app.blocks.clear();
                app.tps_history.clear();
            }
            app.stats = stats;
        }
        DataUpdate::Block(block) => {
            if !app.blocks.iter().any(|b| b.height == block.height) {
                // Update TPS history before moving block
                app.tps_history.push_front(block.tx_count as u64);
                while app.tps_history.len() > 60 {
                    app.tps_history.pop_back();
                }
                app.blocks.push_front(block);
                while app.blocks.len() > MAX_BLOCKS {
                    app.blocks.pop_back();
                }
            }
        }
        DataUpdate::Validators(vals) => {
            app.validators = vals;
            app.stats.validator_count = app.validators.len();
            app.stats.total_stake = app.validators.iter().map(|validator| validator.stake).sum();
        }
        DataUpdate::Packages(pkgs) => {
            app.packages = pkgs;
        }
        DataUpdate::Event(event_type, message) => {
            app.push_event(event_type, message);
        }
        DataUpdate::MempoolSnapshot(txs) => {
            app.mempool = txs;
        }
        DataUpdate::Peers(peers) => {
            app.peer_ids = peers;
        }
        DataUpdate::NodeConnected => {
            app.node_connected = true;
            app.last_event_at = Instant::now();
            app.reconnect_in = 0;
        }
        DataUpdate::NodeDisconnected { retry_in_secs } => {
            app.node_connected = false;
            app.reconnect_in = retry_in_secs;
        }
        DataUpdate::Consensus(state) => {
            app.consensus_state = Some(state);
        }
        DataUpdate::MetricsHistory { samples, status } => {
            app.metrics_history = samples;
            app.metrics_history_status = status;
        }
        DataUpdate::FaucetHealth {
            healthy,
            token_reserve,
        } => {
            app.faucet.health = if healthy { "online" } else { "offline" }.into();
            app.faucet.faucet_token_reserve = token_reserve;
        }
        DataUpdate::FaucetNetwork(info) => {
            app.faucet.network = Some(info);
        }
        DataUpdate::FaucetBalance {
            token,
            native,
            token_fmt,
            native_fmt,
        } => {
            let had_data =
                token.is_some() || native.is_some() || token_fmt.is_some() || native_fmt.is_some();
            app.faucet.last_balance = token.clone();
            app.faucet.last_native_balance = native.clone();
            app.faucet.last_balance_fmt = token_fmt.clone();
            app.faucet.last_native_balance_fmt = native_fmt.clone();
            // Prefer the pre-formatted decimal strings for display so the
            // Status line matches what the web explorer shows (no 18-decimal
            // wei blob). Fall back to format_wei() on the raw value if the
            // faucet omitted the formatted field.
            let display_t = token_fmt
                .clone()
                .or_else(|| token.as_deref().map(format_wei))
                .unwrap_or_else(|| "?".into());
            let display_n = native_fmt
                .clone()
                .or_else(|| native.as_deref().map(format_wei))
                .unwrap_or_else(|| "?".into());
            if matches!(app.faucet.status, FaucetStatus::Working { .. }) {
                app.faucet.status = if had_data {
                    FaucetStatus::Success {
                        tx_hash: "(balance fetched)".into(),
                        amount: format!("tCREG={} / ETH={}", display_t, display_n),
                        at: Instant::now(),
                    }
                } else {
                    FaucetStatus::Failed {
                        error: "faucet returned empty balance response".into(),
                        at: Instant::now(),
                    }
                };
            }
        }
        DataUpdate::FaucetError(error) => {
            app.faucet.status = FaucetStatus::Failed {
                error,
                at: Instant::now(),
            };
        }
        DataUpdate::FaucetDripProgress(msg) => {
            if matches!(app.faucet.status, FaucetStatus::Working { .. }) {
                if let FaucetStatus::Working { started_at, .. } = app.faucet.status {
                    app.faucet.status = FaucetStatus::Working {
                        started_at,
                        message: msg,
                    };
                }
            } else {
                app.faucet.status = FaucetStatus::Working {
                    started_at: Instant::now(),
                    message: msg,
                };
            }
        }
        DataUpdate::FaucetDripResult(result) => match result {
            Ok((tx_hash, amount)) => {
                app.faucet.status = FaucetStatus::Success {
                    tx_hash,
                    amount,
                    at: Instant::now(),
                };
            }
            Err(error) => {
                app.faucet.status = FaucetStatus::Failed {
                    error,
                    at: Instant::now(),
                };
            }
        },
        DataUpdate::RuntimeIdentity(identity) => {
            app.runtime_identity = Some(identity);
        }
        DataUpdate::ApiHealthy => {
            app.last_api_success_at = Some(Instant::now());
            app.last_api_error = None;
        }
        DataUpdate::ApiError(error) => {
            app.last_api_error = Some(error);
        }
        DataUpdate::QuarantineQueue(queue) => {
            app.quarantine_queue = queue;
            if app.quarantine_queue.is_empty() {
                app.selected_quarantine = 0;
            } else if app.selected_quarantine >= app.quarantine_queue.len() {
                app.selected_quarantine = app.quarantine_queue.len() - 1;
            }
        }
        DataUpdate::EvidenceSnapshot { view, witnesses } => {
            app.evidence_view = view;
            app.evidence_witnesses = witnesses;
        }
        DataUpdate::OperatorDoctor(report) => {
            app.operator_doctor = Some(report);
        }
    }
    refresh_preflight(app);
}

pub(crate) fn export_diagnostics(app: &App) -> Result<PathBuf> {
    let directory = std::env::var_os("CREG_DIAGNOSTICS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("diagnostics"));
    fs::create_dir_all(&directory)?;

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let path = directory.join(format!("creg-console-{timestamp}.json"));

    let checks: Vec<Value> = app
        .preflight
        .checks
        .iter()
        .map(|check| {
            serde_json::json!({
                "name": check.name,
                "status": check.status.label(),
                "detail": check.detail,
            })
        })
        .collect();
    let identity = app.runtime_identity.as_ref().map(|id| {
        serde_json::json!({
            "node_id": id.node_id,
            "validator_pubkey": id.validator_pubkey,
            "chain_id": id.chain_id,
            "network": id.network,
            "genesis_hash": id.genesis_hash,
            "spec_signature_verified": id.spec_signature_verified,
            "l1_rpc_configured": id.l1_rpc_configured,
            "is_validator": id.is_validator,
            "validator_set_source": id.validator_set_source,
            "validator_set_sync_state": id.validator_set_sync_state,
        })
    });
    let events: Vec<Value> = app
        .events
        .iter()
        .take(50)
        .map(|(at, event_type, message)| {
            serde_json::json!({
                "age_seconds": at.elapsed().as_secs(),
                "type": event_type,
                "message": message,
            })
        })
        .collect();
    let consensus = app.consensus_state.as_ref().map(|state| {
        serde_json::json!({
            "round": state.round,
            "phase": state.phase,
            "proposer": state.proposer,
            "prepare_votes": state.prepare_votes,
            "commit_votes": state.commit_votes,
            "quorum": state.quorum,
            "total_validators": state.total_validators,
            "age_seconds": state.fetched_at.elapsed().as_secs(),
        })
    });
    let report = serde_json::json!({
        "format": "creg-console-diagnostics-v1",
        "generated_at_unix": timestamp,
        "read_only": app.read_only,
        "node_connected": app.node_connected,
        "reconnect_in_seconds": app.reconnect_in,
        "api_last_success_age_seconds": app.last_api_success_at.map(|at| at.elapsed().as_secs()),
        "api_error": app.last_api_error,
        "stats": {
            "chain_id": app.stats.chain_id,
            "genesis_hash": app.stats.genesis_hash,
            "spec_signature_verified": app.stats.spec_signature_verified,
            "l1_rpc_configured": app.stats.l1_rpc_configured,
            "tip_height": app.stats.tip_height,
            "package_count": app.stats.package_count,
            "validator_count": app.stats.validator_count,
            "total_stake": app.stats.total_stake,
            "peer_count": app.stats.peer_count,
            "bridge_status": app.stats.bridge_status,
            "l1_block": app.stats.l1_block,
            "finalized_height": app.stats.finalized_height,
            "finalization_lag": app.stats.finalization_lag,
            "validator_set_source": app.stats.validator_set_source,
            "validator_set_sync_state": app.stats.validator_set_sync_state,
        },
        "peer_ids": app.peer_ids,
        "runtime_identity": identity,
        "consensus": consensus,
        "preflight": checks,
        "recent_events": events,
        "operator_auth_configured": operator_api_key().is_some(),
        "private_keys": "never collected by the console",
    });
    fs::write(&path, serde_json::to_vec_pretty(&report)?)?;
    Ok(path)
}

pub(crate) fn export_and_toast(app: &mut App) {
    match export_diagnostics(app) {
        Ok(path) => app.push_toast(ToastKind::Success, format!("exported {}", path.display())),
        Err(error) => app.push_toast(ToastKind::Error, format!("export failed: {error}")),
    }
}

pub(crate) fn selection_yank_text(app: &App) -> Option<(String, String)> {
    match app.current_view {
        View::Blocks | View::Overview | View::BlockDetail => app
            .selected_block()
            .map(|block| (format!("block #{}", block.height), block.hash.clone())),
        View::Validators | View::ValidatorDetail => app.selected_validator().map(|validator| {
            (
                validator.alias.clone(),
                if validator.pub_key.is_empty() {
                    validator.id.clone()
                } else {
                    validator.pub_key.clone()
                },
            )
        }),
        View::Packages | View::PackageDetail => app.selected_package().map(|pkg| {
            (
                pkg.name.clone(),
                if pkg.content_hash.is_empty() {
                    format!("{}@{}", pkg.name, pkg.version)
                } else {
                    pkg.content_hash.clone()
                },
            )
        }),
        _ => Some((
            "chain".into(),
            format!("{}#{}", app.stats.chain_id, app.stats.tip_height),
        )),
    }
}

pub(crate) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | b2 as u32;
        out.push(TABLE[((triple >> 18) & 63) as usize] as char);
        out.push(TABLE[((triple >> 12) & 63) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub(crate) fn copy_to_clipboard(text: &str) -> Result<(), String> {
    if let Ok(mut clipboard) = arboard::Clipboard::new() {
        if clipboard.set_text(text.to_string()).is_ok() {
            return Ok(());
        }
    }
    let encoded = encode_base64(text.as_bytes());
    write!(io::stdout(), "\x1b]52;c;{encoded}\x07").map_err(|err| err.to_string())?;
    io::stdout().flush().map_err(|err| err.to_string())
}

pub(crate) fn yank_selection(app: &mut App) {
    match selection_yank_text(app) {
        Some((label, text)) if !text.is_empty() => match copy_to_clipboard(&text) {
            Ok(()) => app.push_toast(ToastKind::Success, format!("copied {label}")),
            Err(error) => app.push_toast(ToastKind::Error, format!("copy failed: {error}")),
        },
        _ => app.push_toast(ToastKind::Warn, "nothing to copy"),
    }
}

pub(crate) fn format_number(n: u64) -> String {
    let num = n as f64;
    if n >= 1_000_000_000 {
        format!("{:.2}B", num / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.2}M", num / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", num / 1_000.0)
    } else {
        n.to_string()
    }
}

pub(crate) fn format_timestamp(ts: &str) -> String {
    // Simple formatting - in production would parse and format properly
    tui_text(ts, 19)
}

/// Poll the faucet /health endpoint. Returns (healthy, token_reserve_str) or None.
pub(crate) async fn fetch_faucet_health(
    client: &reqwest::Client,
    base: &str,
) -> Option<(bool, Option<String>)> {
    let url = format!("{}/health", base.trim_end_matches('/'));
    let res = client
        .get(&url)
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .ok()?;
    if !res.status().is_success() {
        return Some((false, None));
    }
    let json: Value = res.json().await.ok()?;
    let healthy =
        json["status"].as_str() == Some("healthy") && json["faucet"].as_str() == Some("online");
    let reserve = json["faucet_balance"].as_str().map(|s| tui_text(s, 64));
    Some((healthy, reserve))
}

/// Drive the full PoW-guarded drip flow: fetch challenge → solve PoW → POST drip.
/// Emits progress messages and a final `FaucetDripResult` over `tx`.
pub(crate) async fn run_faucet_drip(tx: mpsc::Sender<DataUpdate>, base: String, address: String) {
    let client = reqwest::Client::new();

    let _ = tx
        .send(DataUpdate::FaucetDripProgress(
            "Requesting PoW challenge…".into(),
        ))
        .await;

    let challenge = match crate::faucet_client::get_challenge(&client, &base).await {
        Ok(c) => c,
        Err(e) => {
            let _ = tx
                .send(DataUpdate::FaucetDripResult(Err(format!(
                    "challenge failed: {}",
                    e
                ))))
                .await;
            return;
        }
    };

    let _ = tx
        .send(DataUpdate::FaucetDripProgress(format!(
            "Solving PoW (difficulty={})…",
            challenge.difficulty
        )))
        .await;

    // Hashing is CPU-bound; keep it off the async runtime thread.
    let challenge_for_task = challenge.challenge.clone();
    let difficulty = challenge.difficulty;
    let nonce = match tokio::task::spawn_blocking(move || {
        crate::faucet_client::solve_pow(&challenge_for_task, difficulty)
    })
    .await
    {
        Ok(n) => n,
        Err(e) => {
            let _ = tx
                .send(DataUpdate::FaucetDripResult(Err(format!(
                    "PoW solver crashed: {}",
                    e
                ))))
                .await;
            return;
        }
    };

    let _ = tx
        .send(DataUpdate::FaucetDripProgress(
            "Submitting drip request…".into(),
        ))
        .await;

    match crate::faucet_client::drip(&client, &base, &address, &challenge.challenge, &nonce).await {
        Ok(resp) if resp.success => {
            let tx_hash = resp.tx_hash.unwrap_or_else(|| "(none)".into());
            let amount = resp.amount.unwrap_or_else(|| "(unknown)".into());
            let _ = tx
                .send(DataUpdate::FaucetDripResult(Ok((tx_hash, amount))))
                .await;

            // Follow up with a balance refresh so the user sees the drip land.
            if let Ok(bal) = crate::faucet_client::get_balance(&client, &base, &address).await {
                let _ = tx
                    .send(DataUpdate::FaucetBalance {
                        token: bal.balance,
                        native: bal.native_balance,
                        token_fmt: bal.balance_formatted,
                        native_fmt: bal.native_balance_formatted,
                    })
                    .await;
            }
        }
        Ok(resp) => {
            let _ = tx
                .send(DataUpdate::FaucetDripResult(Err(resp
                    .error
                    .unwrap_or_else(|| "drip rejected".into()))))
                .await;
        }
        Err(e) => {
            let _ = tx
                .send(DataUpdate::FaucetDripResult(Err(format!(
                    "drip call failed: {}",
                    e
                ))))
                .await;
        }
    }
}

/// Convert a wei-denominated integer string to a human-friendly 18-decimal token
/// amount with 2 decimal places of precision. Non-integer input is returned verbatim.
pub(crate) fn format_wei(raw: &str) -> String {
    let trimmed = raw.trim();
    let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return trimmed.to_string();
    }
    if digits.len() <= 18 {
        let padded = format!("{:0>18}", digits);
        let whole = "0";
        let frac = &padded[padded.len().saturating_sub(18)..];
        let frac_short = &frac[..frac.len().min(2)];
        format!("{}.{}", whole, frac_short)
    } else {
        let split = digits.len() - 18;
        let whole = &digits[..split];
        let frac = &digits[split..];
        let frac_short = &frac[..frac.len().min(2)];
        format!("{}.{}", whole, frac_short)
    }
}

pub(crate) fn aggregate_committee_diversity(
    quarantine: &[registry_view::PackageViewV4],
    evidence: Option<&registry_view::PackageViewV4>,
    doctor: Option<&crate::validator_ops::ValidatorDoctorReportV1>,
) -> CommitteeDiversitySummary {
    use registry_view::PackageStatusViewV1;
    use std::collections::BTreeSet;

    let mut summary = CommitteeDiversitySummary::default();
    let mut seen_canonicals: BTreeSet<String> = BTreeSet::new();

    for view in quarantine.iter().chain(evidence) {
        let canon = view.canonical.to_string();
        if !seen_canonicals.insert(canon) {
            continue;
        }
        let committee = match &view.status {
            PackageStatusViewV1::Quarantined {
                committee: Some(c), ..
            } => Some(c),
            _ => view.committee.as_ref(),
        };
        if let Some(c) = committee {
            summary.packages_observed += 1;
            summary.total_approvals = summary.total_approvals.saturating_add(c.approvals);
            summary.total_quarantine_reviews = summary
                .total_quarantine_reviews
                .saturating_add(c.quarantine_reviews);
            summary.total_rejections = summary.total_rejections.saturating_add(c.rejections);
            summary.total_abstentions = summary.total_abstentions.saturating_add(c.abstentions);
            summary.hybrid_signers = summary.hybrid_signers.saturating_add(c.hybrid_signers);
            summary.classical_signers = summary
                .classical_signers
                .saturating_add(c.classical_signers);
            for (fam, count) in &c.model_families {
                let clean = common::sanitize_for_terminal(fam, 48);
                let entry = summary.model_families.entry(clean).or_insert(0);
                *entry = entry.saturating_add(*count);
            }
        }
    }

    if let Some(doc) = doctor {
        for zone_probe in &doc.zones {
            if let Some(ref cap) = zone_probe.capabilities {
                if let zone_ipc::ZoneCapabilitiesV1::AgentRunner {
                    distinct_model_families,
                    diversity_warning,
                    ..
                } = &cap.capabilities
                {
                    summary.agent_runner_families = Some(*distinct_model_families);
                    summary.diversity_warning = diversity_warning.clone();
                }
            }
        }
        if summary.diversity_warning.is_none() {
            summary.diversity_warning = doc
                .ai_config
                .as_ref()
                .and_then(|ai| ai.diversity_advisory.clone());
        }
    }

    summary
}
