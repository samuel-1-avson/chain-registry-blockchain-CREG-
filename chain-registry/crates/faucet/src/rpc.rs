// rpc (moved verbatim from main.rs, WP-5.2).

use super::*;

pub(crate) const ERC20_TRANSFER_TOPIC: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

pub(crate) const SEPOLIA_CHAIN_ID: u64 = 11_155_111;

pub(crate) const MAX_TESTNET_TOKEN_SUPPLY_WEI: u128 = 42_000_000_000_000_000_000_000_000;

pub(crate) async fn routescan_rpc_request(
    client: &reqwest::Client,
    base_url: &str,
    method: &str,
    params: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let mut url = reqwest::Url::parse(base_url).context("invalid Routescan RPC URL")?;
    if url.scheme() != "https"
        || url.host_str() != Some("api.routescan.io")
        || url.path_segments().is_none()
    {
        anyhow::bail!("Routescan read endpoint must use the official HTTPS API host");
    }
    let segments = url
        .path_segments()
        .context("Routescan RPC URL has no path")?
        .collect::<Vec<_>>();
    if segments.len() != 7
        || segments[0] != "v2"
        || segments[1] != "network"
        || segments[2] != "testnet"
        || segments[3] != "evm"
        || segments[5] != "etherscan"
        || segments[6] != "api"
    {
        anyhow::bail!("Routescan read endpoint must identify an EVM testnet chain");
    }
    let chain_id = segments[4]
        .parse::<u64>()
        .context("Routescan endpoint chain ID is invalid")?;
    if chain_id != SEPOLIA_CHAIN_ID {
        anyhow::bail!("faucet reconciliation Routescan endpoint must target Sepolia");
    }

    let rpc_params = params
        .as_array()
        .context("Routescan RPC parameters must be an array")?;
    let text_param = |index: usize, label: &str| -> anyhow::Result<&str> {
        rpc_params
            .get(index)
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("{method} requires {label}"))
    };
    if method == "eth_chainId" {
        return Ok(serde_json::Value::String(format!("0x{chain_id:x}")));
    }
    {
        let mut query = url.query_pairs_mut();
        match method {
            "eth_blockNumber" => {
                query
                    .append_pair("module", "proxy")
                    .append_pair("action", method);
            }
            "eth_getBlockByNumber" => {
                let tag = text_param(0, "a block tag")?;
                let full_transactions = rpc_params
                    .get(1)
                    .and_then(serde_json::Value::as_bool)
                    .context("eth_getBlockByNumber requires a boolean transaction flag")?;
                query
                    .append_pair("module", "proxy")
                    .append_pair("action", method)
                    .append_pair("tag", tag)
                    .append_pair("boolean", if full_transactions { "true" } else { "false" });
            }
            "eth_getCode" => {
                query
                    .append_pair("module", "proxy")
                    .append_pair("action", method)
                    .append_pair("address", text_param(0, "an address")?)
                    .append_pair("tag", text_param(1, "a block tag")?);
            }
            "eth_getTransactionReceipt" => {
                query
                    .append_pair("module", "proxy")
                    .append_pair("action", method)
                    .append_pair("txhash", text_param(0, "a transaction hash")?);
            }
            "eth_call" => {
                let call = rpc_params
                    .first()
                    .and_then(serde_json::Value::as_object)
                    .context("eth_call requires a call object")?;
                let to = call
                    .get("to")
                    .and_then(serde_json::Value::as_str)
                    .context("eth_call requires a target address")?;
                let data = call
                    .get("data")
                    .and_then(serde_json::Value::as_str)
                    .context("eth_call requires call data")?;
                let tag = text_param(1, "a block tag")?;
                let block_number = tag
                    .strip_prefix("0x")
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                    .context("Routescan historical eth_call requires an exact block number")?;
                let selector = data.get(..10).unwrap_or_default().to_ascii_lowercase();
                if selector == "0x18160ddd" && data.len() == 10 {
                    query
                        .append_pair("module", "stats")
                        .append_pair("action", "tokensupplyhistory")
                        .append_pair("contractaddress", to)
                        .append_pair("blockno", &block_number.to_string());
                } else if selector == "0x70a08231"
                    && data.len() == 74
                    && data[10..].bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    let holder = format!("0x{}", &data[data.len() - 40..]);
                    query
                        .append_pair("module", "account")
                        .append_pair("action", "tokenbalancehistory")
                        .append_pair("contractaddress", to)
                        .append_pair("address", &holder)
                        .append_pair("blockno", &block_number.to_string());
                } else {
                    anyhow::bail!(
                        "Routescan history supports only ERC-20 balanceOf and totalSupply calls"
                    );
                }
            }
            _ => anyhow::bail!("Routescan read endpoint does not support {method}"),
        }
    }

    // Stay under the keyless provider's published request rate.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let body: serde_json::Value = client
        .get(url)
        .header(
            reqwest::header::USER_AGENT,
            "creg-faucet-ledger-reconciler/1",
        )
        .send()
        .await
        .with_context(|| format!("send {method} request to Routescan"))?
        .error_for_status()
        .with_context(|| format!("Routescan returned an HTTP error for {method}"))?
        .json()
        .await
        .with_context(|| format!("decode Routescan {method} response"))?;
    if let Some(error) = body.get("error") {
        anyhow::bail!("Routescan rejected {method} request: {error}");
    }
    if body.get("status").and_then(serde_json::Value::as_str) == Some("0") {
        anyhow::bail!("Routescan historical state is unavailable for {method}");
    }
    let result = body
        .get("result")
        .cloned()
        .with_context(|| format!("Routescan {method} response has no result"))?;
    if result
        .as_str()
        .is_some_and(|value| value.starts_with("Error!") || value == "Invalid querystring request")
    {
        anyhow::bail!("Routescan rejected the query for {method}");
    }
    if method == "eth_call" {
        let decimal = result
            .as_str()
            .context("Routescan historical contract state is not a decimal string")?
            .parse::<u128>()
            .context("Routescan historical contract state is not a valid uint128")?;
        return Ok(serde_json::Value::String(abi_uint_word(decimal)));
    }
    if let Some(encoded) = result.as_str() {
        if encoded.trim_start().starts_with('{') {
            return serde_json::from_str(encoded)
                .with_context(|| format!("decode Routescan {method} JSON result"));
        }
    }
    Ok(result)
}

/// Encode a uint the way `eth_call` returns it (one 32-byte ABI word), so an
/// indexer-backed endpoint and a JSON-RPC endpoint give comparable answers.
pub(crate) fn abi_uint_word(value: u128) -> String {
    format!("0x{value:064x}")
}

pub(crate) async fn rpc_request(
    client: &reqwest::Client,
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    if rpc_url.contains("api.routescan.io/v2/network/") && rpc_url.ends_with("/etherscan/api") {
        return routescan_rpc_request(client, rpc_url, method, &params).await;
    }
    let response = client
        .post(rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .send()
        .await
        .with_context(|| format!("send {method} RPC request"))?
        .error_for_status()
        .with_context(|| format!("{method} RPC returned an HTTP error"))?;
    let body: serde_json::Value = response
        .json()
        .await
        .with_context(|| format!("decode {method} RPC response"))?;
    if let Some(error) = body.get("error") {
        anyhow::bail!("{method} RPC error: {error}");
    }
    body.get("result")
        .cloned()
        .with_context(|| format!("{method} RPC response has no result"))
}

/// Ledger reconciliation read over the history endpoint set. With one
/// endpoint this is exactly `rpc_request`. With fallbacks configured, logs,
/// historical balances and supply, bytecode and chain ID must be agreed by a
/// strict majority of the configured endpoints, so one provider serving
/// pruned or wrong history can neither block reconciliation on its own nor
/// make it pass; block reads fail over.
pub(crate) async fn history_rpc_request(
    client: &reqwest::Client,
    config: &FaucetConfig,
    method: &str,
    params: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let endpoints = config.history_rpc_endpoints()?;
    common::l1_rpc::routed_json_call(&endpoints, method, |endpoint| {
        let params = params.clone();
        async move { rpc_request(client, &endpoint, method, params).await }
    })
    .await
}

pub(crate) async fn rpc_request_with_receipt_fallback(
    client: &reqwest::Client,
    config: &FaucetConfig,
    method: &str,
    params: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let mut endpoints = Vec::new();
    for endpoint in [
        config.history_rpc_url(),
        config.rpc_url.as_str(),
        config.deployment_receipt_rpc_url.as_str(),
    ] {
        let endpoint = endpoint.trim();
        if !endpoint.is_empty() && !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    let mut failures = Vec::new();
    for (index, endpoint) in endpoints.into_iter().enumerate() {
        match rpc_request(client, endpoint, method, params.clone()).await {
            Ok(result) if !result.is_null() => return Ok(result),
            Ok(_) => failures.push(format!("provider {} returned no result", index + 1)),
            Err(_) => failures.push(format!("provider {} request failed", index + 1)),
        }
    }
    anyhow::bail!(
        "{method} was unavailable from all configured receipt RPC providers ({})",
        failures.join(", ")
    )
}

pub(crate) fn parse_rpc_hex_u64(value: &serde_json::Value, field: &str) -> anyhow::Result<u64> {
    let text = value
        .as_str()
        .with_context(|| format!("{field} is not a hexadecimal string"))?;
    let digits = text.strip_prefix("0x").unwrap_or(text);
    u64::from_str_radix(digits, 16).with_context(|| format!("parse {field}"))
}

pub(crate) fn parse_rpc_hex_u128(value: &serde_json::Value, field: &str) -> anyhow::Result<u128> {
    let text = value
        .as_str()
        .with_context(|| format!("{field} is not a hexadecimal string"))?;
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(digits, 16).with_context(|| format!("parse {field}"))
}

pub(crate) fn topic_address(value: &str) -> anyhow::Result<String> {
    let topic = value
        .strip_prefix("0x")
        .with_context(|| format!("invalid indexed address topic {value}"))?;
    if topic.len() != 64 {
        anyhow::bail!("indexed address topic has {} hex digits", topic.len());
    }
    Ok(format!("0x{}", &topic[24..]).to_ascii_lowercase())
}

pub(crate) fn indexed_address_topic(address: &str) -> anyhow::Result<String> {
    let address = address
        .strip_prefix("0x")
        .unwrap_or(address)
        .to_ascii_lowercase();
    if address.len() != 40 || !address.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("invalid configured faucet address for log filter");
    }
    Ok(format!("0x{:0>64}", address))
}

pub(crate) fn decode_transfer_log(
    log: &serde_json::Value,
    token_address: &str,
    block_time: DateTime<Utc>,
) -> anyhow::Result<Option<ChainTransfer>> {
    if log.get("removed").and_then(serde_json::Value::as_bool) == Some(true) {
        anyhow::bail!("RPC returned a removed Transfer log in finalized history");
    }
    if log
        .get("address")
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase)
        .as_deref()
        != Some(token_address)
    {
        return Ok(None);
    }
    let topics = log
        .get("topics")
        .and_then(serde_json::Value::as_array)
        .context("Transfer log is missing topics")?;
    if topics.len() != 3
        || topics[0].as_str().map(str::to_ascii_lowercase).as_deref() != Some(ERC20_TRANSFER_TOPIC)
    {
        return Ok(None);
    }
    let from_address = topic_address(
        topics[1]
            .as_str()
            .context("Transfer log has an invalid from topic")?,
    )?;
    let to_address = topic_address(
        topics[2]
            .as_str()
            .context("Transfer log has an invalid to topic")?,
    )?;
    let data = log
        .get("data")
        .and_then(serde_json::Value::as_str)
        .context("Transfer log has no amount data")?;
    let amount_wei = parse_rpc_hex_u128(
        &serde_json::Value::String(data.to_string()),
        "Transfer value",
    )?;
    let tx_hash = log
        .get("transactionHash")
        .and_then(serde_json::Value::as_str)
        .context("Transfer log has no transaction hash")?
        .to_ascii_lowercase();
    let block_hash = log
        .get("blockHash")
        .and_then(serde_json::Value::as_str)
        .context("Transfer log has no block hash")?
        .to_ascii_lowercase();
    let block_number = parse_rpc_hex_u64(
        log.get("blockNumber")
            .context("Transfer log has no block number")?,
        "Transfer block number",
    )?;
    let log_index = parse_rpc_hex_u64(
        log.get("logIndex")
            .context("Transfer log has no log index")?,
        "Transfer log index",
    )?;
    Ok(Some(ChainTransfer {
        tx_hash,
        log_index: i64::try_from(log_index)
            .context("Transfer log index exceeds Postgres BIGINT")?,
        block_number: i64::try_from(block_number)
            .context("Transfer block number exceeds Postgres BIGINT")?,
        block_hash,
        from_address,
        to_address,
        amount_wei: amount_wei.to_string(),
        block_time,
    }))
}

pub(crate) async fn eth_call_u128(
    client: &reqwest::Client,
    config: &FaucetConfig,
    to: &str,
    data: &str,
    block_tag: &str,
) -> anyhow::Result<u128> {
    let result = history_rpc_request(
        client,
        config,
        "eth_call",
        serde_json::json!([{"to": to, "data": data}, block_tag]),
    )
    .await?;
    parse_rpc_hex_u128(&result, "eth_call result")
}

pub(crate) async fn get_token_balance(
    config: &FaucetConfig,
    address: &str,
) -> Result<u128, String> {
    let holder = parse_address(address, "holder address")?;
    let token_addr = parse_address(&config.token_contract, "token contract")?;

    // Read-only provider over FAUCET_RPC_URL and FAUCET_RPC_FALLBACKS. With
    // fallbacks, the balance must be agreed by a strict majority of them.
    let provider = live_read_provider(config)?;

    let token = IERC20::new(token_addr, provider);
    // These strings reach public responses, so they never include the
    // transport error: it can contain an endpoint URL with an API key.
    let ret = token
        .balanceOf(holder)
        .call()
        .await
        .map_err(|_| format!("balanceOf({address}) failed or did not reach RPC quorum"))?;

    // Realistic token supplies (≤ 10^26 wei) fit well within u128 (≤ 3.4 × 10^38).
    u128::try_from(ret._0).map_err(|_| format!("balanceOf({address}) exceeds u128"))
}

pub(crate) async fn get_native_balance(
    config: &FaucetConfig,
    address: &str,
) -> Result<u128, String> {
    let holder = parse_address(address, "holder address")?;
    let provider = live_read_provider(config)?;
    let balance = provider.get_balance(holder).await.map_err(|_| {
        format!("Native balance check for {address} failed or did not reach RPC quorum")
    })?;
    u128::try_from(balance).map_err(|_| format!("Native balance of {address} exceeds u128"))
}

pub(crate) fn live_read_provider(
    config: &FaucetConfig,
) -> Result<alloy::providers::RootProvider<common::l1_rpc::FailoverTransport>, String> {
    let endpoints = config
        .live_rpc_endpoints()
        .map_err(|err| format!("Invalid faucet RPC configuration: {err}"))?;
    common::l1_rpc::build_provider_from_urls(&endpoints)
        .map_err(|_| "Could not construct the faucet RPC client".to_string())
}
