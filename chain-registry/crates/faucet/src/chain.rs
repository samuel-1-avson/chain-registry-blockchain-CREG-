// chain (moved verbatim from main.rs, WP-5.2).

use super::*;

pub(crate) async fn finalized_chain_height(
    client: &reqwest::Client,
    config: &FaucetConfig,
) -> anyhow::Result<(u64, String)> {
    let finalized = history_rpc_request(
        client,
        config,
        "eth_getBlockByNumber",
        serde_json::json!(["finalized", false]),
    )
    .await?;
    let finalized_number = parse_rpc_hex_u64(
        finalized
            .get("number")
            .context("finalized block has no number")?,
        "finalized block number",
    )?;
    let finalized_hash = finalized
        .get("hash")
        .and_then(serde_json::Value::as_str)
        .context("finalized block has no hash")?
        .to_ascii_lowercase();
    let latest = history_rpc_request(
        client,
        config,
        "eth_getBlockByNumber",
        serde_json::json!(["latest", false]),
    )
    .await?;
    let latest_number = parse_rpc_hex_u64(
        latest.get("number").context("latest block has no number")?,
        "latest block number",
    )?;
    let confirmation_height = latest_number.saturating_sub(config.reconciliation_confirmations);
    if confirmation_height < finalized_number {
        let block = history_rpc_request(
            client,
            config,
            "eth_getBlockByNumber",
            serde_json::json!([format!("0x{confirmation_height:x}"), false]),
        )
        .await?;
        let number = parse_rpc_hex_u64(
            block
                .get("number")
                .context("confirmation block has no number")?,
            "confirmation block number",
        )?;
        let hash = block
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .context("confirmation block has no hash")?
            .to_ascii_lowercase();
        Ok((number, hash))
    } else {
        Ok((finalized_number, finalized_hash))
    }
}

pub(crate) async fn verify_token_deployment(
    client: &reqwest::Client,
    config: &FaucetConfig,
    token_address: &str,
    deployment_block: u64,
) -> anyhow::Result<()> {
    if config.chain_id != SEPOLIA_CHAIN_ID {
        anyhow::bail!(
            "configured faucet history reconciliation currently requires Sepolia (chain 11155111)"
        );
    }
    let tx_hash = config.token_deployment_tx_hash.trim();
    if tx_hash.is_empty() {
        anyhow::bail!("FAUCET_TOKEN_DEPLOYMENT_TX_HASH is required for history reconciliation");
    }
    let receipt = rpc_request_with_receipt_fallback(
        client,
        config,
        "eth_getTransactionReceipt",
        serde_json::json!([tx_hash]),
    )
    .await?
    .as_object()
    .cloned()
    .context("token deployment receipt is unavailable")?;
    let contract_address = receipt
        .get("contractAddress")
        .and_then(serde_json::Value::as_str)
        .context("configured deployment transaction did not create a contract")?
        .to_ascii_lowercase();
    if contract_address != token_address {
        anyhow::bail!(
            "configured deployment receipt contract address does not match FAUCET_TOKEN_CONTRACT"
        );
    }
    if parse_rpc_hex_u64(
        receipt
            .get("status")
            .context("deployment receipt has no status")?,
        "deployment receipt status",
    )? != 1
    {
        anyhow::bail!("configured token deployment transaction did not succeed");
    }
    let receipt_block = parse_rpc_hex_u64(
        receipt
            .get("blockNumber")
            .context("deployment receipt has no block number")?,
        "token deployment block",
    )?;
    if receipt_block != deployment_block {
        anyhow::bail!("FAUCET_TOKEN_DEPLOYMENT_BLOCK does not match the deployment receipt");
    }
    let receipt_hash = receipt
        .get("transactionHash")
        .and_then(serde_json::Value::as_str)
        .context("deployment receipt has no transaction hash")?
        .to_ascii_lowercase();
    if receipt_hash != tx_hash.to_ascii_lowercase() {
        anyhow::bail!("deployment receipt transaction hash does not match configuration");
    }
    let code = history_rpc_request(
        client,
        config,
        "eth_getCode",
        serde_json::json!([token_address, "latest"]),
    )
    .await?;
    if code
        .as_str()
        .is_none_or(|value| value == "0x" || value == "0x0")
    {
        anyhow::bail!("configured token contract has no deployed bytecode");
    }
    let chain_id = parse_rpc_hex_u64(
        &history_rpc_request(client, config, "eth_chainId", serde_json::json!([])).await?,
        "RPC chain ID",
    )?;
    if chain_id != config.chain_id {
        anyhow::bail!("FAUCET_CHAIN_ID does not match the connected RPC chain");
    }
    Ok(())
}

pub(crate) async fn load_faucet_contract_balances(
    client: &reqwest::Client,
    config: &FaucetConfig,
    token_address: &str,
    faucet_address: &str,
    at_block: u64,
) -> anyhow::Result<(u128, u128)> {
    let address = faucet_address
        .strip_prefix("0x")
        .unwrap_or(faucet_address)
        .to_ascii_lowercase();
    if address.len() != 40 || !address.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("invalid configured faucet address");
    }
    let balance_call = format!("0x70a08231{:0>64}", address);
    let block_tag = format!("0x{at_block:x}");
    let balance = eth_call_u128(client, config, token_address, &balance_call, &block_tag).await?;
    let total_supply =
        eth_call_u128(client, config, token_address, "0x18160ddd", &block_tag).await?;
    if total_supply > MAX_TESTNET_TOKEN_SUPPLY_WEI {
        anyhow::bail!("on-chain tCREG total supply exceeds the 42 million testnet cap");
    }
    Ok((balance, total_supply))
}

pub(crate) async fn indexer_logs_for_range(
    client: &reqwest::Client,
    base_url: &str,
    token_address: &str,
    faucet_topic: &str,
    indexed_topic: u8,
    from_block: u64,
    to_block: u64,
) -> anyhow::Result<Vec<serde_json::Value>> {
    const MAX_LOGS_PER_QUERY: usize = 100;
    let mut ranges = vec![(from_block, to_block)];
    let mut all_logs = Vec::new();
    while let Some((start, end)) = ranges.pop() {
        let mut url = reqwest::Url::parse(base_url.trim())
            .context("FAUCET_RECONCILIATION_INDEXER_URL is not a valid URL")?;
        if url.scheme() != "https" {
            anyhow::bail!("faucet reconciliation indexer must use HTTPS");
        }
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("module", "logs")
                .append_pair("action", "getLogs")
                .append_pair("fromBlock", &start.to_string())
                .append_pair("toBlock", &end.to_string())
                .append_pair("address", token_address)
                .append_pair("topic0", ERC20_TRANSFER_TOPIC);
            if indexed_topic == 1 {
                query
                    .append_pair("topic1", faucet_topic)
                    .append_pair("topic0_1_opr", "and");
            } else if indexed_topic == 2 {
                query
                    .append_pair("topic2", faucet_topic)
                    .append_pair("topic0_2_opr", "and");
            } else {
                anyhow::bail!("invalid indexed faucet Transfer topic position");
            }
        }
        let mut attempt = 0;
        let body: serde_json::Value = loop {
            attempt += 1;
            // Routescan's keyless tier is rate limited. Keep the production
            // reconciler below two requests per second, including retries.
            tokio::time::sleep(Duration::from_millis(600)).await;
            let response = client
                .get(url.clone())
                .header(
                    reqwest::header::USER_AGENT,
                    "creg-faucet-ledger-reconciler/1",
                )
                .send()
                .await;
            match response {
                Ok(response)
                    if (response.status().is_server_error()
                        || response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS)
                        && attempt < 3 =>
                {
                    tokio::time::sleep(Duration::from_millis(if attempt == 1 {
                        500
                    } else {
                        1_000
                    }))
                    .await;
                }
                Ok(response) if !response.status().is_success() => {
                    anyhow::bail!(
                        "faucet Transfer history indexer returned HTTP status {}",
                        response.status()
                    );
                }
                Ok(response) => {
                    break response
                        .json()
                        .await
                        .context("decode faucet Transfer history indexer response")?;
                }
                Err(_) if attempt < 3 => {
                    tokio::time::sleep(Duration::from_millis(if attempt == 1 {
                        500
                    } else {
                        1_000
                    }))
                    .await;
                }
                Err(_) => anyhow::bail!(
                    "request faucet Transfer history from configured indexer failed after retries"
                ),
            }
        };
        let status = body.get("status").and_then(serde_json::Value::as_str);
        let result = body.get("result");
        let logs = if status == Some("1") {
            result
                .and_then(serde_json::Value::as_array)
                .context("faucet Transfer history indexer returned a non-array result")?
                .clone()
        } else {
            let message = body
                .get("message")
                .and_then(serde_json::Value::as_str)
                .or_else(|| result.and_then(serde_json::Value::as_str))
                .unwrap_or_default();
            if message.eq_ignore_ascii_case("no records found")
                || message.eq_ignore_ascii_case("no logs found")
            {
                Vec::new()
            } else {
                anyhow::bail!("faucet Transfer history indexer rejected a range query");
            }
        };

        // Some Etherscan-compatible indexers cap each result page. Subdivide
        // dense ranges so a truncated response can never be accepted as full.
        if logs.len() >= MAX_LOGS_PER_QUERY {
            if start == end {
                anyhow::bail!(
                    "faucet Transfer history exceeds the indexer's per-block result limit"
                );
            }
            let middle = start + (end - start) / 2;
            ranges.push((middle.saturating_add(1), end));
            ranges.push((start, middle));
        } else {
            all_logs.extend(logs);
        }
    }
    Ok(all_logs)
}

pub(crate) async fn verify_indexed_transfer_receipts(
    client: &reqwest::Client,
    config: &FaucetConfig,
    logs: &[serde_json::Value],
) -> anyhow::Result<Vec<serde_json::Value>> {
    let mut transaction_hashes = BTreeMap::new();
    let mut canonical_hashes = HashMap::new();
    for log in logs {
        let tx_hash = log
            .get("transactionHash")
            .and_then(serde_json::Value::as_str)
            .context("indexed Transfer log has no transaction hash")?
            .to_ascii_lowercase();
        transaction_hashes.insert(tx_hash, ());
    }

    let mut receipts = HashMap::new();
    for tx_hash in transaction_hashes.keys() {
        let receipt = rpc_request_with_receipt_fallback(
            client,
            config,
            "eth_getTransactionReceipt",
            serde_json::json!([tx_hash]),
        )
        .await?;
        if receipt.is_null() {
            anyhow::bail!(
                "indexer returned a Transfer log whose transaction receipt is unavailable"
            );
        }
        if parse_rpc_hex_u64(
            receipt
                .get("status")
                .context("indexed Transfer transaction receipt has no status")?,
            "indexed Transfer receipt status",
        )? != 1
        {
            anyhow::bail!("indexer returned a Transfer log from a failed transaction");
        }
        if receipt
            .get("transactionHash")
            .and_then(serde_json::Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
            != Some(tx_hash.as_str())
        {
            anyhow::bail!("receipt transaction hash does not match the indexed Transfer log");
        }
        receipts.insert(tx_hash.clone(), receipt);
    }

    let mut verified_logs = Vec::with_capacity(logs.len());
    for log in logs {
        let tx_hash = log
            .get("transactionHash")
            .and_then(serde_json::Value::as_str)
            .context("indexed Transfer log has no transaction hash")?
            .to_ascii_lowercase();
        let receipt = receipts
            .get(&tx_hash)
            .context("verified Transfer receipt was not cached")?;
        let expected_index = parse_rpc_hex_u64(
            log.get("logIndex")
                .context("indexed Transfer log has no log index")?,
            "indexed Transfer log index",
        )?;
        let expected_block = parse_rpc_hex_u64(
            log.get("blockNumber")
                .context("indexed Transfer log has no block number")?,
            "indexed Transfer block number",
        )?;
        let receipt_block = parse_rpc_hex_u64(
            receipt
                .get("blockNumber")
                .context("indexed Transfer receipt has no block number")?,
            "Transfer receipt block number",
        )?;
        let receipt_block_hash = receipt
            .get("blockHash")
            .and_then(serde_json::Value::as_str)
            .context("indexed Transfer receipt has no block hash")?
            .to_ascii_lowercase();
        if receipt_block != expected_block {
            anyhow::bail!("indexed Transfer log does not match its canonical receipt block");
        }
        if let Some(indexer_block_hash) = log.get("blockHash").and_then(serde_json::Value::as_str) {
            if !indexer_block_hash.eq_ignore_ascii_case(&receipt_block_hash) {
                anyhow::bail!("indexed Transfer log block hash does not match its receipt");
            }
        }
        if let std::collections::hash_map::Entry::Vacant(entry) =
            canonical_hashes.entry(receipt_block)
        {
            let canonical_block = history_rpc_request(
                client,
                config,
                "eth_getBlockByNumber",
                serde_json::json!([format!("0x{receipt_block:x}"), false]),
            )
            .await?;
            let canonical_number = parse_rpc_hex_u64(
                canonical_block
                    .get("number")
                    .context("canonical Transfer block has no number")?,
                "canonical Transfer block number",
            )?;
            let canonical_hash = canonical_block
                .get("hash")
                .and_then(serde_json::Value::as_str)
                .context("canonical Transfer block has no hash")?
                .to_ascii_lowercase();
            if canonical_number != receipt_block || canonical_hash != receipt_block_hash {
                anyhow::bail!("Transfer receipt does not match the canonical block header");
            }
            entry.insert(canonical_hash);
        }
        let receipt_logs = receipt
            .get("logs")
            .and_then(serde_json::Value::as_array)
            .context("indexed Transfer receipt has no logs array")?;
        let matching_receipt_log = receipt_logs.iter().find(|receipt_log| {
            receipt_log
                .get("logIndex")
                .and_then(serde_json::Value::as_str)
                .and_then(|index| u64::from_str_radix(index.trim_start_matches("0x"), 16).ok())
                == Some(expected_index)
        });
        let receipt_log = matching_receipt_log
            .context("indexed Transfer log index is absent from its transaction receipt")?;
        for field in ["address", "data", "transactionHash"] {
            let expected = log
                .get(field)
                .and_then(serde_json::Value::as_str)
                .with_context(|| format!("indexed Transfer log has no {field}"))?;
            let actual = receipt_log
                .get(field)
                .and_then(serde_json::Value::as_str)
                .with_context(|| format!("receipt Transfer log has no {field}"))?;
            if !expected.eq_ignore_ascii_case(actual) {
                anyhow::bail!("indexed Transfer log {field} does not match its receipt");
            }
        }
        let expected_topics = log
            .get("topics")
            .and_then(serde_json::Value::as_array)
            .context("indexed Transfer log has no topics")?;
        let receipt_topics = receipt_log
            .get("topics")
            .and_then(serde_json::Value::as_array)
            .context("receipt Transfer log has no topics")?;
        if expected_topics.len() != receipt_topics.len()
            || expected_topics
                .iter()
                .zip(receipt_topics)
                .any(|(expected, actual)| {
                    expected
                        .as_str()
                        .zip(actual.as_str())
                        .is_none_or(|(expected, actual)| !expected.eq_ignore_ascii_case(actual))
                })
        {
            anyhow::bail!("indexed Transfer log topics do not match its receipt");
        }
        let mut verified_log = log.clone();
        let object = verified_log
            .as_object_mut()
            .context("indexed Transfer log is not an object")?;
        object.insert(
            "blockHash".to_string(),
            serde_json::Value::String(receipt_block_hash),
        );
        // The explorer-compatible endpoint omits blockHash on some responses.
        // Fill it only from the independently checked canonical RPC receipt.
        if !canonical_hashes.contains_key(&expected_block) {
            anyhow::bail!("canonical block hash was not recorded for indexed Transfer");
        }
        verified_logs.push(verified_log);
    }
    Ok(verified_logs)
}

pub(crate) async fn scan_faucet_transfer_history(
    client: &reqwest::Client,
    config: &FaucetConfig,
    token_address: &str,
    faucet_address: &str,
    from_block: u64,
    through_block: u64,
) -> anyhow::Result<Vec<ChainTransfer>> {
    if from_block > through_block {
        return Ok(Vec::new());
    }
    let faucet_topic = indexed_address_topic(faucet_address)?;
    let mut raw_logs = Vec::new();
    let mut start = from_block;
    const LOG_CHUNK_BLOCKS: u64 = 5_000;
    while start <= through_block {
        let end = start
            .saturating_add(LOG_CHUNK_BLOCKS - 1)
            .min(through_block);
        if config.reconciliation_indexer_url.trim().is_empty() {
            for topics in [
                serde_json::json!([ERC20_TRANSFER_TOPIC, faucet_topic, null]),
                serde_json::json!([ERC20_TRANSFER_TOPIC, null, faucet_topic]),
            ] {
                let logs = history_rpc_request(
                    client,
                    config,
                    "eth_getLogs",
                    serde_json::json!([{
                        "address": token_address,
                        "fromBlock": format!("0x{start:x}"),
                        "toBlock": format!("0x{end:x}"),
                        "topics": topics,
                    }]),
                )
                .await?;
                raw_logs.extend(
                    logs.as_array()
                        .context("eth_getLogs returned a non-array result")?
                        .iter()
                        .cloned(),
                );
            }
        } else {
            raw_logs.extend(
                indexer_logs_for_range(
                    client,
                    &config.reconciliation_indexer_url,
                    token_address,
                    &faucet_topic,
                    1,
                    start,
                    end,
                )
                .await?,
            );
            raw_logs.extend(
                indexer_logs_for_range(
                    client,
                    &config.reconciliation_indexer_url,
                    token_address,
                    &faucet_topic,
                    2,
                    start,
                    end,
                )
                .await?,
            );
        }
        start = end.saturating_add(1);
    }

    if !config.reconciliation_indexer_url.trim().is_empty() {
        raw_logs = verify_indexed_transfer_receipts(client, config, &raw_logs).await?;
    }

    let mut block_numbers = raw_logs
        .iter()
        .map(|log| {
            parse_rpc_hex_u64(
                log.get("blockNumber")
                    .context("Transfer log has no block number")?,
                "Transfer block number",
            )
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    block_numbers.sort_unstable();
    block_numbers.dedup();
    let mut block_times = HashMap::new();
    for number in block_numbers {
        let block = history_rpc_request(
            client,
            config,
            "eth_getBlockByNumber",
            serde_json::json!([format!("0x{number:x}"), false]),
        )
        .await?;
        let timestamp = parse_rpc_hex_u64(
            block
                .get("timestamp")
                .context("Transfer block has no timestamp")?,
            "Transfer block timestamp",
        )?;
        let timestamp =
            i64::try_from(timestamp).context("block timestamp exceeds signed seconds")?;
        let date_time = DateTime::<Utc>::from_timestamp(timestamp, 0)
            .context("Transfer block timestamp is outside chrono range")?;
        let canonical_hash = block
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .context("Transfer block has no canonical hash")?
            .to_ascii_lowercase();
        for log in raw_logs.iter() {
            let log_block = parse_rpc_hex_u64(
                log.get("blockNumber")
                    .context("Transfer log has no block number")?,
                "Transfer block number",
            )?;
            if log_block == number {
                let log_hash = log
                    .get("blockHash")
                    .and_then(serde_json::Value::as_str)
                    .context("Transfer log has no block hash")?;
                if !log_hash.eq_ignore_ascii_case(&canonical_hash) {
                    anyhow::bail!(
                        "faucet Transfer indexer log does not match the canonical block hash"
                    );
                }
            }
        }
        block_times.insert(number, date_time);
    }

    let normalized_token = token_address.to_ascii_lowercase();
    let normalized_faucet = faucet_address.to_ascii_lowercase();
    let mut transfers = BTreeMap::new();
    for log in raw_logs {
        let block_number = parse_rpc_hex_u64(
            log.get("blockNumber")
                .context("Transfer log has no block number")?,
            "Transfer block number",
        )?;
        if block_number < from_block || block_number > through_block {
            anyhow::bail!(
                "faucet Transfer indexer returned a log outside the requested block range"
            );
        }
        let block_time = *block_times
            .get(&block_number)
            .context("Transfer block timestamp was not loaded")?;
        let transfer = decode_transfer_log(&log, &normalized_token, block_time)?
            .context("faucet Transfer indexer returned a non-Transfer log")?;
        if transfer.from_address != normalized_faucet && transfer.to_address != normalized_faucet {
            anyhow::bail!("faucet-indexed log does not contain the configured faucet address");
        }
        let key = (transfer.tx_hash.clone(), transfer.log_index);
        if let Some(existing) = transfers.insert(key, transfer.clone()) {
            if existing.block_hash != transfer.block_hash
                || existing.from_address != transfer.from_address
                || existing.to_address != transfer.to_address
                || existing.amount_wei != transfer.amount_wei
            {
                anyhow::bail!(
                    "conflicting duplicate faucet Transfer log returned by history sources"
                );
            }
        }
    }
    Ok(transfers.into_values().collect())
}

pub(crate) async fn reconcile_faucet_ledger(state: &AppState) -> anyhow::Result<()> {
    let config = &state.config;
    let token_address = parse_address(&config.token_contract, "token contract")
        .map_err(anyhow::Error::msg)?
        .to_string()
        .to_ascii_lowercase();
    let faucet_address = parse_address(&config.faucet_address, "faucet address")
        .map_err(anyhow::Error::msg)?
        .to_string()
        .to_ascii_lowercase();
    let deployment_block = config
        .token_deployment_block
        .context("FAUCET_TOKEN_DEPLOYMENT_BLOCK is required for reconciliation")?;
    let deployment_block_i64 =
        i64::try_from(deployment_block).context("deployment block exceeds Postgres BIGINT")?;
    let chain_id_i64 =
        i64::try_from(config.chain_id).context("chain ID exceeds Postgres BIGINT")?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("build faucet chain reconciliation HTTP client")?;
    verify_token_deployment(&client, config, &token_address, deployment_block).await?;

    let (through_block, through_hash) = finalized_chain_height(&client, config).await?;
    if through_block < deployment_block {
        anyhow::bail!("configured token deployment is newer than the finalized chain tip");
    }
    let through_block_i64 =
        i64::try_from(through_block).context("finalized block exceeds Postgres BIGINT")?;
    let deployment_tx_hash = config.token_deployment_tx_hash.to_ascii_lowercase();

    let cursor = state
        .rate_limiter
        .reconciliation_cursor(
            chain_id_i64,
            &token_address,
            &deployment_tx_hash,
            deployment_block_i64,
        )
        .await?;
    let scan_from = if let Some((cursor_block, cursor_hash)) = cursor {
        if through_block < u64::try_from(cursor_block).unwrap_or_default() {
            anyhow::bail!(
                "RPC finalized height moved behind the saved faucet reconciliation watermark"
            );
        }
        let saved_block = history_rpc_request(
            &client,
            config,
            "eth_getBlockByNumber",
            serde_json::json!([format!("0x{cursor_block:x}"), false]),
        )
        .await?;
        let canonical_hash = saved_block
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .context("saved reconciliation block is unavailable from RPC")?
            .to_ascii_lowercase();
        if canonical_hash != cursor_hash {
            anyhow::bail!("saved faucet reconciliation watermark is no longer canonical; manual canonical-history repair is required");
        }
        u64::try_from(cursor_block)
            .context("negative faucet reconciliation cursor")?
            .saturating_add(1)
    } else {
        deployment_block
    };

    let transfers = scan_faucet_transfer_history(
        &client,
        config,
        &token_address,
        &faucet_address,
        scan_from,
        through_block,
    )
    .await?;
    let (faucet_balance, total_supply) = load_faucet_contract_balances(
        &client,
        config,
        &token_address,
        &faucet_address,
        through_block,
    )
    .await?;
    let no_unresolved = state
        .rate_limiter
        .apply_reconciled_transfers(
            chain_id_i64,
            &token_address,
            &deployment_tx_hash,
            deployment_block_i64,
            through_block_i64,
            &through_hash,
            faucet_balance,
            total_supply,
            &faucet_address,
            &transfers,
        )
        .await?;
    if !no_unresolved {
        anyhow::bail!(
            "one or more token claim reservations remain unresolved after on-chain history import"
        );
    }
    info!(
        "Faucet ledger reconciled through safe chain watermark {} ({} canonical transfers, balance {} wei, supply {} wei)",
        through_block,
        transfers.len(),
        faucet_balance,
        total_supply
    );
    Ok(())
}

pub(crate) async fn recover_submitted_receipts(state: &AppState) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .context("build faucet receipt recovery HTTP client")?;
    let token_address = parse_address(&state.config.token_contract, "token contract")
        .map_err(anyhow::Error::msg)?
        .to_string()
        .to_ascii_lowercase();
    let faucet_address = parse_address(&state.config.faucet_address, "faucet address")
        .map_err(anyhow::Error::msg)?
        .to_string()
        .to_ascii_lowercase();
    for (claim_id, tx_hash, recipient, amount) in
        state.rate_limiter.submitted_token_claims().await?
    {
        let receipt = rpc_request_with_receipt_fallback(
            &client,
            &state.config,
            "eth_getTransactionReceipt",
            serde_json::json!([tx_hash]),
        )
        .await?;
        if receipt.is_null() {
            continue;
        }
        let status = parse_rpc_hex_u64(
            receipt
                .get("status")
                .context("submitted token receipt has no status")?,
            "submitted token receipt status",
        )?;
        if status == 0 {
            let receipt_hash = receipt
                .get("transactionHash")
                .and_then(serde_json::Value::as_str)
                .context("reverted native receipt has no transaction hash")?
                .to_ascii_lowercase();
            if receipt_hash != tx_hash.to_ascii_lowercase() {
                anyhow::bail!("reverted native receipt hash does not match its ledger row");
            }
            state
                .rate_limiter
                .mark_transfer_failed(claim_id, true, &tx_hash)
                .await?;
            continue;
        }
        if status != 1 {
            anyhow::bail!("submitted token receipt has an unsupported status value");
        }
        let receipt_hash = receipt
            .get("transactionHash")
            .and_then(serde_json::Value::as_str)
            .context("submitted token receipt has no transaction hash")?
            .to_ascii_lowercase();
        if receipt_hash != tx_hash.to_ascii_lowercase() {
            anyhow::bail!("submitted token receipt hash does not match its ledger row");
        }
        let logs = receipt
            .get("logs")
            .and_then(serde_json::Value::as_array)
            .context("successful submitted token receipt has no logs")?;
        let mut matched = false;
        for log in logs {
            if let Some(event) = decode_transfer_log(log, &token_address, Utc::now())? {
                if event.from_address == faucet_address
                    && event.to_address == recipient
                    && event.amount_wei == amount
                {
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            anyhow::bail!(
                "successful token receipt {} does not contain the exact expected faucet Transfer event",
                tx_hash
            );
        }
        state
            .rate_limiter
            .confirm_token_transfer(claim_id, &tx_hash)
            .await?;
        info!(
            "Recovered submitted tCREG claim {} from receipt {}",
            claim_id, tx_hash
        );
    }

    for (claim_id, tx_hash, recipient, amount) in
        state.rate_limiter.submitted_native_claims().await?
    {
        let receipt = rpc_request_with_receipt_fallback(
            &client,
            &state.config,
            "eth_getTransactionReceipt",
            serde_json::json!([tx_hash]),
        )
        .await?;
        if receipt.is_null() {
            continue;
        }
        let status = parse_rpc_hex_u64(
            receipt
                .get("status")
                .context("submitted native receipt has no status")?,
            "submitted native receipt status",
        )?;
        if status == 0 {
            state
                .rate_limiter
                .mark_transfer_failed(claim_id, false, &tx_hash)
                .await?;
            continue;
        }
        if status != 1 {
            anyhow::bail!("submitted native receipt has an unsupported status value");
        }
        let receipt_hash = receipt
            .get("transactionHash")
            .and_then(serde_json::Value::as_str)
            .context("submitted native receipt has no transaction hash")?
            .to_ascii_lowercase();
        if receipt_hash != tx_hash.to_ascii_lowercase() {
            anyhow::bail!("submitted native receipt hash does not match its ledger row");
        }
        let transaction = rpc_request_with_receipt_fallback(
            &client,
            &state.config,
            "eth_getTransactionByHash",
            serde_json::json!([tx_hash]),
        )
        .await?;
        let from = transaction
            .get("from")
            .and_then(serde_json::Value::as_str)
            .context("submitted native transaction has no sender")?
            .to_ascii_lowercase();
        let to = transaction
            .get("to")
            .and_then(serde_json::Value::as_str)
            .context("submitted native transaction has no recipient")?
            .to_ascii_lowercase();
        let value = parse_rpc_hex_u128(
            transaction
                .get("value")
                .context("submitted native transaction has no value")?,
            "submitted native transaction value",
        )?;
        let expected_from = parse_address(&state.config.faucet_address, "faucet address")
            .map_err(anyhow::Error::msg)?
            .to_string()
            .to_ascii_lowercase();
        if from != expected_from || to != recipient || value.to_string() != amount {
            anyhow::bail!(
                "successful native receipt {} does not match the expected faucet sender, recipient, and amount",
                tx_hash
            );
        }
        state
            .rate_limiter
            .confirm_native_transfer(claim_id, &tx_hash)
            .await?;
        info!(
            "Recovered submitted native faucet claim {} from receipt {}",
            claim_id, tx_hash
        );
    }
    Ok(())
}

/// Before receipt recovery: journal hashes the signer recorded for reserved
/// claims and follow fee-bump replacements, so recovery and Transfer-log
/// matching see the hash that is actually mined.
pub(crate) async fn sync_claims_with_signer_ledger(state: &AppState) -> anyhow::Result<()> {
    for (claim_id, is_token, status, journaled) in
        state.rate_limiter.unresolved_transfer_sides().await?
    {
        let Some(row) = state
            .signer
            .status(&faucet_signer_request_id(claim_id, is_token))
            .await?
        else {
            continue;
        };
        let Some(current) = row.current_tx_hash().map(|hash| hash.to_string()) else {
            continue;
        };
        if row.state == TxState::Rejected {
            state
                .rate_limiter
                .mark_transfer_failed(claim_id, is_token, "")
                .await?;
            continue;
        }
        if status == "reserved" {
            if is_token {
                state
                    .rate_limiter
                    .mark_token_submitted(claim_id, &current)
                    .await?;
            } else {
                state
                    .rate_limiter
                    .mark_native_submitted(claim_id, &current)
                    .await?;
            }
        } else if journaled.as_deref() != Some(current.as_str()) {
            state
                .rate_limiter
                .follow_replacement_hash(claim_id, is_token, &current)
                .await?;
        }
    }
    Ok(())
}
