// metrics handlers, moved verbatim from api.rs (WP-5.1).

use super::*;

#[derive(Deserialize)]
pub(crate) struct MetricsHistoryParams {
    #[serde(default = "default_metrics_range")]
    range: String,
}

pub(crate) fn default_metrics_range() -> String {
    "1h".to_string()
}

pub(crate) async fn metrics_history(
    State(state): State<SharedState>,
    Query(params): Query<MetricsHistoryParams>,
) -> Response {
    let (range_seconds, step_seconds) = match metrics_history_range(&params.range) {
        Some(value) => value,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid_metrics_range",
                    "allowed": ["5m", "30m", "1h", "6h", "24h", "7d"],
                })),
            )
                .into_response();
        }
    };

    let (chain_id, network_genesis_hash) = {
        let node = state.read().await;
        (
            node.config.chain_id.clone(),
            node.config.network_genesis_hash.clone(),
        )
    };
    if chain_id.is_empty() || network_genesis_hash.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "metrics_history_unavailable",
                "message": "This node has no verified network identity for selecting history.",
            })),
        )
            .into_response();
    }

    let prometheus_url = std::env::var("CREG_PROMETHEUS_URL")
        .unwrap_or_else(|_| "http://creg-gcp-prometheus:9090".to_string());
    let prometheus_url = prometheus_url.trim_end_matches('/');
    let end_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let start_seconds = end_seconds.saturating_sub(range_seconds);
    let client = match reqwest::Client::builder()
        .timeout(StdDuration::from_secs(6))
        .build()
    {
        Ok(client) => client,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "metrics_history_unavailable",
                    "message": "Could not initialize the local metrics collector client.",
                })),
            )
                .into_response();
        }
    };

    let queries = METRICS_HISTORY_SERIES.iter().map(|(metric, field)| {
        query_prometheus_history(
            &client,
            prometheus_url,
            metric,
            field,
            &chain_id,
            &network_genesis_hash,
            start_seconds,
            end_seconds,
            step_seconds,
        )
    });
    let results = join_all(queries).await;
    let mut samples =
        std::collections::BTreeMap::<i64, serde_json::Map<String, serde_json::Value>>::new();
    let mut queried_series = 0usize;
    for result in results {
        let points = match result {
            Ok(points) => points,
            Err(_) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "error": "metrics_history_unavailable",
                        "message": "The local Prometheus collector did not return a complete history response.",
                    })),
                )
                    .into_response();
            }
        };
        if !points.is_empty() {
            queried_series += 1;
        }
        for (timestamp_ms, field, value) in points {
            samples
                .entry(timestamp_ms)
                .or_insert_with(|| {
                    let mut sample = serde_json::Map::new();
                    sample.insert(
                        "timestamp_ms".to_string(),
                        serde_json::Value::from(timestamp_ms),
                    );
                    sample
                })
                .insert(field, serde_json::json!(value));
        }
    }

    if samples.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "metrics_history_warming",
                "message": "The collector is reachable, but it has not stored a scrape for this network yet.",
                "range": params.range,
                "chain_id": chain_id,
                "network_genesis_hash": network_genesis_hash,
            })),
        )
            .into_response();
    }

    let history: Vec<serde_json::Value> = samples
        .into_values()
        .map(serde_json::Value::Object)
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ready",
            "collector": "prometheus",
            "range": params.range,
            "step_seconds": step_seconds,
            "chain_id": chain_id,
            "network_genesis_hash": network_genesis_hash,
            "sample_count": history.len(),
            "queried_series": queried_series,
            "samples": history,
        })),
    )
        .into_response()
}

pub(crate) const METRICS_HISTORY_SERIES: [(&str, &str); 7] = [
    ("creg_chain_tip_height", "height"),
    ("creg_validator_set_total", "validator_count"),
    ("creg_active_validators", "active_validators"),
    ("creg_package_count", "package_count"),
    ("creg_pending_pool_size", "pending_tx_count"),
    ("creg_publisher_count", "publisher_count"),
    ("creg_total_stake", "total_stake"),
];

pub(crate) fn metrics_history_range(range: &str) -> Option<(u64, u64)> {
    match range {
        "5m" => Some((5 * 60, 15)),
        "30m" => Some((30 * 60, 30)),
        "1h" => Some((60 * 60, 30)),
        "6h" => Some((6 * 60 * 60, 2 * 60)),
        "24h" => Some((24 * 60 * 60, 5 * 60)),
        "7d" => Some((7 * 24 * 60 * 60, 15 * 60)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn query_prometheus_history(
    client: &reqwest::Client,
    prometheus_url: &str,
    metric: &'static str,
    field: &'static str,
    chain_id: &str,
    network_genesis_hash: &str,
    start_seconds: u64,
    end_seconds: u64,
    step_seconds: u64,
) -> Result<Vec<(i64, String, f64)>, String> {
    let chain_id = promql_escape_label_value(chain_id);
    let network_genesis_hash = promql_escape_label_value(network_genesis_hash);
    let query = format!(
        "{metric}{{chain_id=\"{chain_id}\",network_genesis_hash=\"{network_genesis_hash}\",metrics_source=\"explorer-primary\"}}"
    );
    let response = client
        .get(format!("{prometheus_url}/api/v1/query_range"))
        .query(&[
            ("query", query.as_str()),
            ("start", &start_seconds.to_string()),
            ("end", &end_seconds.to_string()),
            ("step", &step_seconds.to_string()),
        ])
        .send()
        .await
        .map_err(|_| "prometheus request failed".to_string())?;
    let response = response
        .error_for_status()
        .map_err(|_| "prometheus returned an error status".to_string())?;
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|_| "prometheus returned invalid JSON".to_string())?;
    if body.get("status").and_then(|value| value.as_str()) != Some("success") {
        return Err("prometheus query was not successful".to_string());
    }

    let mut points = Vec::new();
    if let Some(series) = body
        .get("data")
        .and_then(|data| data.get("result"))
        .and_then(|result| result.as_array())
    {
        for item in series {
            let Some(values) = item.get("values").and_then(|values| values.as_array()) else {
                continue;
            };
            for pair in values {
                let Some(pair) = pair.as_array() else {
                    continue;
                };
                let timestamp = pair.first().and_then(|value| {
                    value
                        .as_f64()
                        .or_else(|| value.as_str().and_then(|text| text.parse::<f64>().ok()))
                });
                let value = pair.get(1).and_then(|value| {
                    value
                        .as_str()
                        .and_then(|text| text.parse::<f64>().ok())
                        .or_else(|| value.as_f64())
                });
                if let (Some(timestamp), Some(value)) = (timestamp, value) {
                    if timestamp.is_finite() && value.is_finite() {
                        points.push((
                            (timestamp * 1000.0).round() as i64,
                            field.to_string(),
                            value,
                        ));
                    }
                }
            }
        }
    }
    Ok(points)
}

pub(crate) fn promql_escape_label_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub(crate) async fn prometheus_metrics(State(state): State<SharedState>) -> impl IntoResponse {
    let body = crate::metrics::render(Arc::clone(&state)).await;
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        body,
    )
}
