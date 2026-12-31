// crates/node/src/metrics.rs
// Lightweight Prometheus-compatible metrics endpoint.
// Exposed at GET /metrics — scrape with any Prometheus-compatible system.
//
// Local chain (RocksDB):
//   creg_chain_tip_height      — height index of the tip block (genesis alone => 0)
//   creg_chain_blocks_stored   — count of blocks in local storage (genesis alone => 1)
//   creg_chain_tip_age_seconds — seconds since the tip block's header timestamp
//   creg_package_count, creg_pending_pool_size, creg_publisher_count
//
// PBFT block consensus:
//   creg_pbft_active_rounds, creg_pbft_round_phase, creg_pbft_round_age_seconds
//
// Gossip validation:
//   creg_gossip_votes_rejected_total, creg_gossip_pbft_rejected_total
//
// L1 validator set sync (Sepolia staking logs):
//   creg_validator_set_sync_*    — mirrors /v1/health.validator_set_sync
//
// Equivocation detection (ADR-016, detection only):
//   creg_equivocation_detection_enabled, creg_equivocation_evidence,
//   creg_equivocation_tracked_votes, creg_equivocation_pending_votes,
//   creg_equivocation_votes_rejected_total, creg_equivocation_persist_failures_total
//
// Native JSON-RPC (json_rpc.rs):
//   creg_rpc_requests_total{method,outcome}, creg_rpc_request_duration_seconds_total{method},
//   creg_rpc_rejected_total{reason}, creg_rpc_batches_total, creg_rpc_notifications_total

use crate::NodeState;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Build a Prometheus text-format metrics response.
pub async fn render(state: Arc<RwLock<NodeState>>) -> String {
    // Ask before taking the state lock: a stuck sandbox container takes
    // seconds to time out, and consensus needs the lock.
    let sandbox = validator::sandbox_backend::active_engine_status().await;
    let readiness = validator::sandbox::readiness().await;
    let s = state.read().await;
    let stats = s.chain.stats();
    let sync = &s.validator_set_sync;

    let mut out = String::with_capacity(2048);

    metric(
        &mut out,
        "creg_chain_tip_height",
        "Height index of the local chain tip (only genesis => 0; not Sepolia block number)",
        "gauge",
        stats.tip_height as f64,
    );

    metric(
        &mut out,
        "creg_chain_blocks_stored",
        "Blocks stored in the local chain DB (genesis at height 0 counts as 1)",
        "gauge",
        stats.block_count as f64,
    );

    // Deprecated alias: same series as creg_chain_tip_height (kept for existing dashboards).
    metric(
        &mut out,
        "creg_chain_height",
        "DEPRECATED: use creg_chain_tip_height (same value)",
        "gauge",
        stats.tip_height as f64,
    );

    metric(
        &mut out,
        "creg_block_count",
        "DEPRECATED: use creg_chain_blocks_stored (same value)",
        "gauge",
        stats.block_count as f64,
    );

    // Blocks are produced only when finalized work exists, so a large tip age
    // alone means "idle". Alert rules pair it with the pending-work gauges to
    // tell an idle chain from a stalled one.
    if let Ok(Some(tip)) = s.chain.get_block_by_height(stats.tip_height) {
        metric(
            &mut out,
            "creg_chain_tip_age_seconds",
            "Seconds since the local tip block's header timestamp",
            "gauge",
            tip_age_seconds(tip.header.timestamp, chrono::Utc::now()) as f64,
        );
    }

    metric(
        &mut out,
        "creg_package_count",
        "Total verified packages on chain",
        "gauge",
        stats.package_count as f64,
    );

    metric(
        &mut out,
        "creg_pending_pool_size",
        "Packages currently awaiting consensus",
        "gauge",
        s.pending_pool.len() as f64,
    );

    metric(
        &mut out,
        "creg_publisher_count",
        "Unique publishers tracked",
        "gauge",
        s.publisher_index.publisher_count() as f64,
    );

    // Equivocation detection (ADR-016, detection only). Any non-zero evidence
    // count means a validator signed two conflicting PBFT blocks.
    let equivocation = &s.equivocation;
    metric(
        &mut out,
        "creg_equivocation_detection_enabled",
        "1 when this node runs equivocation detection (CREG_EQUIVOCATION_DETECTION)",
        "gauge",
        if equivocation.is_enabled() { 1.0 } else { 0.0 },
    );
    metric(
        &mut out,
        "creg_equivocation_evidence",
        "Distinct equivocation offenses with verified evidence on this node",
        "gauge",
        equivocation.evidence_count() as f64,
    );
    metric(
        &mut out,
        "creg_equivocation_tracked_votes",
        "First PBFT votes remembered per slot by the equivocation detector",
        "gauge",
        equivocation.tracked_votes() as f64,
    );
    metric(
        &mut out,
        "creg_equivocation_pending_votes",
        "PBFT votes waiting for the header of the block they name",
        "gauge",
        equivocation.pending_votes() as f64,
    );
    metric(
        &mut out,
        "creg_equivocation_votes_rejected_total",
        "PBFT votes the equivocation detector refused (signature or header mismatch)",
        "counter",
        equivocation.stats().votes_rejected as f64,
    );
    metric(
        &mut out,
        "creg_equivocation_persist_failures_total",
        "Equivocation evidence that could not be written to disk",
        "counter",
        equivocation.stats().persist_failures as f64,
    );

    metric(
        &mut out,
        "creg_pending_block_txs",
        "Finalized transactions buffered awaiting block production",
        "gauge",
        crate::finalized_tx::pending_buffer_depth() as f64,
    );

    match s.chain.finalized_work_stats() {
        Ok(stats) => {
            metric(
                &mut out,
                "creg_durable_finalized_work_depth",
                "Persisted finalized work awaiting durable block inclusion",
                "gauge",
                stats.active_depth as f64,
            );
            metric(
                &mut out,
                "creg_durable_finalized_work_ready_depth",
                "Persisted finalized work currently eligible for production",
                "gauge",
                stats.ready_depth as f64,
            );
            metric(
                &mut out,
                "creg_durable_finalized_work_deferred_depth",
                "Persisted finalized work waiting for retry backoff",
                "gauge",
                stats.deferred_depth as f64,
            );
            metric(
                &mut out,
                "creg_durable_finalized_work_retrying_depth",
                "Persisted finalized work with one or more failed deliveries",
                "gauge",
                stats.retrying_depth as f64,
            );
            metric(
                &mut out,
                "creg_durable_finalized_work_retry_attempts",
                "Sum of recorded retry attempts across active durable work",
                "gauge",
                stats.retry_attempts as f64,
            );
            metric(
                &mut out,
                "creg_durable_finalized_work_oldest_age_seconds",
                "Age of the oldest persisted finalized work item",
                "gauge",
                stats.oldest_age_seconds.unwrap_or(0) as f64,
            );
        }
        Err(error) => {
            tracing::error!(
                "Failed to collect durable finalized-work metrics: {}",
                error
            );
            for name in [
                "creg_durable_finalized_work_depth",
                "creg_durable_finalized_work_ready_depth",
                "creg_durable_finalized_work_deferred_depth",
                "creg_durable_finalized_work_retrying_depth",
                "creg_durable_finalized_work_retry_attempts",
                "creg_durable_finalized_work_oldest_age_seconds",
            ] {
                metric(
                    &mut out,
                    name,
                    "Durable finalized-work metric unavailable",
                    "gauge",
                    -1.0,
                );
            }
        }
    }
    match s.chain.finalized_work_depths() {
        Ok((_, dead_letter_depth)) => metric(
            &mut out,
            "creg_durable_finalized_work_dead_letter_depth",
            "Finalized work retained for operator review",
            "gauge",
            dead_letter_depth as f64,
        ),
        Err(error) => {
            tracing::error!("Failed to collect durable dead-letter depth: {}", error);
            metric(
                &mut out,
                "creg_durable_finalized_work_dead_letter_depth",
                "Finalized work retained for operator review",
                "gauge",
                -1.0,
            );
        }
    }

    let node_id = &s.config.node_id;
    labeled_metric(
        &mut out,
        "creg_node_info",
        "Static node information",
        "gauge",
        &[
            ("node_id", node_id.as_str()),
            ("version", env!("CARGO_PKG_VERSION")),
        ],
        1.0,
    );

    // WP-3.2 (R-07): validators whose signed consensus messages this node
    // accepted recently. Unlike `creg_active_validators` (a set-size measure),
    // this reflects observed participation.
    let liveness = crate::liveness::snapshot();
    for (validator, age_seconds) in &liveness.per_validator {
        labeled_metric(
            &mut out,
            "creg_validator_last_seen_age_seconds",
            "Seconds since a signed consensus message from the validator was accepted",
            "gauge",
            &[("validator", validator.as_str())],
            *age_seconds as f64,
        );
    }
    metric(
        &mut out,
        "creg_validators_seen_recently",
        "Validators whose signed consensus messages were accepted within CREG_LIVENESS_WINDOW_SECS",
        "gauge",
        liveness.seen_recently as f64,
    );

    metric(
        &mut out,
        "creg_validator_set_sync_enabled",
        "1 when chain-authoritative validator set sync is enabled",
        "gauge",
        if sync.enabled { 1.0 } else { 0.0 },
    );

    metric(
        &mut out,
        "creg_validator_set_sync_state_code",
        "Sync state enum: 0=disabled 1=syncing 2=reorg-replaying 3=degraded 4=synced",
        "gauge",
        validator_set_sync_state_code(&sync.state) as f64,
    );

    metric(
        &mut out,
        "creg_validator_set_sync_last_finalized_source_block",
        "Last L1 block height applied to the authoritative validator set (0 if unknown)",
        "gauge",
        sync.last_finalized_source_block.unwrap_or(0) as f64,
    );

    metric(
        &mut out,
        "creg_validator_set_sync_cursor_block",
        "L1 log cursor block height (0 if unknown)",
        "gauge",
        sync.cursor_block.unwrap_or(0) as f64,
    );

    metric(
        &mut out,
        "creg_validator_set_sync_has_error",
        "1 when validator_set_sync.last_error is set",
        "gauge",
        if sync.last_error.is_some() { 1.0 } else { 0.0 },
    );

    labeled_metric(
        &mut out,
        "creg_validator_set_sync_info",
        "Validator set sync mode and state (value is always 1 when labeled series is present)",
        "gauge",
        &[("mode", sync.mode.as_str()), ("state", sync.state.as_str())],
        1.0,
    );

    // ── Consensus / validator set health ────────────────────────────────────
    let active_validators = s
        .validator_set
        .validators
        .iter()
        .filter(|v| common::validator_status_is_active(&v.status))
        .count();
    metric(
        &mut out,
        "creg_active_validators",
        "Validators currently eligible for PBFT consensus (status online/self/active)",
        "gauge",
        active_validators as f64,
    );
    metric(
        &mut out,
        "creg_validator_set_total",
        "Total validators in the active set (any status)",
        "gauge",
        s.validator_set.validators.len() as f64,
    );
    metric(
        &mut out,
        "creg_total_stake",
        "Total stake in the chain-authoritative validator set (native CREG units)",
        "gauge",
        s.validator_set
            .validators
            .iter()
            .map(|validator| validator.stake)
            .sum::<u64>() as f64,
    );

    metric(
        &mut out,
        "creg_reorg_events_total",
        "L2 chain reorganizations recorded since start (retained window)",
        "gauge",
        s.reorgs.len() as f64,
    );

    metric(
        &mut out,
        "creg_gossip_votes_rejected_total",
        "Gossip vote messages rejected before mesh propagation",
        "counter",
        s.p2p_status.gossip_votes_rejected_total as f64,
    );
    metric(
        &mut out,
        "creg_gossip_pbft_rejected_total",
        "PBFT Prepare/Commit gossip messages rejected at validation boundary",
        "counter",
        s.p2p_status.gossip_pbft_rejected_total as f64,
    );

    // ── PBFT block consensus ─────────────────────────────────────────────────
    let pbft_rounds = s.pbft_engine.observability_snapshot();
    metric(
        &mut out,
        "creg_pbft_active_rounds",
        "Number of PBFT block rounds currently tracked",
        "gauge",
        pbft_rounds.len() as f64,
    );
    metric(
        &mut out,
        "creg_pbft_max_round_age_seconds",
        "Maximum phase age across non-terminal PBFT rounds",
        "gauge",
        s.pbft_engine.max_non_terminal_phase_age_seconds(),
    );
    for round in pbft_rounds {
        let hash_label = if round.block_hash.len() > 12 {
            &round.block_hash[..12]
        } else {
            round.block_hash.as_str()
        };
        labeled_metric(
            &mut out,
            "creg_pbft_round_phase",
            "PBFT block round phase (1=pre_prepare 2=prepare 3=commit 4=finalised 5=failed)",
            "gauge",
            &[("block_hash", hash_label), ("phase", round.phase.as_str())],
            round.phase_code as f64,
        );
        labeled_metric(
            &mut out,
            "creg_pbft_round_age_seconds",
            "Seconds since the PBFT round entered its current phase",
            "gauge",
            &[("block_hash", hash_label)],
            round.phase_age_seconds,
        );
    }

    metric(
        &mut out,
        "creg_sync_lag_blocks",
        "Blocks behind the highest known peer tip",
        "gauge",
        s.sync_lag_blocks as f64,
    );

    metric(
        &mut out,
        "creg_forced_inclusion_pending",
        "Finalized transactions awaiting block inclusion (forced-inclusion tracker)",
        "gauge",
        s.forced_inclusion_tracker.pending_count() as f64,
    );

    // ── L1 checkpoint bridge ────────────────────────────────────────────────
    let bridge = &s.bridge_status;
    metric(
        &mut out,
        "creg_bridge_anchor_count",
        "Number of L2->L1 checkpoint anchors committed (persisted journal length)",
        "gauge",
        bridge.anchor_count as f64,
    );
    metric(
        &mut out,
        "creg_bridge_last_anchor_eth_block",
        "L1 block of the most recent checkpoint anchor (0 if none yet)",
        "gauge",
        bridge.last_finalized_eth_block as f64,
    );
    metric(
        &mut out,
        "creg_bridge_finalized_l1_block",
        "Most recent L1 block tagged finalized as observed by the bridge (0 if unknown)",
        "gauge",
        bridge.finalized_l1_block.unwrap_or(0) as f64,
    );

    // ── Incentives / Rewards monitoring (§9.12, §15) ─────────────────────────
    // Emission counters from pipeline L1 hook (analysis work rewards).
    metric(
        &mut out,
        "creg_reward_emissions_succeeded",
        "Number of successful L1 distributeWorkRewards calls (Verified packages)",
        "counter",
        s.reward_emissions_succeeded as f64,
    );
    metric(
        &mut out,
        "creg_reward_emissions_failed",
        "Number of failed L1 reward emission attempts",
        "counter",
        s.reward_emissions_failed as f64,
    );
    metric(
        &mut out,
        "creg_reward_emissions_skipped",
        "Reward jobs skipped because the authorized durable dispatcher is unavailable",
        "counter",
        s.reward_emissions_skipped as f64,
    );
    if let Some(treasury) = &s.config.treasury_addr {
        labeled_metric(
            &mut out,
            "creg_incentives_treasury",
            "Configured treasury address for reward funding (value=1)",
            "gauge",
            &[("addr", treasury.as_str())],
            1.0,
        );
    }

    // Live treasury balance from L1 (small best-effort query for actual monitoring when eth_rpc + addrs configured)
    // Use cached values refreshed by background task (avoids per-scrape L1 cost)
    metric(
        &mut out,
        "creg_treasury_balance",
        "Current balance of the configured treasury address (in token units, from background L1 cache)",
        "gauge",
        s.treasury_balance as f64,
    );
    metric(
        &mut out,
        "creg_pending_rewards_estimate",
        "Estimated pending rewards across system (from state, via background L1 cache)",
        "gauge",
        s.pending_rewards_estimate as f64,
    );
    metric(
        &mut out,
        "creg_total_rewards_distributed",
        "Total rewards distributed via ValidatorRewards (from background L1 cache)",
        "gauge",
        s.total_rewards_distributed as f64,
    );
    metric(
        &mut out,
        "creg_rewards_pool_balance",
        "Current PinningRewards pool balance (from background L1 cache)",
        "gauge",
        s.rewards_pool_balance as f64,
    );
    metric(
        &mut out,
        "creg_last_incentives_refresh",
        "Unix timestamp of last background incentives refresh (0 if never)",
        "gauge",
        s.last_incentives_refresh.unwrap_or(0) as f64,
    );

    // ── MAL-001 sandbox posture (validators) ─────────────────────────────────
    metric(
        &mut out,
        "creg_sandbox_dev_bypass",
        "1 when CREG_DEV_SANDBOX=true (behavioural analysis skipped); must be 0 on public validators",
        "gauge",
        if sandbox.dev_bypass { 1.0 } else { 0.0 },
    );
    metric(
        &mut out,
        "creg_sandbox_isolated",
        "1 when the active sandbox engine runs packages with real isolation",
        "gauge",
        if sandbox.isolated { 1.0 } else { 0.0 },
    );
    metric(
        &mut out,
        "creg_sandbox_self_test_ok",
        "1 when the startup benign/canary sandbox self-test passed",
        "gauge",
        if sandbox.isolated && sandbox.self_test_error.is_none() {
            1.0
        } else {
            0.0
        },
    );
    labeled_metric(
        &mut out,
        "creg_sandbox_info",
        "Sandbox engine selected for behavioural analysis (value is always 1)",
        "gauge",
        &[
            ("engine", sandbox.engine.as_str()),
            ("degraded", if sandbox.degraded { "true" } else { "false" }),
        ],
        1.0,
    );
    for (ecosystem, state) in &readiness.ecosystems {
        labeled_metric(
            &mut out,
            "creg_sandbox_ecosystem_ready",
            "1 when the pinned rootfs for an ecosystem is present (state label is the reason otherwise)",
            "gauge",
            &[("ecosystem", ecosystem.as_str()), ("state", state.as_str())],
            if state == "ready" { 1.0 } else { 0.0 },
        );
    }
    for (engine, ecosystem, outcome, count) in validator::sandbox::sandbox_run_counts() {
        labeled_metric(
            &mut out,
            "creg_sandbox_runs_total",
            "Sandbox executions by selected engine, ecosystem and outcome",
            "counter",
            &[
                ("engine", engine.as_str()),
                ("ecosystem", ecosystem.as_str()),
                ("outcome", outcome.as_str()),
            ],
            count as f64,
        );
    }

    // Deterministic analysis assets are identified by their actual content
    // digests. Phase C startup rejects an incomplete profile; these metrics
    // let operators compare the four validator hosts before package votes.
    let scanner = ml_validator::scanner_profile::current();
    metric(
        &mut out,
        "creg_scanner_profile_ready",
        "1 when the local scanner profile satisfies its compiled release requirements",
        "gauge",
        if scanner.ready { 1.0 } else { 0.0 },
    );
    metric(
        &mut out,
        "creg_scanner_yara_ready",
        "1 when all files in the YARA rule bundle compile successfully",
        "gauge",
        if scanner.yara_available { 1.0 } else { 0.0 },
    );
    metric(
        &mut out,
        "creg_scanner_threat_intel_ready",
        "1 when the provenance-bearing SHA-256 threat snapshot is valid",
        "gauge",
        if scanner.threat_intel_available {
            1.0
        } else {
            0.0
        },
    );
    metric(
        &mut out,
        "creg_scanner_osv_ready",
        "1 when the configured pinned OSV snapshot is valid",
        "gauge",
        if scanner.osv_available { 1.0 } else { 0.0 },
    );
    metric(
        &mut out,
        "creg_scanner_yara_rule_files",
        "Number of YARA rule files bound into the local scanner profile",
        "gauge",
        scanner.yara_files as f64,
    );
    metric(
        &mut out,
        "creg_scanner_threat_intel_entries",
        "Number of SHA-256 entries in the configured threat-intelligence snapshot",
        "gauge",
        scanner.threat_intel_entries as f64,
    );
    metric(
        &mut out,
        "creg_scanner_osv_lookups",
        "Number of package versions successfully queried in the pinned OSV snapshot",
        "gauge",
        scanner.osv_lookups as f64,
    );
    metric(
        &mut out,
        "creg_scanner_osv_records",
        "Number of vulnerability records in the configured OSV snapshot",
        "gauge",
        scanner.osv_records as f64,
    );
    labeled_metric(
        &mut out,
        "creg_scanner_profile_info",
        "Content identity of the local deterministic scanner inputs (value is always 1)",
        "gauge",
        &[
            ("profile_digest", scanner.digest.as_str()),
            ("scanner_version", scanner.scanner_version.as_str()),
        ],
        1.0,
    );

    // Native JSON-RPC (POST /rpc): calls, latency and refusals.
    crate::json_rpc::render_metrics(&mut out);

    out
}

/// Seconds between the tip block's header timestamp and `now`, clamped at zero
/// so a proposer clock slightly ahead of ours never reports a negative age.
pub(crate) fn tip_age_seconds(
    tip_timestamp: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> i64 {
    now.signed_duration_since(tip_timestamp)
        .num_seconds()
        .max(0)
}

/// Numeric encoding for alert rules (e.g. `== 4` for synced).
pub fn validator_set_sync_state_code(state: &str) -> i32 {
    match state {
        "disabled" => 0,
        "syncing" => 1,
        "reorg-replaying" => 2,
        "degraded" => 3,
        "synced" => 4,
        _ => -1,
    }
}

fn metric(buf: &mut String, name: &str, help: &str, kind: &str, value: f64) {
    buf.push_str(&format!("# HELP {} {}\n", name, help));
    buf.push_str(&format!("# TYPE {} {}\n", name, kind));
    buf.push_str(&format!("{} {}\n\n", name, value));
}

fn labeled_metric(
    buf: &mut String,
    name: &str,
    help: &str,
    kind: &str,
    labels: &[(&str, &str)],
    value: f64,
) {
    buf.push_str(&format!("# HELP {} {}\n", name, help));
    buf.push_str(&format!("# TYPE {} {}\n", name, kind));
    let label_str = labels
        .iter()
        .map(|(k, v)| format!("{}=\"{}\"", k, escape_label(v)))
        .collect::<Vec<_>>()
        .join(",");
    buf.push_str(&format!("{}{{{}}} {}\n\n", name, label_str, value));
}

fn escape_label(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_set_sync_state_codes() {
        assert_eq!(validator_set_sync_state_code("synced"), 4);
        assert_eq!(validator_set_sync_state_code("syncing"), 1);
        assert_eq!(validator_set_sync_state_code("unknown"), -1);
    }

    #[test]
    fn escape_label_quotes() {
        assert_eq!(escape_label(r#"a"b"#), r#"a\"b"#);
    }

    fn utc(text: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(text)
            .expect("valid RFC 3339 timestamp")
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn tip_age_counts_seconds_since_the_tip_block() {
        let tip = utc("2026-09-29T00:00:00Z");
        let now = utc("2026-09-30T00:00:30Z");
        assert_eq!(tip_age_seconds(tip, now), 86_430);
    }

    #[test]
    fn tip_age_is_never_negative_under_clock_skew() {
        let now = utc("2026-09-30T00:00:00Z");
        let tip = now + chrono::Duration::seconds(5);
        assert_eq!(tip_age_seconds(tip, now), 0);
    }
}

#[cfg(test)]
mod alert_metric_drift {
    /// Every `creg_*` metric named in an alert `expr:` must be registered in
    /// `metrics.rs`. Renaming a metric on either side fails this test.
    #[test]
    fn every_metric_named_in_the_alerts_is_registered_here() {
        let alerts = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testnet/monitoring/creg-alerts.yml"
        ));
        let metrics_source = include_str!("metrics.rs");

        let mut referenced: Vec<String> = Vec::new();
        let mut in_expr = false;
        let mut expr_indent = 0usize;
        for line in alerts.lines() {
            let indent = line.len() - line.trim_start().len();
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix("expr:") {
                in_expr = true;
                expr_indent = indent;
                collect_tokens(rest, &mut referenced);
                continue;
            }
            if in_expr {
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if indent <= expr_indent {
                    in_expr = false;
                    continue;
                }
                collect_tokens(trimmed, &mut referenced);
            }
        }

        referenced.sort();
        referenced.dedup();
        assert!(
            referenced.len() > 10,
            "the alert scan found too few metrics ({referenced:?}); did the YAML layout change?"
        );
        let missing: Vec<&String> = referenced
            .iter()
            .filter(|token| !metrics_source.contains(&format!("\"{token}\"")))
            .collect();
        assert!(
            missing.is_empty(),
            "alerts reference metrics that metrics.rs does not register: {missing:?}"
        );
    }

    fn collect_tokens(text: &str, out: &mut Vec<String>) {
        for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if let Some(name) = token.strip_prefix("creg_") {
                if !name.is_empty() {
                    out.push(token.to_string());
                }
            }
        }
    }
}
