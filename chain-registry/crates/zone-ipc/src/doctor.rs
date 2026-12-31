//! Shared four-zone doctor probes (`creg validator doctor` and the console
//! Zones view, WP-6.4 / audit finding C-12).
//!
//! The four `ZoneId::Operator` capability probes run concurrently with a
//! bounded fan-out and one shared deadline. Results are always emitted in
//! [`VALIDATOR_ZONES_ORDER`], whichever probe answers first, and every failure
//! is attributed to the zone that produced it. The report schema is identical
//! to the one the CLI shipped before the probe lived here.

use crate::{
    OperatorIpcKeyBundleV1, ZoneCapabilitiesV1, ZoneCapabilityReportV1, ZoneId, ZoneRequest,
    ZoneResponse,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Fixed reporting order for the four zones.
pub const VALIDATOR_ZONES_ORDER: [ZoneId; 4] = [
    ZoneId::Gateway,
    ZoneId::Consensus,
    ZoneId::Sandbox,
    ZoneId::AgentRunner,
];

/// Per-zone IPC timeout. A zone that does not answer within this window is
/// reported as unreachable without holding up the others.
pub const DEFAULT_ZONE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// One deadline for the whole doctor run, so a hanging zone can never stretch
/// the operator's wait to four times the per-zone timeout.
pub const DEFAULT_DOCTOR_DEADLINE: Duration = Duration::from_secs(6);

/// Maximum number of probes in flight at once. It equals the four zones, so
/// the fan-out is bounded by construction (never one task per caller).
pub const MAX_DOCTOR_CONCURRENCY: usize = VALIDATOR_ZONES_ORDER.len();

const DOCTOR_IPC_REQUEST_ID: u64 = 1;

/// One zone's capability probe, serialized with the exact field names the CLI
/// JSON report has always used.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidatorZoneProbeV1 {
    pub zone: ZoneId,
    pub endpoint: String,
    pub reachable: bool,
    pub healthy: bool,
    pub status: Option<String>,
    pub capabilities: Option<ZoneCapabilityReportV1>,
    pub error: Option<String>,
}

impl ValidatorZoneProbeV1 {
    fn unavailable(zone: ZoneId, endpoint: String, error: String) -> Self {
        Self {
            zone,
            endpoint,
            reachable: false,
            healthy: false,
            status: None,
            capabilities: None,
            error: Some(error),
        }
    }
}

/// Zones in fixed order plus the errors and warnings derived from them.
#[derive(Debug, Clone, PartialEq)]
pub struct ZoneDoctorProbesV1 {
    pub zones: Vec<ValidatorZoneProbeV1>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ZoneDoctorProbesV1 {
    /// Every zone is reachable and healthy, and no probe reported an error.
    pub fn all_healthy(&self) -> bool {
        !self.zones.is_empty()
            && self
                .zones
                .iter()
                .all(|probe| probe.reachable && probe.healthy)
            && self.errors.is_empty()
    }
}

/// Probes for a key bundle that could not be loaded: the same message on every
/// zone, one error line, fixed order. Used so the CLI keeps its historical
/// missing-bundle report exactly.
pub fn unavailable_zone_probes(error: impl Into<String>) -> ZoneDoctorProbesV1 {
    let error = error.into();
    let zones = VALIDATOR_ZONES_ORDER
        .iter()
        .map(|&zone| ValidatorZoneProbeV1::unavailable(zone, String::new(), error.clone()))
        .collect();
    ZoneDoctorProbesV1 {
        zones,
        errors: vec![error],
        warnings: Vec::new(),
    }
}

fn zone_capabilities_match_target(zone: ZoneId, caps: &ZoneCapabilitiesV1) -> bool {
    matches!(
        (zone, caps),
        (ZoneId::Gateway, ZoneCapabilitiesV1::Gateway { .. })
            | (ZoneId::Consensus, ZoneCapabilitiesV1::Consensus { .. })
            | (ZoneId::Sandbox, ZoneCapabilitiesV1::Sandbox { .. })
            | (ZoneId::AgentRunner, ZoneCapabilitiesV1::AgentRunner { .. })
    )
}

fn format_timeout(timeout: Duration) -> String {
    if timeout.as_millis() >= 1_000 && timeout.subsec_millis() == 0 {
        format!("{}s", timeout.as_secs())
    } else if timeout.as_millis() >= 1_000 {
        format!("{:.1}s", timeout.as_secs_f64())
    } else {
        format!("{}ms", timeout.as_millis())
    }
}

fn endpoint_for(bundle: &OperatorIpcKeyBundleV1, zone: ZoneId) -> String {
    bundle
        .endpoint_and_key(zone)
        .map(|entry| entry.endpoint.clone())
        .unwrap_or_default()
}

/// Probe one zone over the read-only `ZoneId::Operator` link. Never fails:
/// every error is returned inside the probe so the doctor can report the other
/// three zones.
pub async fn probe_single_zone(
    bundle: &OperatorIpcKeyBundleV1,
    zone: ZoneId,
) -> ValidatorZoneProbeV1 {
    probe_zone_with_timeout(bundle, zone, DEFAULT_ZONE_PROBE_TIMEOUT).await
}

/// Probe one zone with an explicit per-zone timeout.
pub async fn probe_zone_with_timeout(
    bundle: &OperatorIpcKeyBundleV1,
    zone: ZoneId,
    timeout: Duration,
) -> ValidatorZoneProbeV1 {
    let endpoint = endpoint_for(bundle, zone);

    let client = match bundle.client_for(zone) {
        Ok(client) => client,
        Err(err) => {
            return ValidatorZoneProbeV1::unavailable(zone, endpoint, format!("{err:#}"));
        }
    };

    let call = client.call(DOCTOR_IPC_REQUEST_ID, &ZoneRequest::Capabilities {});
    let response = match tokio::time::timeout(timeout, call).await {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => {
            return ValidatorZoneProbeV1::unavailable(zone, endpoint, format!("{err:#}"));
        }
        Err(_) => {
            return ValidatorZoneProbeV1::unavailable(
                zone,
                endpoint,
                format!("IPC request timed out after {}", format_timeout(timeout)),
            );
        }
    };

    match response {
        ZoneResponse::Capabilities { report_json } => {
            match serde_json::from_str::<ZoneCapabilityReportV1>(&report_json) {
                Ok(report) => {
                    if report.zone != zone {
                        return ValidatorZoneProbeV1 {
                            zone,
                            endpoint,
                            reachable: true,
                            healthy: false,
                            status: Some(report.status.clone()),
                            capabilities: Some(report.clone()),
                            error: Some(format!(
                                "capability zone mismatch: expected {}, got {}",
                                zone, report.zone
                            )),
                        };
                    }
                    if !zone_capabilities_match_target(zone, &report.capabilities) {
                        return ValidatorZoneProbeV1 {
                            zone,
                            endpoint,
                            reachable: true,
                            healthy: false,
                            status: Some(report.status.clone()),
                            capabilities: Some(report.clone()),
                            error: Some(format!(
                                "capability payload kind does not match zone {}",
                                zone
                            )),
                        };
                    }
                    let normalized = report.status.trim().to_ascii_lowercase();
                    let healthy = matches!(normalized.as_str(), "ok" | "healthy" | "ready");
                    let error = if healthy {
                        None
                    } else {
                        Some(format!(
                            "zone {} reported non-healthy status '{}'",
                            zone, report.status
                        ))
                    };
                    ValidatorZoneProbeV1 {
                        zone,
                        endpoint,
                        reachable: true,
                        healthy,
                        status: Some(report.status.clone()),
                        capabilities: Some(report),
                        error,
                    }
                }
                Err(err) => ValidatorZoneProbeV1 {
                    zone,
                    endpoint,
                    reachable: true,
                    healthy: false,
                    status: None,
                    capabilities: None,
                    error: Some(format!("decode ZoneCapabilityReportV1 failed: {err}")),
                },
            }
        }
        ZoneResponse::Error { code, message } => ValidatorZoneProbeV1 {
            zone,
            endpoint,
            reachable: true,
            healthy: false,
            status: Some("error".to_string()),
            capabilities: None,
            error: Some(format!("zone error {code}: {message}")),
        },
        other => ValidatorZoneProbeV1 {
            zone,
            endpoint,
            reachable: true,
            healthy: false,
            status: None,
            capabilities: None,
            error: Some(format!("unexpected ZoneResponse variant: {other:?}")),
        },
    }
}

fn warnings_for(probe: &ValidatorZoneProbeV1) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(ZoneCapabilityReportV1 {
        capabilities:
            ZoneCapabilitiesV1::AgentRunner {
                diversity_warning: Some(warning),
                ..
            },
        ..
    }) = &probe.capabilities
    {
        warnings.push(warning.clone());
    }
    if let Some(ZoneCapabilityReportV1 {
        capabilities:
            ZoneCapabilitiesV1::Sandbox {
                fallback_active: true,
                selected_engine,
                ..
            },
        ..
    }) = &probe.capabilities
    {
        warnings.push(format!(
            "sandbox zone is running fallback engine '{selected_engine}'"
        ));
    }
    warnings
}

/// Probe all four zones concurrently under one deadline.
///
/// At most [`MAX_DOCTOR_CONCURRENCY`] probes run at once. A zone that answers
/// before the deadline keeps its result even when another zone hangs; zones
/// still unanswered at the deadline are reported as unreachable with that
/// deadline in their `error`. The returned `zones`, `errors` and `warnings`
/// are computed in [`VALIDATOR_ZONES_ORDER`], so the output is stable
/// regardless of completion order.
pub async fn probe_all_zones(
    bundle: &OperatorIpcKeyBundleV1,
    deadline: Duration,
) -> ZoneDoctorProbesV1 {
    let results: Arc<Mutex<BTreeMap<ZoneId, ValidatorZoneProbeV1>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    let mut handles = Vec::with_capacity(MAX_DOCTOR_CONCURRENCY);
    for &zone in VALIDATOR_ZONES_ORDER.iter().take(MAX_DOCTOR_CONCURRENCY) {
        let bundle = bundle.clone();
        let results = Arc::clone(&results);
        handles.push(tokio::spawn(async move {
            let probe = probe_single_zone(&bundle, zone).await;
            if let Ok(mut map) = results.lock() {
                map.insert(zone, probe);
            }
        }));
    }

    let completed = tokio::time::timeout(deadline, async {
        for handle in &mut handles {
            let _ = handle.await;
        }
    })
    .await
    .is_ok();

    for handle in &handles {
        handle.abort();
    }

    let collected = results.lock().map(|map| map.clone()).unwrap_or_default();

    let mut zones = Vec::with_capacity(VALIDATOR_ZONES_ORDER.len());
    for &zone in &VALIDATOR_ZONES_ORDER {
        if let Some(probe) = collected.get(&zone) {
            zones.push(probe.clone());
            continue;
        }
        let message = if completed {
            "zone probe finished without a result".to_string()
        } else {
            format!(
                "doctor deadline exceeded after {}; the zone did not answer",
                format_timeout(deadline)
            )
        };
        zones.push(ValidatorZoneProbeV1::unavailable(
            zone,
            endpoint_for(bundle, zone),
            message,
        ));
    }

    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    for probe in &zones {
        if let Some(err) = &probe.error {
            errors.push(format!("zone {}: {err}", probe.zone));
        }
        warnings.extend(warnings_for(probe));
    }

    ZoneDoctorProbesV1 {
        zones,
        errors,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OperatorZoneEndpointKeyV1, ZoneEndpoint, ZoneIpcServer, ZoneIpcToken};
    use std::net::TcpListener;
    use std::sync::Arc;
    use tokio::sync::Barrier;

    fn unused_loopback_endpoint() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        format!("tcp://{addr}")
    }

    fn make_mock_capabilities(zone: ZoneId) -> ZoneCapabilitiesV1 {
        match zone {
            ZoneId::Gateway => ZoneCapabilitiesV1::Gateway {
                public_listen: "0.0.0.0:8080".to_string(),
                admin_listen: "127.0.0.1:18080".to_string(),
                ipc_listen: "127.0.0.1:19001".to_string(),
                rate_limit_max: 120,
                rate_limit_window_secs: 60,
                admin_token_configured: false,
                consensus_ipc_reachable: true,
            },
            ZoneId::Consensus => ZoneCapabilitiesV1::Consensus {
                node_id: "validator-01".to_string(),
                chain_id: "creg-testnet-1".to_string(),
                tip_height: 42,
                hybrid_active: false,
                signing_backend: "env".to_string(),
                active_validators: 7,
            },
            ZoneId::Sandbox => ZoneCapabilitiesV1::Sandbox {
                selected_engine: "nsjail".to_string(),
                available_engines: vec!["nsjail".to_string(), "wasmtime".to_string()],
                fallback_active: false,
                rootfs_configured: true,
                max_timeout_secs: 30,
                self_test_error: None,
            },
            ZoneId::AgentRunner => ZoneCapabilitiesV1::AgentRunner {
                ai_mode: "hybrid_escalate".to_string(),
                configured_providers: vec!["fast".to_string(), "deep".to_string()],
                distinct_model_families: 2,
                diversity_warning: None,
                daily_budget_usd: 25.0,
                spent_today_usd: 1.5,
                ipfs_configured: true,
                sandbox_ipc_configured: true,
                config_sha256: None,
                config_path: None,
            },
            ZoneId::Operator => unreachable!("operator is not a target zone"),
        }
    }

    async fn spawn_mock_zone(
        zone: ZoneId,
        master: &ZoneIpcToken,
        barrier: Option<Arc<Barrier>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let server = ZoneIpcServer::bind(
            zone,
            ZoneEndpoint::Tcp("127.0.0.1:0".parse().unwrap()),
            master.clone(),
        )
        .await
        .unwrap();
        let endpoint = match server.local_endpoint().unwrap() {
            ZoneEndpoint::Tcp(addr) => format!("tcp://{addr}"),
            #[cfg(unix)]
            ZoneEndpoint::Unix(path) => format!("unix://{}", path.display()),
        };
        let handle = tokio::spawn(async move {
            let _ = server
                .serve(move |_sender, req| {
                    let barrier = barrier.clone();
                    Box::pin(async move {
                        match req {
                            ZoneRequest::Capabilities {} => {
                                if let Some(barrier) = barrier {
                                    // All four probes must be in flight at once,
                                    // otherwise the barrier never releases and the
                                    // serial case times out.
                                    if tokio::time::timeout(Duration::from_secs(2), barrier.wait())
                                        .await
                                        .is_err()
                                    {
                                        return ZoneResponse::Error {
                                            code: 503,
                                            message: "probes were not concurrent".to_string(),
                                        };
                                    }
                                }
                                let report = ZoneCapabilityReportV1 {
                                    schema_version: 1,
                                    zone,
                                    status: "ok".to_string(),
                                    capabilities: make_mock_capabilities(zone),
                                };
                                ZoneResponse::Capabilities {
                                    report_json: serde_json::to_string(&report).unwrap(),
                                }
                            }
                            other => ZoneResponse::Error {
                                code: 400,
                                message: format!("unexpected op: {other:?}"),
                            },
                        }
                    })
                })
                .await;
        });
        (endpoint, handle)
    }

    fn bundle_with_endpoints(
        master: &ZoneIpcToken,
        endpoints: [String; 4],
    ) -> OperatorIpcKeyBundleV1 {
        let mut endpoints = endpoints.into_iter();
        OperatorIpcKeyBundleV1 {
            schema_version: 1,
            gateway: OperatorZoneEndpointKeyV1 {
                endpoint: endpoints.next().unwrap(),
                link_key_hex: master
                    .derive_link_key(ZoneId::Operator, ZoneId::Gateway)
                    .to_hex(),
            },
            consensus: OperatorZoneEndpointKeyV1 {
                endpoint: endpoints.next().unwrap(),
                link_key_hex: master
                    .derive_link_key(ZoneId::Operator, ZoneId::Consensus)
                    .to_hex(),
            },
            sandbox: OperatorZoneEndpointKeyV1 {
                endpoint: endpoints.next().unwrap(),
                link_key_hex: master
                    .derive_link_key(ZoneId::Operator, ZoneId::Sandbox)
                    .to_hex(),
            },
            agent_runner: OperatorZoneEndpointKeyV1 {
                endpoint: endpoints.next().unwrap(),
                link_key_hex: master
                    .derive_link_key(ZoneId::Operator, ZoneId::AgentRunner)
                    .to_hex(),
            },
        }
    }

    /// Accepts connections and never answers, for timeout tests.
    async fn spawn_hanging_endpoint() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        (format!("tcp://{addr}"), handle)
    }

    #[tokio::test]
    async fn four_probes_run_concurrently_and_report_in_fixed_order() {
        let master = ZoneIpcToken::generate();
        let barrier = Arc::new(Barrier::new(4));
        let (gw_ep, gw_h) =
            spawn_mock_zone(ZoneId::Gateway, &master, Some(Arc::clone(&barrier))).await;
        let (co_ep, co_h) =
            spawn_mock_zone(ZoneId::Consensus, &master, Some(Arc::clone(&barrier))).await;
        let (sb_ep, sb_h) =
            spawn_mock_zone(ZoneId::Sandbox, &master, Some(Arc::clone(&barrier))).await;
        let (ag_ep, ag_h) =
            spawn_mock_zone(ZoneId::AgentRunner, &master, Some(Arc::clone(&barrier))).await;
        let bundle = bundle_with_endpoints(&master, [gw_ep, co_ep, sb_ep, ag_ep]);

        let started = std::time::Instant::now();
        let probes = probe_all_zones(&bundle, DEFAULT_DOCTOR_DEADLINE).await;
        let elapsed = started.elapsed();

        assert!(probes.all_healthy(), "{:?}", probes.errors);
        assert!(
            elapsed < Duration::from_secs(2),
            "serial probes: {elapsed:?}"
        );
        assert_eq!(
            probes.zones.iter().map(|p| p.zone).collect::<Vec<_>>(),
            VALIDATOR_ZONES_ORDER.to_vec()
        );

        gw_h.abort();
        co_h.abort();
        sb_h.abort();
        ag_h.abort();
    }

    #[tokio::test]
    async fn per_zone_timeout_is_attributed_and_other_zones_survive() {
        let master = ZoneIpcToken::generate();
        let (gw_ep, gw_h) = spawn_mock_zone(ZoneId::Gateway, &master, None).await;
        let (co_ep, co_h) = spawn_mock_zone(ZoneId::Consensus, &master, None).await;
        let (hang_ep, hang_h) = spawn_hanging_endpoint().await;
        let (ag_ep, ag_h) = spawn_mock_zone(ZoneId::AgentRunner, &master, None).await;
        let bundle = bundle_with_endpoints(&master, [gw_ep, co_ep, hang_ep, ag_ep]);

        let probes = probe_all_zones(&bundle, Duration::from_secs(6)).await;

        assert_eq!(probes.zones.len(), 4);
        assert!(probes.zones[0].healthy);
        assert!(probes.zones[1].healthy);
        assert!(!probes.zones[2].reachable);
        let sandbox_error = probes.zones[2].error.as_deref().unwrap();
        assert!(
            sandbox_error.contains("timed out after") && sandbox_error.contains("s"),
            "{sandbox_error}"
        );
        assert!(probes.zones[3].healthy);
        assert!(probes
            .errors
            .iter()
            .any(|e| e.starts_with("zone sandbox: ")));

        gw_h.abort();
        co_h.abort();
        hang_h.abort();
        ag_h.abort();
    }

    #[tokio::test]
    async fn global_deadline_keeps_fast_results_and_names_hung_zones() {
        let master = ZoneIpcToken::generate();
        let (gw_ep, gw_h) = spawn_mock_zone(ZoneId::Gateway, &master, None).await;
        let (co_ep, co_h) = spawn_mock_zone(ZoneId::Consensus, &master, None).await;
        let (sb_ep, sb_h) = spawn_hanging_endpoint().await;
        let (ag_ep, ag_h) = spawn_hanging_endpoint().await;
        let bundle = bundle_with_endpoints(&master, [gw_ep, co_ep, sb_ep, ag_ep]);

        let probes = probe_all_zones(&bundle, Duration::from_millis(500)).await;

        assert_eq!(
            probes.zones.iter().map(|p| p.zone).collect::<Vec<_>>(),
            VALIDATOR_ZONES_ORDER.to_vec()
        );
        // Fast zones keep their real results even though the run hit the deadline.
        assert!(probes.zones[0].healthy, "{:?}", probes.zones[0]);
        assert!(probes.zones[1].healthy, "{:?}", probes.zones[1]);
        for probe in &probes.zones[2..] {
            assert!(!probe.reachable);
            let error = probe.error.as_deref().unwrap();
            assert!(error.contains("deadline exceeded"), "{error}");
        }
        assert!(probes
            .errors
            .iter()
            .any(|e| e.starts_with("zone sandbox: ") && e.contains("deadline")));

        gw_h.abort();
        co_h.abort();
        sb_h.abort();
        ag_h.abort();
    }

    #[test]
    fn missing_bundle_report_keeps_the_cli_schema_and_order() {
        let probes = unavailable_zone_probes("load operator IPC key bundle failed");
        assert_eq!(probes.zones.len(), 4);
        assert_eq!(
            probes.zones.iter().map(|p| p.zone).collect::<Vec<_>>(),
            VALIDATOR_ZONES_ORDER.to_vec()
        );
        assert!(probes
            .zones
            .iter()
            .all(|p| !p.reachable && !p.healthy && p.status.is_none() && p.capabilities.is_none()));
        assert_eq!(probes.errors, vec!["load operator IPC key bundle failed"]);

        let zone = serde_json::to_value(&probes.zones[0]).unwrap();
        let mut keys: Vec<&str> = zone
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "capabilities",
                "endpoint",
                "error",
                "healthy",
                "reachable",
                "status",
                "zone",
            ]
        );
        assert_eq!(zone["zone"], "gateway");
    }

    #[tokio::test]
    async fn a_key_bundle_route_error_is_attributed_to_its_zone() {
        let master = ZoneIpcToken::generate();
        let (gw_ep, gw_h) = spawn_mock_zone(ZoneId::Gateway, &master, None).await;
        let bundle = bundle_with_endpoints(
            &master,
            [
                gw_ep,
                "not-a-zone-endpoint".to_string(),
                unused_loopback_endpoint(),
                unused_loopback_endpoint(),
            ],
        );

        let probes = probe_all_zones(&bundle, Duration::from_secs(2)).await;
        assert!(probes.zones[0].healthy);
        let consensus = &probes.zones[1];
        assert!(!consensus.reachable);
        assert!(
            consensus
                .error
                .as_deref()
                .unwrap()
                .contains("invalid ZoneEndpoint"),
            "{:?}",
            consensus.error
        );
        assert!(probes
            .errors
            .iter()
            .any(|e| e.starts_with("zone consensus: ")));

        gw_h.abort();
    }
}
