// crates/node/src/api.rs
// Axum REST API — all HTTP endpoints for the chain registry node.

use alloy::primitives::{keccak256, Address};
use axum::{
    body::Body,
    extract::{Extension, Path, Query, State},
    http::{header, HeaderName, HeaderValue, Method, Request, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use common::{
    sign_tree_head, validator_identity_registration_message, PackageStatus, PublishRequest,
    Transaction, ValidatorIdentity, ValidatorVote,
};
use futures::{future::join_all, StreamExt};
use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey as K256VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration as StdDuration,
};
use tokio::sync::Semaphore;
use tower_http::{
    cors::{Any, CorsLayer},
    limit::RequestBodyLimitLayer,
    trace::TraceLayer,
};

use crate::authority_adapter::{
    ArtifactDigestAlgorithm, AuthorityAdapterConfig, AuthorityAdapterError,
    AuthorityAdapterRequestV2, AuthorityChallengeV1, DEFAULT_MAX_ARTIFACT_BYTES,
    DEFAULT_MAX_EVIDENCE_BYTES, DEFAULT_MAX_RESULT_BYTES, HARD_MAX_ARTIFACT_BYTES,
    HARD_MAX_EVIDENCE_BYTES, HARD_MAX_RESULT_BYTES,
};
use crate::authority_archive::{
    AuthorityArchivePolicy, DEFAULT_ARCHIVE_MAX_BYTES, DEFAULT_ARCHIVE_MAX_ENTRIES,
    DEFAULT_ARCHIVE_MIN_RETENTION_SECS, HARD_MAX_ARCHIVE_BYTES, HARD_MAX_ARCHIVE_ENTRIES,
    HARD_MAX_ARCHIVE_MIN_RETENTION_SECS,
};
use crate::consensus_admission::{accept_peer_attestation, AdmissionAttestation, AttestationStore};
use crate::{
    events::{self, sse_handler, EventBus},
    finalized_tx::FinalizedTxSender,
    normalized_validator_key,
    openapi::ApiDoc,
    rate_limit::{rate_limit_middleware, RateLimiter},
    validator_registration_status_text, SharedState, ValidatorRegistrationStatus,
};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

#[cfg(test)]
pub(crate) use crate::package_admission::verify_publish_sig;

const VALIDATOR_TRANSITION_MAX_BODY_BYTES: usize = 1024 * 1024;
const SMALL_MUTATING_BODY_BYTES: usize = 64 * 1024;
const OPERATOR_MAX_BODY_BYTES: usize = 128 * 1024;
const PUBLIC_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

#[cfg(test)]
#[derive(Clone)]
struct NamespaceLifecycleAdmissionTestHook {
    namespace: String,
    preflight_complete: Arc<std::sync::Barrier>,
    resume: Arc<std::sync::Barrier>,
}

#[cfg(test)]
static NAMESPACE_LIFECYCLE_ADMISSION_TEST_HOOK: OnceLock<
    std::sync::Mutex<Option<NamespaceLifecycleAdmissionTestHook>>,
> = OnceLock::new();

#[cfg(test)]
fn pause_namespace_lifecycle_after_preflight(namespace: &str) {
    let hook = NAMESPACE_LIFECYCLE_ADMISSION_TEST_HOOK
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(hook) = hook.filter(|hook| hook.namespace == namespace) {
        hook.preflight_complete.wait();
        hook.resume.wait();
    }
}

/// Query parameters for GET /v1/packages
#[derive(Deserialize)]
struct ListPackagesParams {
    offset: Option<usize>,
    limit: Option<usize>,
    ecosystem: Option<String>,
    status: Option<String>,
}

// ─── Router ───────────────────────────────────────────────────────────────────

/// ECA-39 (ADR-019 Increment 1): whether `/metrics` and the API docs are
/// mounted without the operator ACL. Fails **closed**: if the state lock is
/// contended while the router is built, the routes stay operator-only instead
/// of being exposed publicly.
fn public_metrics_docs_exposed(state: &SharedState) -> bool {
    match state.try_read() {
        Ok(s) => s.config.expose_public_metrics_docs,
        Err(_) => {
            tracing::warn!(
                "node state locked while building the router; keeping /metrics and /api-docs operator-only"
            );
            false
        }
    }
}

pub fn router(
    state: SharedState,
    event_bus: EventBus,
    limiter: RateLimiter,
    admission_store: Arc<AttestationStore>,
    cors_config: crate::config::CorsConfig,
    tx_sender: FinalizedTxSender,
    p2p_handle: crate::p2p::P2PHandle,
) -> Router {
    let sse_bus = Arc::clone(&event_bus);
    let ws_bus = Arc::clone(&event_bus);
    let expose_public_metrics_docs = public_metrics_docs_exposed(&state);

    let metrics_and_docs: Router<SharedState> = Router::new()
        .route("/metrics", get(prometheus_metrics))
        .merge(SwaggerUi::new("/api-docs").url("/v1/openapi.json", ApiDoc::openapi()));
    let metrics_and_docs = if expose_public_metrics_docs {
        metrics_and_docs
    } else {
        metrics_and_docs.layer(axum::middleware::from_fn(private_api_acl_middleware))
    };

    Router::new()
        .merge(public_routes(Arc::clone(&sse_bus), Arc::clone(&ws_bus)))
        .merge(publisher_routes())
        .merge(validator_routes())
        .merge(operator_routes())
        .merge(internal_routes())
        .merge(legacy_routes(sse_bus, ws_bus))
        .merge(metrics_and_docs)
        .fallback(api_fallback)
        .layer(TraceLayer::new_for_http())
        .layer(RequestBodyLimitLayer::new(PUBLIC_MAX_BODY_BYTES))
        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::extract::Extension(limiter))
        .layer(axum::extract::Extension(admission_store))
        .layer(axum::extract::Extension(event_bus))
        .layer(axum::extract::Extension(tx_sender))
        .layer(axum::extract::Extension(p2p_handle))
        .layer(build_cors_layer(&cors_config))
        .with_state(state)
}

/// Dedicated admin / observability router bound when `CREG_ADMIN_LISTEN` is
/// configured (`VNA-32`). Keeps `/metrics` and OpenAPI docs off public interfaces
/// while preserving `private_api_acl_middleware` on operator & internal routes.
pub fn admin_router(
    state: SharedState,
    event_bus: EventBus,
    limiter: RateLimiter,
    admission_store: Arc<AttestationStore>,
    cors_config: crate::config::CorsConfig,
    tx_sender: FinalizedTxSender,
    p2p_handle: crate::p2p::P2PHandle,
) -> Router {
    Router::new()
        .route("/metrics", get(prometheus_metrics))
        .route("/v1/public/health", get(health))
        .route("/v1/health", get(health))
        .merge(SwaggerUi::new("/api-docs").url("/v1/openapi.json", ApiDoc::openapi()))
        .merge(operator_routes())
        .merge(internal_routes())
        .layer(TraceLayer::new_for_http())
        .layer(RequestBodyLimitLayer::new(OPERATOR_MAX_BODY_BYTES))
        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::extract::Extension(limiter))
        .layer(axum::extract::Extension(admission_store))
        .layer(axum::extract::Extension(event_bus))
        .layer(axum::extract::Extension(tx_sender))
        .layer(axum::extract::Extension(p2p_handle))
        .layer(build_cors_layer(&cors_config))
        .with_state(state)
}

fn public_routes(sse_bus: EventBus, ws_bus: EventBus) -> Router<SharedState> {
    Router::new()
        .route("/v1/public/health", get(health))
        .route("/v1/public/chain/stats", get(chain_stats))
        .route("/v1/public/metrics/history", get(metrics_history))
        .route("/v1/public/packages", get(list_packages))
        .route("/v1/public/packages/:canonical", get(get_package))
        .route("/v1/public/packages/:canonical/proof", get(get_proof))
        .route(
            "/v1/public/transparency/:log_id/head",
            get(get_transparency_head),
        )
        .route(
            "/v1/public/transparency/:log_id/signed-head",
            get(get_transparency_signed_head),
        )
        .route(
            "/v1/public/transparency/:log_id/inclusion/:sequence",
            get(get_transparency_inclusion_proof),
        )
        .route(
            "/v1/public/transparency/:log_id/consistency/:tree_size",
            get(get_transparency_consistency_proof),
        )
        .route(
            "/v1/public/transparency/:log_id/latest-event",
            get(get_transparency_latest_event),
        )
        .route(
            "/v1/public/packages/:canonical/intelligence",
            get(get_package_intelligence),
        )
        .route("/v1/public/blocks", get(list_blocks_paginated))
        .route(
            "/v1/public/validator-set-transitions",
            get(public_validator_set_transitions),
        )
        .route(
            "/v1/public/validator/admission-status",
            get(get_validator_admission_status),
        )
        .route(
            "/v1/public/consensus/hybrid-activation",
            get(crate::hybrid_activation::readiness_handler),
        )
        .route(
            "/v1/public/consensus/publisher-sunset",
            get(crate::hybrid_activation::publisher_sunset_handler),
        )
        .route("/v1/public/blocks/:height", get(get_block_by_height))
        .route("/v1/public/blocks/hash/:hash", get(get_block_by_hash))
        .route("/v1/public/transactions/:canonical", get(get_transaction))
        .route("/v1/public/publishers/:pubkey", get(get_publisher))
        .route("/v1/public/addresses/:address", get(get_address))
        .route(
            "/v1/public/addresses/:address/transactions",
            get(get_address_transactions),
        )
        .route("/v1/public/validators/:address", get(get_validator_profile))
        .route("/v1/public/bridge/status", get(bridge_status))
        .route("/v1/public/bridge/anchors", get(bridge_anchors))
        .route("/v1/public/governance/proposals", get(governance_proposals))
        .route("/v1/public/reorgs", get(reorgs))
        .route(
            "/v1/public/evidence/equivocation",
            get(list_equivocation_evidence),
        )
        .route(
            "/v1/public/evidence/equivocation/:evidence_id",
            get(get_equivocation_evidence),
        )
        .route("/v1/public/richlist", get(richlist))
        .route("/v1/public/search", get(search_handler))
        // ADR-019 v4 read contract (registry-view) and SSE v2.
        .merge(crate::public_v4::routes())
        .route(
            "/v1/public/events",
            get({
                let bus = Arc::clone(&sse_bus);
                move |_: ()| async move { sse_handler(axum::extract::State(bus)).await }
            }),
        )
        .route(
            "/v1/public/ws",
            get(move |ws| {
                let bus = Arc::clone(&ws_bus);
                async move { events::ws_handler(ws, axum::extract::State(bus)).await }
            }),
        )
}

fn publisher_routes() -> Router<SharedState> {
    Router::new()
        .route("/v1/publisher/packages", post(submit_package))
        .route(
            "/v1/publisher/packages/:canonical/revoke",
            post(revoke_package).layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route(
            "/v1/publisher/rotate-key",
            post(rotate_publisher_key).layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route(
            "/v1/publisher/namespaces/lifecycle",
            post(submit_namespace_lifecycle),
        )
        .route(
            "/v1/publisher/namespaces/delegate",
            post(submit_namespace_delegate),
        )
        .route(
            "/v1/publisher/namespaces/transfer",
            post(submit_namespace_transfer),
        )
        .route(
            "/v1/publisher/namespaces/recover",
            post(submit_namespace_recovery),
        )
}

fn validator_routes() -> Router<SharedState> {
    let authority_routes = Router::new()
        .route(
            "/v1/validator/namespace-authority/attest",
            post(attest_namespace_authority),
        )
        .route(
            "/v1/validator/namespace-authority/certificates",
            post(assemble_namespace_authority_certificate),
        )
        .route(
            "/v1/validator/registrations/:evm_address",
            delete(delete_validator_registration),
        )
        .layer(axum::middleware::from_fn(private_api_acl_middleware));

    Router::new()
        .route(
            "/v1/validator/register",
            post(register_validator_identity)
                .layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route(
            "/v1/validator/registrations",
            get(list_validator_registrations),
        )
        .route(
            "/v1/validator/admission-status",
            get(get_validator_admission_status),
        )
        .route(
            "/v1/validator/consensus/vote",
            post(receive_vote).layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route("/v1/validator/consensus/state", get(consensus_state))
        .route("/v1/validator/consensus/pbft", get(consensus_pbft))
        .route(
            "/v1/validator/set-transitions",
            get(list_validator_set_transitions)
                .post(submit_validator_set_transition)
                .layer(RequestBodyLimitLayer::new(
                    VALIDATOR_TRANSITION_MAX_BODY_BYTES,
                )),
        )
        .merge(authority_routes)
}

fn operator_routes() -> Router<SharedState> {
    Router::new()
        .route("/v1/operator/runtime/config", get(runtime_config))
        .route("/v1/operator/nodes", get(get_nodes))
        .route("/v1/operator/p2p/status", get(p2p_status))
        .route("/v1/operator/pending", get(list_pending))
        .route("/v1/operator/metrics/history", get(metrics_history))
        .route("/v1/operator/api-boundaries", get(api_boundaries))
        .route(
            "/v1/operator/packages/:canonical/intelligence/generate",
            post(generate_package_intelligence),
        )
        .route("/v1/operator/governance/proposals", post(governance_submit))
        .route(
            "/v1/operator/governance/proposals/:id/vote",
            post(governance_vote),
        )
        .route(
            "/v1/operator/governance/proposals/:id/execute",
            post(governance_execute),
        )
        .layer(RequestBodyLimitLayer::new(OPERATOR_MAX_BODY_BYTES))
        .layer(axum::middleware::from_fn(private_api_acl_middleware))
}

fn internal_routes() -> Router<SharedState> {
    Router::new()
        .route(
            "/v1/internal/blocks/announce",
            post(receive_block_announcement),
        )
        .route(
            "/v1/internal/consensus/admission-attestation",
            post(receive_admission_attestation),
        )
        .route("/v1/internal/appeals/:id/audit", post(submit_audit))
        .layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES))
        .layer(axum::middleware::from_fn(private_api_acl_middleware))
}

fn legacy_routes(sse_bus: EventBus, ws_bus: EventBus) -> Router<SharedState> {
    legacy_public_routes(sse_bus, ws_bus).merge(legacy_private_routes())
}

fn legacy_public_routes(sse_bus: EventBus, ws_bus: EventBus) -> Router<SharedState> {
    Router::new()
        // Health & chain
        .route("/v1/health", get(health))
        .route("/health", get(health))
        .route(
            "/rpc",
            post(crate::json_rpc::handle)
                .layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route(
            "/jsonrpc",
            post(crate::json_rpc::handle)
                .layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route("/v1/chain/stats", get(chain_stats))
        .route(
            "/v1/validators/register",
            post(register_validator_identity)
                .layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route(
            "/v1/validators/registrations",
            get(list_validator_registrations),
        )
        .route("/v1/bridge/status", get(bridge_status))
        .route("/v1/bridge/anchors", get(bridge_anchors))
        .route("/v1/governance/proposals", get(governance_proposals))
        .route("/v1/reorgs", get(reorgs))
        .route("/v1/richlist", get(richlist))
        // Packages
        .route("/v1/packages/:canonical", get(get_package))
        .route("/v1/packages", get(list_packages).post(submit_package))
        .route(
            "/v1/packages/:canonical/committee",
            get(get_package_committee),
        )
        .route(
            "/v1/packages/:canonical/revoke",
            post(revoke_package).layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route("/v1/packages/:canonical/proof", get(get_proof))
        .route("/v1/transparency/:log_id/head", get(get_transparency_head))
        .route(
            "/v1/transparency/:log_id/signed-head",
            get(get_transparency_signed_head),
        )
        .route(
            "/v1/transparency/:log_id/inclusion/:sequence",
            get(get_transparency_inclusion_proof),
        )
        .route(
            "/v1/transparency/:log_id/consistency/:tree_size",
            get(get_transparency_consistency_proof),
        )
        .route(
            "/v1/transparency/:log_id/latest-event",
            get(get_transparency_latest_event),
        )
        .route(
            "/v1/packages/:canonical/intelligence",
            get(get_package_intelligence),
        )
        // Blocks
        .route("/v1/blocks", get(list_blocks_paginated))
        .route("/v1/blocks/:height", get(get_block_by_height))
        .route("/v1/blocks/hash/:hash", get(get_block_by_hash))
        // Transactions
        .route("/v1/transactions/:canonical", get(get_transaction))
        // Publishers
        .route("/v1/publishers/:pubkey", get(get_publisher))
        // Addresses
        .route("/v1/addresses/:address", get(get_address))
        .route(
            "/v1/addresses/:address/transactions",
            get(get_address_transactions),
        )
        // Validator detail
        .route("/v1/validators/:address", get(get_validator_profile))
        // Consensus
        .route(
            "/v1/consensus/vote",
            post(receive_vote).layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route("/v1/consensus/state", get(consensus_state))
        .route("/v1/consensus/pbft", get(consensus_pbft))
        .route(
            "/v1/publishers/rotate-key",
            post(rotate_publisher_key).layer(RequestBodyLimitLayer::new(SMALL_MUTATING_BODY_BYTES)),
        )
        .route(
            "/v1/publishers/namespaces/lifecycle",
            post(submit_namespace_lifecycle),
        )
        // Search
        .route("/v1/search", get(search_handler))
        // Event streaming - SSE & Websockets
        .route(
            "/v1/events",
            get({
                let bus = Arc::clone(&sse_bus);
                move |_: ()| async move { sse_handler(axum::extract::State(bus)).await }
            }),
        )
        .route(
            "/v1/ws",
            get(move |ws| {
                let bus = Arc::clone(&ws_bus);
                async move { events::ws_handler(ws, axum::extract::State(bus)).await }
            }),
        )
}

fn legacy_private_routes() -> Router<SharedState> {
    Router::new()
        .route("/v1/runtime/config", get(runtime_config))
        .route("/v1/nodes", get(get_nodes))
        .route("/v1/p2p/status", get(p2p_status))
        .route("/v1/metrics/history", get(metrics_history))
        .route("/v1/pending", get(list_pending))
        .route(
            "/v1/validators/registrations/:evm_address",
            delete(delete_validator_registration),
        )
        .route("/v1/blocks/announce", post(receive_block_announcement))
        .route(
            "/v1/consensus/admission-attestation",
            post(receive_admission_attestation),
        )
        .route("/v1/appeals/:id/audit", post(submit_audit))
        .layer(RequestBodyLimitLayer::new(OPERATOR_MAX_BODY_BYTES))
        .layer(axum::middleware::from_fn(private_api_acl_middleware))
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ApiRouteCategory {
    Public,
    Publisher,
    Validator,
    Operator,
    Internal,
    LegacyAlias,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ApiRouteSecurity {
    PublicRateLimited,
    PublisherSignatureStakeAdmission,
    ValidatorIdentityProof,
    ValidatorSignatureSetMembership,
    OperatorApiKeyAcl,
    InternalApiKeyAcl,
    LegacyMixed,
}

#[derive(Debug, Clone, Copy, Serialize)]
struct ApiRouteBoundary {
    path: &'static str,
    category: ApiRouteCategory,
    security: ApiRouteSecurity,
    note: &'static str,
}

const API_ROUTE_BOUNDARIES: &[ApiRouteBoundary] = &[
    ApiRouteBoundary {
        path: "/v1/public/*",
        category: ApiRouteCategory::Public,
        security: ApiRouteSecurity::PublicRateLimited,
        note: "Read-only client, explorer, wallet, and JSON-RPC-compatible query surface.",
    },
    ApiRouteBoundary {
        path: "/v1/publisher/*",
        category: ApiRouteCategory::Publisher,
        security: ApiRouteSecurity::PublisherSignatureStakeAdmission,
        note: "Package submission and publisher key lifecycle surface.",
    },
    ApiRouteBoundary {
        path: "/v1/validator/register",
        category: ApiRouteCategory::Validator,
        security: ApiRouteSecurity::ValidatorIdentityProof,
        note: "Validator identity registration requires EVM and Ed25519 ownership proofs.",
    },
    ApiRouteBoundary {
        path: "/v1/validator/consensus/*",
        category: ApiRouteCategory::Validator,
        security: ApiRouteSecurity::ValidatorSignatureSetMembership,
        note: "Consensus endpoints require validator signatures and active-set membership.",
    },
    ApiRouteBoundary {
        path: "/v1/validator/set-transitions",
        category: ApiRouteCategory::Validator,
        security: ApiRouteSecurity::ValidatorSignatureSetMembership,
        note: "Validator-set transitions require an Ed25519 quorum certificate from the preceding active set; every receiver revalidates height and canonical-tip continuity.",
    },
    ApiRouteBoundary {
        path: "/v1/validator/namespace-authority/*",
        category: ApiRouteCategory::Validator,
        security: ApiRouteSecurity::OperatorApiKeyAcl,
        note: "An operator API key protects the expensive local service; the node must be an active anchor-set validator using a signature-verified policy and hash-pinned verifier, while certificates still require a deterministic prior-set quorum.",
    },
    ApiRouteBoundary {
        path: "/v1/operator/*",
        category: ApiRouteCategory::Operator,
        security: ApiRouteSecurity::OperatorApiKeyAcl,
        note: "Operational status and diagnostics; requires X-Operator-Key or Authorization bearer ACL.",
    },
    ApiRouteBoundary {
        path: "/v1/operator/governance/*",
        category: ApiRouteCategory::Operator,
        security: ApiRouteSecurity::OperatorApiKeyAcl,
        note: "Submit, vote, and execute Governance.sol actions as CREG_GOVERNANCE_KEY. Public GET lists stay unauthenticated; CREG_BRIDGE_KEY cannot sign these writes.",
    },
    ApiRouteBoundary {
        path: "/v1/internal/*",
        category: ApiRouteCategory::Internal,
        security: ApiRouteSecurity::InternalApiKeyAcl,
        note: "Node-to-node or local integration paths; requires X-Operator-Key or Authorization bearer ACL.",
    },
    ApiRouteBoundary {
        path: "/v1/packages, /v1/blocks, /v1/validators, /v1/consensus",
        category: ApiRouteCategory::LegacyAlias,
        security: ApiRouteSecurity::LegacyMixed,
        note: "Backward-compatible aliases retain their existing endpoint-specific security while clients migrate to grouped paths.",
    },
];

fn build_cors_layer(cors_config: &crate::config::CorsConfig) -> CorsLayer {
    let methods: Vec<Method> = cors_config
        .allowed_methods
        .iter()
        .map(|method| Method::from_bytes(method.as_bytes()).expect("validated CORS method"))
        .collect();

    let layer = CorsLayer::new()
        .allow_methods(methods)
        .allow_headers([
            header::ACCEPT,
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ORIGIN,
            HeaderName::from_static("x-operator-key"),
        ])
        .allow_credentials(cors_config.allow_credentials);

    match cors_config.allowed_origins.as_slice() {
        [] => layer,
        [origin] if origin == "*" => layer.allow_origin(Any),
        origins => {
            let values: Vec<HeaderValue> = origins
                .iter()
                .map(|origin| HeaderValue::from_str(origin).expect("validated CORS origin"))
                .collect();
            layer.allow_origin(values)
        }
    }
}

async fn receive_admission_attestation(
    State(state): State<SharedState>,
    axum::extract::Extension(store): axum::extract::Extension<Arc<AttestationStore>>,
    Json(att): Json<AdmissionAttestation>,
) -> Response {
    // Look up chain_id + staking_addr fresh so config changes are picked up.
    let (rpc_url, staking_addr_s) = {
        let s = state.read().await;
        (s.config.eth_rpc_url.clone(), s.config.staking_addr.clone())
    };
    if staking_addr_s.trim().is_empty()
        || staking_addr_s.eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
    {
        return bad_request("admission path disabled: staking address unconfigured");
    }

    let staking_addr = match staking_addr_s.parse::<alloy::primitives::Address>() {
        Ok(a) => a,
        Err(e) => return bad_request(format!("invalid staking address: {e}")),
    };

    match accept_peer_attestation(&store, &rpc_url, staking_addr, att).await {
        Ok(fresh) => Json(serde_json::json!({ "accepted": true, "new": fresh })).into_response(),
        Err(e) => bad_request(format!("rejected: {e}")),
    }
}

fn bad_request(msg: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorResponse { error: msg.into() }),
    )
        .into_response()
}

async fn api_fallback(uri: Uri) -> Response {
    if uri.path().starts_with("/v1/") || uri.path() == "/metrics" || uri.path() == "/health" {
        return not_found(format!("No route for {}", uri.path()));
    }

    crate::explorer::static_handler(uri).await.into_response()
}

// ─── Response helpers ─────────────────────────────────────────────────────────

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

fn not_found(msg: impl Into<String>) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse { error: msg.into() }),
    )
        .into_response()
}

fn server_err(msg: impl Into<String>) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorResponse { error: msg.into() }),
    )
        .into_response()
}

const OPERATOR_API_KEY_ENV: &str = "CREG_OPERATOR_API_KEY";
const OPERATOR_PUBKEY_ENV: &str = "CREG_OPERATOR_PUBKEY";
const OPERATOR_KEY_HEADER: &str = "x-operator-key";

async fn private_api_acl_middleware(req: Request<Body>, next: Next) -> Response {
    let Some(secret) = configured_operator_secret() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: format!(
                    "private API is locked; set {OPERATOR_API_KEY_ENV} before exposing operator or internal routes"
                ),
            }),
        )
            .into_response();
    };

    if private_api_authorized(req.headers(), &secret) {
        return next.run(req).await;
    }

    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(ErrorResponse {
            error: "private API credentials are missing or invalid".to_string(),
        }),
    )
        .into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"chain-registry-private-api\""),
    );
    response
}

fn configured_operator_secret() -> Option<String> {
    std::env::var(OPERATOR_API_KEY_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn private_api_authorized(headers: &axum::http::HeaderMap, secret: &str) -> bool {
    let header_match = headers
        .get(OPERATOR_KEY_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(|value| constant_time_eq(value.trim(), secret))
        .unwrap_or(false);
    let bearer_match = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(|value| constant_time_eq(value.trim(), secret))
        .unwrap_or(false);

    header_match || bearer_match
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    use subtle::ConstantTimeEq;

    // Hashing both inputs prevents secret-length timing side-channels (`VNA-08`).
    let left_digest = common::sha256(left.as_bytes());
    let right_digest = common::sha256(right.as_bytes());
    bool::from(left_digest.ct_eq(&right_digest))
}

/// Build provenance embedded at compile time by `build.rs` (WP-1.4 / AUD-16).
/// Every value is build metadata: no hostnames, paths, environment dumps or
/// secrets. `image_digest` is read at runtime and stays `null` when unset.
fn build_provenance() -> serde_json::Value {
    serde_json::json!({
        "git_revision": env!("CREG_NODE_GIT_REVISION"),
        "features": env!("CREG_NODE_BUILD_FEATURES"),
        "release_version": env!("CREG_NODE_RELEASE_VERSION"),
        "image_digest": std::env::var("CREG_IMAGE_DIGEST")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
    })
}

// ─── Handlers ────────────────────────────────────────────────────────────────

/// `/v1/health` is public; scrub URLs, query strings and long hex runs from the
/// two fields that carry L1 or sandbox error text (WP-3.4 / AUD-13).
fn redact_health_detail(
    mut validator_set_sync: crate::state::ValidatorSetSyncStatus,
    mut sandbox: validator::sandbox::SandboxStatus,
) -> (
    crate::state::ValidatorSetSyncStatus,
    validator::sandbox::SandboxStatus,
) {
    if let Some(error) = validator_set_sync.last_error.as_mut() {
        *error = crate::redact::redact_error_text(error);
    }
    sandbox.note = crate::redact::redact_error_text(&sandbox.note);
    (validator_set_sync, sandbox)
}

async fn health(
    State(state): State<SharedState>,
    health_rx: Option<
        axum::extract::Extension<tokio::sync::watch::Receiver<crate::state::NodeHealthSnapshot>>,
    >,
) -> impl IntoResponse {
    if let Some(axum::extract::Extension(rx)) = health_rx {
        let snap = rx.borrow().clone();
        let (validator_set_sync, sandbox) =
            redact_health_detail(snap.validator_set_sync, snap.sandbox);
        return Json(serde_json::json!({
            "status":  "ok",
            "node_id": snap.node_id,
            "is_validator": snap.is_validator,
            "version": snap.version,
            "build": build_provenance(),
            "validator_set_sync": validator_set_sync,
            "sandbox": sandbox,
            "sync": {
                "lag_blocks": snap.sync_lag_blocks,
                "max_peer_tip": snap.sync_max_peer_tip,
                "healthy": snap.sync_lag_blocks <= 10,
            },
        }));
    }
    // Fallback path for router unit tests without background watcher layer.
    let (node_id, is_validator, peers, validator_set_sync, sync_lag_blocks, sync_max_peer_tip) = {
        let s = state.read().await;
        (
            s.config.node_id.clone(),
            s.config.is_validator,
            s.config.peers.clone(),
            s.validator_set_sync.clone(),
            s.sync_lag_blocks,
            s.sync_max_peer_tip,
        )
    };
    let mut sandbox = validator::sandbox::engine_status().await;
    if !is_validator && sandbox.engine == "none" {
        if let Some(peer_sandbox) = validator::sandbox::fleet_sandbox_from_peers(&peers).await {
            sandbox = peer_sandbox;
        }
    }
    let (validator_set_sync, sandbox) = redact_health_detail(validator_set_sync, sandbox);
    Json(serde_json::json!({
        "status":  "ok",
        "node_id": node_id,
        "is_validator": is_validator,
        "version": env!("CARGO_PKG_VERSION"),
        "build": build_provenance(),
        "validator_set_sync": validator_set_sync,
        "sandbox": sandbox,
        "sync": {
            "lag_blocks": sync_lag_blocks,
            "max_peer_tip": sync_max_peer_tip,
            "healthy": sync_lag_blocks <= 10,
        },
    }))
}

async fn api_boundaries() -> impl IntoResponse {
    Json(serde_json::json!({
        "version": 1,
        "preferred_prefixes": {
            "public": "/v1/public",
            "publisher": "/v1/publisher",
            "validator": "/v1/validator",
            "operator": "/v1/operator",
            "internal": "/v1/internal"
        },
        "legacy_aliases": "enabled",
        "private_route_auth": {
            "environment": OPERATOR_API_KEY_ENV,
            "compatibility_environment": OPERATOR_PUBKEY_ENV,
            "accepted_headers": ["X-Operator-Key", "Authorization: Bearer <token>"],
            "fail_closed": true
        },
        "routes": API_ROUTE_BOUNDARIES
    }))
}

#[derive(Serialize)]
struct ChainStatsResponse {
    #[serde(flatten)]
    chain: crate::chain_store::ChainStats,
    chain_id: String,
    genesis_hash: Option<String>,
    spec_signature_verified: bool,
    l1_rpc_configured: bool,
    is_validator: bool,
    validator_count: usize,
    active_validators: usize,
    total_stake: u64,
    total_stake_native: String,
    peer_count: usize,
    bridge_status: String,
    l1_block: u64,
    pending_tx_count: usize,
    publisher_count: usize,
    finalized_height: u64,
    finalization_lag: u64,
    finalization_source: &'static str,
    validator_set_source: String,
    validator_set_sync_state: String,
    validator_set_last_finalized_source_block: Option<u64>,
}

async fn chain_stats(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    let validators = &s.validator_set.validators;
    let total_stake: u64 = validators.iter().map(|validator| validator.stake).sum();
    let active_count = validators.iter().filter(|v| v.status != "offline").count();
    let tip = s.chain.stats().tip_height;
    let finalized = s.bridge_status.last_finalized_eth_block;
    let genesis_hash = s
        .chain
        .get_block_by_height(0)
        .ok()
        .flatten()
        .map(|b| b.hash());
    let chain_id = if s.config.chain_id.is_empty() {
        if s.config.is_testnet {
            "creg-testnet-1".to_string()
        } else {
            "creg-mainnet-1".to_string()
        }
    } else {
        s.config.chain_id.clone()
    };
    Json(ChainStatsResponse {
        chain: s.chain.stats(),
        chain_id,
        genesis_hash,
        spec_signature_verified: s.config.namespace_authority_policy_source_verified,
        l1_rpc_configured: !s.config.eth_rpc_url.trim().is_empty(),
        is_validator: s.config.is_validator,
        validator_count: validators.len(),
        active_validators: active_count,
        total_stake,
        total_stake_native: total_stake.to_string(),
        peer_count: s.p2p_status.peers.len(),
        bridge_status: if s.bridge_status.bridge_sync_status.trim().is_empty() {
            "Unknown".to_string()
        } else {
            s.bridge_status.bridge_sync_status.clone()
        },
        l1_block: finalized,
        pending_tx_count: s.pending_pool.len(),
        publisher_count: s.publisher_index.publisher_count(),
        // Canonical CREG blocks are stored only after commit validation. L1
        // checkpoint height belongs in l1_block, never in CREG finality.
        finalized_height: tip,
        finalization_lag: 0,
        finalization_source: "creg-canonical-store",
        validator_set_source: s.validator_set_sync.mode.clone(),
        validator_set_sync_state: s.validator_set_sync.state.clone(),
        validator_set_last_finalized_source_block: s.validator_set_sync.last_finalized_source_block,
    })
}

#[derive(Serialize)]
struct RuntimeConfigResponse {
    version: String,
    build: String,
    chain_id: String,
    /// Genesis identity currently applied to this node. This is public
    /// verification metadata; the node never exposes signing material.
    genesis_hash: String,
    /// True only when the active chain-spec policy pins came from a verified
    /// detached signature during startup.
    spec_signature_verified: bool,
    /// Whether an L1 RPC endpoint is configured. The endpoint itself is never
    /// returned through this public monitoring response.
    l1_rpc_configured: bool,
    network: String,
    profile: String,
    is_testnet: bool,
    is_validator: bool,
    registry_address: Option<String>,
    token_contract: Option<String>,
    staking_contract: Option<String>,
    /// Analysis work rewards (ValidatorRewards.sol) – emitted on Verified via pipeline hook.
    /// See workflow.md §9.12 for full mechanics (base 0.00001 CREG, points, isMandatory, performance feedback).
    validator_rewards_contract: Option<String>,
    /// Treasury address used to source rewards (from CregToken/ValidatorRewards). For monitoring.
    treasury_addr: Option<String>,
    cors_allowed_origins: Vec<String>,
    cors_allowed_methods: Vec<String>,
    cors_allow_credentials: bool,
    validator_registration_mode: String,
    validator_registration_note: String,
    validator_set_source: String,
    validator_set_sync_state: String,
    validator_set_last_finalized_source_block: Option<u64>,
    node_id: String,
    validator_pubkey: Option<String>,
    /// MAL-001: sandbox engine this validator will use ("firecracker", "nsjail",
    /// "dev-bypass", or "none").
    sandbox_engine: String,
    /// MAL-001: true when CREG_DEV_SANDBOX=true is active. Must be false on
    /// public validator profiles.
    sandbox_dev_bypass: bool,
    // Incentive emission counters (see §9.12 and §15)
    reward_emissions_succeeded: u64,
    reward_emissions_failed: u64,
    reward_emissions_skipped: u64,
    treasury_balance: u128,
    pending_rewards_estimate: u128,
    total_rewards_distributed: u128,
    rewards_pool_balance: u128,
    last_incentives_refresh: Option<u64>,
}

#[derive(Deserialize)]
struct RegisterValidatorIdentityRequest {
    evm_address: String,
    node_id: String,
    ed25519_pubkey: String,
    nonce: String,
    evm_signature: String,
    ed25519_signature: String,
    alias: Option<String>,
    /// ADR-017 ML-DSA-44 public key (2,624 lowercase hex chars), sent with
    /// `pq_binding_signature` or not at all.
    #[serde(default)]
    pq_pubkey: Option<String>,
    /// Compact `creg-pq-binding-v1` hybrid signature (4,968 lowercase hex chars).
    #[serde(default)]
    pq_binding_signature: Option<String>,
    /// ADR-017 key rotation: the certified ML-DSA-44 key `pq_pubkey`
    /// replaces, sent with `pq_rotation_signature` or not at all.
    #[serde(default)]
    pq_previous_pubkey: Option<String>,
    /// Compact `creg-pq-rotation-v1` hybrid signature by the Ed25519 key and
    /// the previous ML-DSA-44 key (4,968 lowercase hex chars).
    #[serde(default)]
    pq_rotation_signature: Option<String>,
}

fn non_zero_address(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Small helper for treasury monitoring: query ERC20 balanceOf(treasury) via L1 RPC.
/// Returns 0 on any error (best effort, non-blocking for config/metrics).
async fn query_treasury_balance(
    rpc_url: &str,
    token_addr: &str,
    treasury_addr: &str,
) -> anyhow::Result<u128> {
    use alloy::primitives::Address;
    use alloy::sol;

    sol! {
        #[sol(rpc)]
        interface IERC20 {
            function balanceOf(address account) external view returns (uint256);
        }
    }

    let provider = crate::rpc_failover::build_l1_provider(rpc_url)?;
    let token: Address = token_addr.parse()?;
    let treasury: Address = treasury_addr.parse()?;

    let token_contract = IERC20::new(token, &provider);
    let bal = token_contract.balanceOf(treasury).call().await?._0;
    Ok(bal.to::<u128>())
}

async fn query_total_rewards_distributed(
    rpc_url: &str,
    rewards_addr: &str,
) -> anyhow::Result<u128> {
    use alloy::sol;

    sol! {
        #[sol(rpc)]
        interface IValidatorRewards {
            function totalRewardsDistributed() external view returns (uint256);
        }
    }

    let provider = crate::rpc_failover::build_l1_provider(rpc_url)?;
    let contract = IValidatorRewards::new(rewards_addr.parse()?, &provider);
    let val = contract.totalRewardsDistributed().call().await?._0;
    Ok(val.to::<u128>())
}

async fn query_rewards_pool(rpc_url: &str, pinning_addr: &str) -> anyhow::Result<u128> {
    use alloy::sol;

    sol! {
        #[sol(rpc)]
        interface IPinningRewards {
            function rewardsPool() external view returns (uint256);
        }
    }

    let provider = crate::rpc_failover::build_l1_provider(rpc_url)?;
    let contract = IPinningRewards::new(pinning_addr.parse()?, &provider);
    let val = contract.rewardsPool().call().await?._0;
    Ok(val.to::<u128>())
}

/// Refresh incentives values from L1 into state (treasury balance, total distributed, pool).
/// Best effort; called from background task or on-demand.
pub async fn refresh_incentives_status(
    state: Arc<tokio::sync::RwLock<crate::NodeState>>,
    config: &crate::config::NodeConfig,
) {
    if config.eth_rpc_url.is_empty() {
        return;
    }
    let rpc = &config.eth_rpc_url;

    // Treasury balance
    if let Some(tr) = &config.treasury_addr {
        if let Ok(bal) = query_treasury_balance(rpc, &config.token_addr, tr).await {
            let mut s = state.write().await;
            s.treasury_balance = bal;
        }
    }

    // ValidatorRewards total distributed
    if !config.validator_rewards_addr.trim().is_empty()
        && config.validator_rewards_addr != "0x0000000000000000000000000000000000000000"
    {
        if let Ok(total) =
            query_total_rewards_distributed(rpc, &config.validator_rewards_addr).await
        {
            let mut s = state.write().await;
            s.total_rewards_distributed = total;
        }
    }

    // Pinning pool if configured
    if let Some(pinning) = &config.pinning_rewards_addr {
        if !pinning.trim().is_empty() && pinning != "0x0000000000000000000000000000000000000000" {
            if let Ok(pool) = query_rewards_pool(rpc, pinning).await {
                let mut s = state.write().await;
                s.rewards_pool_balance = pool;
            }
        }
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    {
        let mut s = state.write().await;
        s.last_incentives_refresh = Some(now);
    }
}

async fn runtime_config(State(state): State<SharedState>) -> impl IntoResponse {
    let sandbox = validator::sandbox::engine_status().await;
    let s = state.read().await;

    // Small L1 query for actual treasury monitoring (balance of treasury in token)
    // Run on demand; updates state for subsequent calls/metrics. Also refreshes pending est if possible.
    let treasury_bal = if let Some(tr) = &s.config.treasury_addr {
        let tok = &s.config.token_addr;
        let rpc = &s.config.eth_rpc_url;
        if let Ok(bal) = query_treasury_balance(rpc, tok, tr).await {
            let mut sw = state.write().await;
            sw.treasury_balance = bal;
            bal
        } else {
            s.treasury_balance
        }
    } else {
        s.treasury_balance
    };
    // For pending estimate, we can leave as-is or add similar contract query in future micro.
    let pending_est = s.pending_rewards_estimate;
    let chain_id = if s.config.chain_id.is_empty() {
        if s.config.is_testnet {
            "creg-testnet-1".to_string()
        } else {
            "creg-mainnet-1".to_string()
        }
    } else {
        s.config.chain_id.clone()
    };
    let network = if s.config.is_testnet {
        "testnet"
    } else {
        "mainnet"
    };
    Json(RuntimeConfigResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        build: format!("v{}", env!("CARGO_PKG_VERSION")),
        chain_id,
        genesis_hash: s.config.network_genesis_hash.clone(),
        spec_signature_verified: s.config.namespace_authority_policy_source_verified,
        l1_rpc_configured: !s.config.eth_rpc_url.trim().is_empty(),
        network: network.to_string(),
        profile: network.to_string(),
        is_testnet: s.config.is_testnet,
        is_validator: s.config.is_validator,
        registry_address: non_zero_address(&s.config.registry_addr),
        token_contract: non_zero_address(&s.config.token_addr),
        staking_contract: non_zero_address(&s.config.staking_addr),
        validator_rewards_contract: non_zero_address(&s.config.validator_rewards_addr),
        treasury_addr: s.config.treasury_addr.clone(),
        cors_allowed_origins: s.config.cors.allowed_origins.clone(),
        cors_allowed_methods: s.config.cors.allowed_methods.clone(),
        cors_allow_credentials: s.config.cors.allow_credentials,
        validator_registration_mode: "staking-plus-identity-sync".to_string(),
        validator_registration_note: "Stake on-chain, register your validator EVM address, node ID, and Ed25519 pubkey with /v1/validators/register, then wait for the chain-synced validator-set worker to observe your active membership before you participate in consensus.".to_string(),
        validator_set_source: s.validator_set_sync.mode.clone(),
        validator_set_sync_state: s.validator_set_sync.state.clone(),
        validator_set_last_finalized_source_block: s
            .validator_set_sync
            .last_finalized_source_block,
        node_id: s.config.node_id.clone(),
        validator_pubkey: s.config.validator_privkey.as_ref().and_then(|pk| {
            let raw = pk.expose_secret().strip_prefix("0x").unwrap_or(pk.expose_secret());
            if let Ok(bytes) = hex::decode(raw) {
                if let Ok(sk) = common::crypto::SigningKey::from_seed(
                    common::crypto::SignatureScheme::Ed25519,
                    &bytes,
                ) {
                    return Some(sk.public_key().to_hex());
                }
            }
            None
        }),
        sandbox_engine: sandbox.engine,
        sandbox_dev_bypass: sandbox.dev_bypass,
        reward_emissions_succeeded: s.reward_emissions_succeeded,
        reward_emissions_failed: s.reward_emissions_failed,
        reward_emissions_skipped: s.reward_emissions_skipped,
        treasury_balance: treasury_bal,
        pending_rewards_estimate: pending_est,
        total_rewards_distributed: s.total_rewards_distributed,
        rewards_pool_balance: s.rewards_pool_balance,
        last_incentives_refresh: s.last_incentives_refresh,
    })
}

fn validate_evm_address(value: &str) -> Result<String, String> {
    value
        .trim()
        .parse::<alloy::primitives::Address>()
        .map(|address| address.to_string().to_ascii_lowercase())
        .map_err(|_| "EVM address must be a valid 0x-prefixed address".to_string())
}

fn validate_node_id(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err("node_id is required".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn validate_ed25519_pubkey(value: &str) -> Result<String, String> {
    let trimmed = value.trim().trim_start_matches("0x").to_ascii_lowercase();
    match hex::decode(&trimmed) {
        Ok(bytes) if bytes.len() == 32 => Ok(trimmed),
        Ok(bytes) => Err(format!(
            "Ed25519 pubkey must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )),
        Err(_) => Err("Ed25519 pubkey must be valid hex".to_string()),
    }
}

fn validate_registration_nonce(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err("nonce is required".to_string())
    } else if trimmed.len() > 128 {
        Err("nonce must be 128 characters or fewer".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn node_chain_id(config: &crate::config::NodeConfig) -> String {
    if !config.chain_id.trim().is_empty() {
        config.chain_id.clone()
    } else if config.is_testnet {
        "creg-testnet-1".to_string()
    } else {
        "creg-mainnet-1".to_string()
    }
}

fn parse_ecdsa_signature_bytes(signature_hex: &str) -> Result<[u8; 65], String> {
    let normalized = signature_hex.trim().trim_start_matches("0x");
    let decoded =
        hex::decode(normalized).map_err(|_| "EVM signature must be valid hex".to_string())?;
    if decoded.len() != 65 {
        return Err(format!(
            "EVM signature must be 65 bytes (130 hex chars), got {} bytes",
            decoded.len()
        ));
    }
    let mut bytes = [0u8; 65];
    bytes.copy_from_slice(&decoded);
    Ok(bytes)
}

fn normalize_recovery_id(v: u8) -> Result<RecoveryId, String> {
    let normalized = match v {
        0 | 1 => v,
        27 | 28 => v - 27,
        _ => return Err(format!("Unsupported EVM signature recovery id: {v}")),
    };
    RecoveryId::from_byte(normalized)
        .ok_or_else(|| format!("Invalid EVM signature recovery id: {normalized}"))
}

fn ethereum_personal_message_digest(message: &str) -> alloy::primitives::B256 {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut bytes = Vec::with_capacity(prefix.len() + message.len());
    bytes.extend_from_slice(prefix.as_bytes());
    bytes.extend_from_slice(message.as_bytes());
    keccak256(bytes)
}

fn recover_evm_personal_signer(message: &str, signature_hex: &str) -> Result<String, String> {
    let digest = ethereum_personal_message_digest(message);
    let bytes = parse_ecdsa_signature_bytes(signature_hex)?;
    let recovery_id = normalize_recovery_id(bytes[64])?;
    let signature = K256Signature::try_from(&bytes[..64])
        .map_err(|error| format!("Invalid EVM signature: {error}"))?;
    let verifying_key =
        K256VerifyingKey::recover_from_prehash(digest.as_slice(), &signature, recovery_id)
            .map_err(|error| format!("Failed to recover EVM signer: {error}"))?;
    let uncompressed = verifying_key.to_encoded_point(false);
    let pubkey = uncompressed.as_bytes();
    let hashed = keccak256(&pubkey[1..]);
    Ok(Address::from_slice(&hashed.as_slice()[12..])
        .to_string()
        .to_ascii_lowercase())
}

fn verify_ed25519_identity_signature(
    message: &str,
    ed25519_pubkey: &str,
    signature_hex: &str,
) -> Result<(), String> {
    use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

    let pubkey_bytes =
        hex::decode(ed25519_pubkey).map_err(|_| "Ed25519 pubkey must be valid hex".to_string())?;
    let verifying_key = PublicKey::from_bytes(SignatureScheme::Ed25519, &pubkey_bytes)
        .map_err(|error| format!("Invalid Ed25519 pubkey: {error}"))?;

    let signature_bytes = hex::decode(signature_hex.trim().trim_start_matches("0x"))
        .map_err(|_| "Ed25519 identity signature must be valid hex".to_string())?;
    let signature = Signature::from_bytes(SignatureScheme::Ed25519, &signature_bytes)
        .map_err(|error| format!("Invalid Ed25519 identity signature: {error}"))?;

    verifying_key
        .verify(message.as_bytes(), &signature, VerifyMode::Strict)
        .map_err(|error| format!("Invalid Ed25519 identity signature: {error}"))
}

fn verify_validator_identity_proofs(
    chain_id: &str,
    evm_address: &str,
    node_id: &str,
    ed25519_pubkey: &str,
    nonce: &str,
    evm_signature: &str,
    ed25519_signature: &str,
) -> Result<(), String> {
    let message = validator_identity_registration_message(
        chain_id,
        evm_address,
        node_id,
        ed25519_pubkey,
        nonce,
    );

    let recovered = recover_evm_personal_signer(&message, evm_signature)?;
    if recovered != evm_address {
        return Err(format!(
            "EVM signature recovered {recovered}, expected {evm_address}"
        ));
    }

    verify_ed25519_identity_signature(&message, ed25519_pubkey, ed25519_signature)
}

/// ADR-017 §4: a registration may bind an ML-DSA-44 key with a compact
/// `creg-pq-binding-v1` proof signed by both of the validator's keys over its
/// node ID, Ed25519 key and this chain's ID. Returns the verified key, or
/// `None` for a classical registration.
fn verify_registration_pq_binding(
    chain_id: &str,
    node_id: &str,
    ed25519_pubkey: &str,
    pq_pubkey: Option<&str>,
    pq_binding_signature: Option<&str>,
) -> Result<Option<String>, (StatusCode, String)> {
    match (pq_pubkey, pq_binding_signature) {
        (None, None) => Ok(None),
        (Some(pq_pubkey), Some(signature)) => {
            common::verify_pq_key_binding(node_id, ed25519_pubkey, pq_pubkey, chain_id, signature)
                .map_err(|error| {
                    (
                        StatusCode::UNAUTHORIZED,
                        format!("Invalid ML-DSA-44 key binding: {error:#}"),
                    )
                })?;
            Ok(Some(pq_pubkey.to_string()))
        }
        _ => Err((
            StatusCode::BAD_REQUEST,
            "pq_pubkey and pq_binding_signature must be sent together".to_string(),
        )),
    }
}

/// ADR-017 §10.7: a registration that rotates the validator's ML-DSA-44 key
/// carries a `creg-pq-rotation-v1` statement signed by the Ed25519 key and
/// the PREVIOUS ML-DSA-44 key, next to the new key's own binding. Returns
/// the verified previous key, or `None` when the registration rotates
/// nothing. Whether that key is the one certified for the validator is
/// decided by the key-update transition, not here.
fn verify_registration_pq_rotation(
    chain_id: &str,
    node_id: &str,
    ed25519_pubkey: &str,
    new_pq_pubkey: Option<&str>,
    pq_previous_pubkey: Option<&str>,
    pq_rotation_signature: Option<&str>,
) -> Result<Option<String>, (StatusCode, String)> {
    match (pq_previous_pubkey, pq_rotation_signature) {
        (None, None) => Ok(None),
        (Some(previous), Some(signature)) => {
            let new_pq_pubkey = new_pq_pubkey.ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "a key rotation needs the new pq_pubkey and its pq_binding_signature"
                        .to_string(),
                )
            })?;
            common::verify_pq_key_rotation(
                node_id,
                ed25519_pubkey,
                previous,
                new_pq_pubkey,
                chain_id,
                signature,
            )
            .map_err(|error| {
                (
                    StatusCode::UNAUTHORIZED,
                    format!("Invalid ML-DSA-44 key rotation: {error:#}"),
                )
            })?;
            Ok(Some(previous.to_string()))
        }
        _ => Err((
            StatusCode::BAD_REQUEST,
            "pq_previous_pubkey and pq_rotation_signature must be sent together".to_string(),
        )),
    }
}

/// Validate, verify ownership proofs, and apply a validator identity
/// registration to local state (insert + reconcile). Shared by the HTTP
/// handler and the gossip-receive path so a registration is processed
/// identically no matter how it arrives, and every node re-verifies the
/// proofs itself (trustless propagation).
pub(crate) async fn apply_validator_registration(
    state: &SharedState,
    proof: &crate::validator_registry_gossip::RegistrationProof,
) -> Result<ValidatorRegistrationStatus, (StatusCode, String)> {
    let evm_address =
        validate_evm_address(&proof.evm_address).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let node_id = validate_node_id(&proof.node_id).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let ed25519_pubkey =
        validate_ed25519_pubkey(&proof.ed25519_pubkey).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let nonce =
        validate_registration_nonce(&proof.nonce).map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let chain_id = {
        let s = state.read().await;
        node_chain_id(&s.config)
    };

    verify_validator_identity_proofs(
        &chain_id,
        &evm_address,
        &node_id,
        &ed25519_pubkey,
        &nonce,
        &proof.evm_signature,
        &proof.ed25519_signature,
    )
    .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
    let pq_pubkey = verify_registration_pq_binding(
        &chain_id,
        &node_id,
        &ed25519_pubkey,
        proof.pq_pubkey.as_deref(),
        proof.pq_binding_signature.as_deref(),
    )?;
    let pq_rotation_from = verify_registration_pq_rotation(
        &chain_id,
        &node_id,
        &ed25519_pubkey,
        pq_pubkey.as_deref(),
        proof.pq_previous_pubkey.as_deref(),
        proof.pq_rotation_signature.as_deref(),
    )?;

    let normalized_key = normalized_validator_key(&evm_address);
    let alias = proof
        .alias
        .clone()
        .unwrap_or_else(|| node_id.clone())
        .trim()
        .to_string();

    {
        let mut s = state.write().await;

        let next_height = s
            .chain
            .tip_height()
            .map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Validator authority is unavailable".to_string(),
                )
            })?
            .saturating_add(1);
        let authority = crate::validator_set_history::verification_set_at(
            &s.config.data_dir,
            next_height,
            &s.validator_set_bootstrap,
        )
        .map_err(|error| {
            tracing::warn!(%error, "Could not verify validator authority for registration");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Validator authority is unavailable".to_string(),
            )
        })?;
        let matches_authority =
            check_certified_registration(&authority, &evm_address, &node_id, &ed25519_pubkey)?;

        // Accept repairs to a certified identity even if stale metadata from
        // another wallet incorrectly claimed its ID or public key.
        if !matches_authority
            && s.validator_registrations.iter().any(|(key, registration)| {
                *key != normalized_key
                    && (registration.identity.node_id == node_id
                        || registration.identity.ed25519_pubkey == ed25519_pubkey)
            })
        {
            return Err((
                StatusCode::CONFLICT,
                "node_id or Ed25519 pubkey is already registered to another wallet".to_string(),
            ));
        }
        if let Some(pq) = &pq_pubkey {
            if s.validator_registrations.iter().any(|(key, registration)| {
                *key != normalized_key && registration.pq_pubkey.as_ref() == Some(pq)
            }) {
                return Err((
                    StatusCode::CONFLICT,
                    "ML-DSA-44 pubkey is already registered to another wallet".to_string(),
                ));
            }
        }

        let identity = ValidatorIdentity {
            evm_address,
            node_id,
            ed25519_pubkey,
        }
        .normalized();

        let mut registration = s
            .validator_registrations
            .remove(&normalized_key)
            .unwrap_or_else(|| ValidatorRegistrationStatus {
                reputation: 100,
                ..ValidatorRegistrationStatus::default()
            });

        // A classical proof (for example an older one replayed over gossip)
        // keeps the ML-DSA-44 key already bound to this same identity; a new
        // binding replaces it, and a changed identity drops it. A plain
        // binding for either key of a pending rotation keeps that rotation
        // (ADR-017 §10.7): the identity proofs do not cover the ML-DSA-44
        // fields, so anyone could replay the old key's binding, or strip the
        // rotation from the gossiped proof, to cancel it.
        let same_identity = registration.identity == identity;
        let replays_pending_rotation = same_identity
            && pq_rotation_from.is_none()
            && registration.pq_rotation_from.is_some()
            && (pq_pubkey == registration.pq_rotation_from || pq_pubkey == registration.pq_pubkey);
        match pq_pubkey {
            Some(_) if replays_pending_rotation => {}
            Some(pq) => {
                registration.pq_pubkey = Some(pq);
                registration.pq_rotation_from = pq_rotation_from;
            }
            None if same_identity => {}
            None => {
                registration.pq_pubkey = None;
                registration.pq_rotation_from = None;
            }
        }
        registration.alias = alias;
        registration.identity = identity;
        registration.registered_with_node = true;
        registration.status = validator_registration_status_text(&registration);

        let response = registration.clone();
        s.validator_registrations
            .insert(normalized_key, registration);
        drop(s);

        if let Err(error) =
            crate::validator_set_sync::reconcile_after_identity_registration(state.clone()).await
        {
            tracing::warn!(
                target: "validator_set_sync",
                "reconcile after identity registration failed: {error}"
            );
        }

        Ok(response)
    }
}

fn check_certified_registration(
    authority: &common::ValidatorSet,
    wallet: &str,
    node_id: &str,
    public_key: &str,
) -> Result<bool, (StatusCode, String)> {
    let mut exact = false;
    for validator in authority
        .validators
        .iter()
        .filter(|validator| common::validator_status_is_active(&validator.status))
    {
        let same_wallet = validator.eth_address.eq_ignore_ascii_case(wallet);
        let same_node = validator.id.eq_ignore_ascii_case(node_id);
        let same_key = validator.pubkey.eq_ignore_ascii_case(public_key);
        if same_wallet && same_node && same_key {
            exact = true;
        } else if same_wallet || same_node || same_key {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "Registration conflicts with certified validator {}",
                    validator.id
                ),
            ));
        }
    }
    Ok(exact)
}

async fn register_validator_identity(
    State(state): State<SharedState>,
    Extension(p2p_handle): Extension<crate::p2p::P2PHandle>,
    Json(request): Json<RegisterValidatorIdentityRequest>,
) -> Response {
    let proof = crate::validator_registry_gossip::RegistrationProof {
        evm_address: request.evm_address,
        node_id: request.node_id,
        ed25519_pubkey: request.ed25519_pubkey,
        alias: request.alias,
        nonce: request.nonce,
        evm_signature: request.evm_signature,
        ed25519_signature: request.ed25519_signature,
        pq_pubkey: request.pq_pubkey,
        pq_binding_signature: request.pq_binding_signature,
        pq_previous_pubkey: request.pq_previous_pubkey,
        pq_rotation_signature: request.pq_rotation_signature,
    };

    match apply_validator_registration(&state, &proof).await {
        Ok(response) => {
            // Persist so the registration survives a restart, then gossip it so
            // the rest of the fleet converges from this single POST.
            let data_dir = {
                let s = state.read().await;
                s.config.data_dir.clone()
            };
            if let Err(e) = crate::validator_registry_gossip::persist(&data_dir, &proof) {
                tracing::warn!("Failed to persist validator registration: {}", e);
            }
            if let Ok(data) = serde_json::to_vec(&proof.into_gossip()) {
                let _ = p2p_handle
                    .sender
                    .send(crate::p2p::P2PCommand::Broadcast {
                        topic: crate::validator_registry_gossip::REGISTRATION_TOPIC.to_string(),
                        data,
                    })
                    .await;
            }
            (StatusCode::ACCEPTED, Json(response)).into_response()
        }
        Err((code, error)) => (code, Json(ErrorResponse { error })).into_response(),
    }
}

/// DELETE /v1/validators/registrations/:evm_address
///
/// Removes a stale validator-identity registration from this node's in-memory
/// table so the bound (node_id, ed25519_pubkey) pair is free to be reclaimed.
/// Useful when a different wallet previously claimed the same node_id and the
/// registration loop has not yet re-synced from on-chain state.
async fn delete_validator_registration(
    State(state): State<SharedState>,
    Path(evm_address): Path<String>,
) -> Response {
    let address = match validate_evm_address(&evm_address) {
        Ok(v) => v,
        Err(error) => {
            return (StatusCode::BAD_REQUEST, Json(ErrorResponse { error })).into_response();
        }
    };
    let key = normalized_validator_key(&address);

    let mut s = state.write().await;
    match s.validator_registrations.remove(&key) {
        Some(removed) => Json(serde_json::json!({
            "removed": true,
            "evm_address": address,
            "node_id": removed.identity.node_id,
        }))
        .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("no registration found for {address}"),
            }),
        )
            .into_response(),
    }
}

async fn list_validator_registrations(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    let mut registrations: Vec<ValidatorRegistrationStatus> =
        s.validator_registrations.values().cloned().collect();
    if cfg!(feature = "phase-c-real-fleet")
        && registrations
            .iter()
            .any(|record| record.active || record.admitted_to_consensus)
    {
        let authority = s
            .chain
            .tip_height()
            .ok()
            .and_then(|height| height.checked_add(1))
            .and_then(|height| {
                crate::validator_set_history::verification_set_at(
                    &s.config.data_dir,
                    height,
                    &s.validator_set_bootstrap,
                )
                .ok()
            });
        for record in &mut registrations {
            let identity = record.identity.normalized();
            let certified = authority.as_ref().is_some_and(|set| {
                set.validators.iter().any(|validator| {
                    validator.id == identity.node_id
                        && validator
                            .pubkey
                            .eq_ignore_ascii_case(&identity.ed25519_pubkey)
                        && validator
                            .eth_address
                            .eq_ignore_ascii_case(&identity.evm_address)
                        && common::validator_status_is_active(&validator.status)
                })
            });
            record.active &= certified;
            record.admitted_to_consensus &= certified;
            record.status = validator_registration_status_text(record);
        }
    }
    registrations.sort_by(|left, right| {
        left.alias
            .cmp(&right.alias)
            .then(left.identity.node_id.cmp(&right.identity.node_id))
    });
    Json(registrations)
}

#[derive(Deserialize)]
struct AdmissionStatusParams {
    applicant: Option<String>,
    node_id: Option<String>,
}

async fn get_validator_admission_status(
    State(state): State<SharedState>,
    axum::extract::Extension(store): axum::extract::Extension<Arc<AttestationStore>>,
    Query(params): Query<AdmissionStatusParams>,
) -> impl IntoResponse {
    let report = crate::consensus_admission::build_admission_status_report(
        &state,
        &store,
        params.applicant.as_deref(),
        params.node_id.as_deref(),
    )
    .await;
    Json(report)
}

async fn public_validator_set_transitions(state: State<SharedState>) -> Response {
    let response = list_validator_set_transitions(state).await;
    if response.status().is_server_error() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "validator-set history unavailable".to_string(),
            }),
        )
            .into_response();
    }
    response
}

/// GET /v1/validator/set-transitions
///
/// Returns the persisted quorum-certified transition history in ascending
/// effective-height order. Compatibility entries have no certificate and are
/// deliberately omitted: rebuilding nodes must never promote an unsigned
/// local observation into validator authority.
async fn list_validator_set_transitions(State(state): State<SharedState>) -> Response {
    let data_dir = state.read().await.config.data_dir.clone();
    let transitions: Vec<common::AuthenticatedValidatorSetSnapshot> =
        match crate::validator_set_history::load_checked(&data_dir) {
            Ok(history) => history,
            Err(error) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: format!("validator-set history unavailable: {error}"),
                    }),
                )
                    .into_response();
            }
        }
        .into_iter()
        .filter_map(|entry| entry.certificate)
        .collect();
    Json(transitions).into_response()
}

fn validator_transition_record_status(
    error: &crate::validator_set_history::RecordAuthenticatedError,
) -> StatusCode {
    match error {
        crate::validator_set_history::RecordAuthenticatedError::InvalidCertificate(_) => {
            StatusCode::UNAUTHORIZED
        }
        crate::validator_set_history::RecordAuthenticatedError::Conflict(_) => StatusCode::CONFLICT,
        crate::validator_set_history::RecordAuthenticatedError::Persistence { .. } => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

/// POST /v1/validator/set-transitions
///
/// Stores a validator-set transition only after an Ed25519 quorum from the
/// previous active set verifies it. The signatures themselves are the
/// authorization: no individual operator can rotate the committee source.
/// A configured genesis set remains a local trust anchor and cannot be sent
/// through this endpoint as an unsigned "height zero" transition.
async fn submit_validator_set_transition(
    State(state): State<SharedState>,
    Json(snapshot): Json<common::AuthenticatedValidatorSetSnapshot>,
) -> Response {
    let chain_context = {
        let s = state.read().await;
        s.chain
            .tip_height()
            .and_then(|tip_height| s.chain.tip_hash().map(|tip_hash| (tip_height, tip_hash)))
            .map(|(tip_height, tip_hash)| (s.config.data_dir.clone(), tip_height, tip_hash))
    };
    let (data_dir, tip_height, tip_hash) = match chain_context {
        Ok(context) => context,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("canonical chain state unavailable: {error}"),
                }),
            )
                .into_response();
        }
    };
    let configured_checkpoint = match crate::validator_set_history::checkpoint_from_env() {
        Ok(checkpoint) => checkpoint,
        Err(error) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error }),
            )
                .into_response();
        }
    };
    let is_configured_checkpoint = configured_checkpoint.as_ref().is_some_and(|checkpoint| {
        common::validator_snapshot_certificate_hash(&snapshot)
            == common::validator_snapshot_certificate_hash(checkpoint)
    });
    let checkpoint_allows = match configured_checkpoint.as_ref() {
        Some(_) if is_configured_checkpoint => true,
        Some(checkpoint) => {
            match crate::validator_set_history::authenticated_at_from_checkpoint_checked(
                &data_dir,
                snapshot.effective_from_height.saturating_sub(1),
                checkpoint,
            ) {
                Ok(authority) => authority.is_some(),
                Err(error) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: format!("validator-set history unavailable: {error}"),
                        }),
                    )
                        .into_response();
                }
            }
        }
        None => true,
    };
    if !checkpoint_allows {
        return (
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "validator-set transition is outside the configured checkpoint history"
                    .into(),
            }),
        )
            .into_response();
    }
    if let Err(error) =
        crate::validator_set_history::validate_transition_at_tip(&snapshot, tip_height, &tip_hash)
    {
        return (
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: error.to_string(),
            }),
        )
            .into_response();
    }
    let effective_from_height = snapshot.effective_from_height;
    let validator_set_hash = snapshot.validator_set_hash.clone();
    let gossip_snapshot = configured_checkpoint
        .as_ref()
        .filter(|_| is_configured_checkpoint)
        .cloned()
        .unwrap_or_else(|| snapshot.clone());
    let persistence = {
        // Keep a state read guard through the synchronous history replacement.
        // A reorg writer therefore cannot journal/truncate/import/commit around
        // a transition that was validated against a different canonical tip.
        let s = state.read().await;
        (|| -> Result<(), (StatusCode, String)> {
            let locked_tip_height = s.chain.tip_height().map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("canonical chain height unavailable: {error}"),
                )
            })?;
            let locked_tip_hash = s.chain.tip_hash().map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("canonical chain tip unavailable: {error}"),
                )
            })?;
            crate::validator_set_history::validate_transition_at_tip(
                &snapshot,
                locked_tip_height,
                &locked_tip_hash,
            )
            .map_err(|error| (StatusCode::CONFLICT, error.to_string()))?;
            let record_result = if is_configured_checkpoint {
                // A rebuilding node may intentionally lack the checkpoint's
                // historical prior set. Install only the exact, independently
                // configured certificate as its local trust root.
                crate::validator_set_history::record_configured_checkpoint(
                    &s.config.data_dir,
                    &snapshot,
                )
            } else {
                let previous_height = snapshot.effective_from_height.saturating_sub(1);
                let previous = match configured_checkpoint.as_ref() {
                    Some(checkpoint) => {
                        crate::validator_set_history::authenticated_at_from_checkpoint_checked(
                            &s.config.data_dir,
                            previous_height,
                            checkpoint,
                        )
                        .map_err(|error| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("validator-set history unavailable: {error}"),
                            )
                        })?
                        .map(|certificate| certificate.validators)
                        .ok_or_else(|| {
                            (
                                StatusCode::CONFLICT,
                                "validator-set transition has no configured-checkpoint-descended prior authority"
                                    .into(),
                            )
                        })?
                    }
                    None => crate::validator_set_history::authenticated_at_checked(
                        &s.config.data_dir,
                        previous_height,
                        &s.validator_set_bootstrap,
                    )
                    .map_err(|error| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("validator-set history unavailable: {error}"),
                        )
                    })?
                    .map(|certificate| certificate.validators)
                    // No authenticated certificate means this is the first
                    // transition, so the provisioned bootstrap set remains
                    // the only admissible signing authority.
                    .unwrap_or_else(|| s.validator_set_bootstrap.clone()),
                };
                crate::validator_set_history::record_authenticated(
                    &s.config.data_dir,
                    snapshot,
                    &previous,
                    s.config.vote_v4_activation_height,
                )
            };
            record_result.map_err(|error| {
                (
                    validator_transition_record_status(&error),
                    format!("validator-set transition rejected: {error}"),
                )
            })?;
            Ok(())
        })()
    };
    match persistence {
        Ok(()) => {
            {
                let mut s = state.write().await;
                if let Err(error) = s.refresh_runtime_validator_set_from_certified_history() {
                    tracing::warn!(%error, "Failed to refresh runtime validator set after transition POST");
                }
            }
            if let Err(error) =
                crate::consensus_admission::try_activate_candidate_validator(&state).await
            {
                tracing::warn!(%error, "Candidate auto-activation check failed after transition POST");
            }
            crate::validator_registry_gossip::broadcast_validator_set_transition(gossip_snapshot)
                .await;
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "accepted": true,
                    "effective_from_height": effective_from_height,
                    "validator_set_hash": validator_set_hash,
                })),
            )
                .into_response()
        }
        Err((status, error)) => (status, Json(ErrorResponse { error })).into_response(),
    }
}

// GET /v1/nodes
async fn get_nodes(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    let node_id = s.config.node_id.clone();

    // Convert current validator set to API response, marking "self" where appropriate.
    let mut resp = s.validator_set.validators.clone();
    for v in &mut resp {
        if v.id == node_id {
            v.status = "self".into();
        }
    }

    Json(resp)
}

// GET /v1/p2p/status
//
// Returns full peer topology when the `X-Operator-Key` header matches the
// node's configured operator pubkey (set via CREG_OPERATOR_PUBKEY env var).
// Public callers receive only aggregate counts to prevent network topology
// disclosure, which could aid targeted DDoS attacks on specific validators.
async fn p2p_status(
    State(state): State<SharedState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let s = state.read().await;

    // Operator key header allows full peer list exposure (e.g. for monitoring).
    let operator_pubkey = std::env::var("CREG_OPERATOR_PUBKEY").unwrap_or_default();
    let caller_key = headers
        .get("X-Operator-Key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let is_operator = !operator_pubkey.is_empty() && caller_key == operator_pubkey;

    if is_operator {
        // Full topology for authenticated operators.
        Json(serde_json::json!({
            "peer_count": s.p2p_status.peers.len(),
            "peers": s.p2p_status.peers,
            "protocols": s.p2p_status.protocols,
        }))
    } else {
        // Aggregate-only for public callers — include an empty `peers` array
        // so clients (web explorer) that access `p2pStatus.peers.length` don't
        // crash with "Cannot read properties of undefined".
        let empty_peers: Vec<String> = vec![];
        Json(serde_json::json!({
            "peer_count": s.p2p_status.peers.len(),
            "peers": empty_peers,
            "protocols": s.p2p_status.protocols,
        }))
    }
}

// GET /v1/bridge/status
async fn bridge_status(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    Json(s.bridge_status.clone())
}

// GET /v1/bridge/anchors
//
// Returns the persisted anchor commit journal (newest first) with real L1
// transaction hashes. Missing historical records cannot be reconstructed from
// current bridge status or the current time.
async fn bridge_anchors(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;

    let journal = crate::bridge_anchors::load(&s.config.data_dir);
    if !journal.is_empty() {
        let total = journal.len();
        return Json(serde_json::json!({
            "anchors": journal,
            "total": total,
            "proof_mode": "checkpoint-attestation",
        }));
    }

    Json(serde_json::json!({
        "anchors": [],
        "total": 0,
        "proof_mode": s.bridge_status.proof_mode,
        "note": "No persisted anchor records. Current bridge status is not historical evidence.",
    }))
}

// GET /v1/governance/proposals and GET /v1/public/governance/proposals
//
// Mirrors Governance.sol via eth_call. Unconfigured L1 returns HTTP 200 with
// an empty list. RPC failures return HTTP 503 — never HTTP 501.
async fn governance_proposals(
    State(state): State<SharedState>,
    Query(query): Query<crate::governance_api::GovernanceProposalsQuery>,
) -> impl IntoResponse {
    crate::governance_api::handle(state, query).await
}

async fn governance_submit(
    State(state): State<SharedState>,
    Json(body): Json<crate::governance_api::GovernanceSubmitBody>,
) -> impl IntoResponse {
    crate::governance_api::handle_submit(state, body).await
}

async fn governance_vote(
    State(state): State<SharedState>,
    Path(id): Path<u64>,
    Json(body): Json<crate::governance_api::GovernanceVoteBody>,
) -> impl IntoResponse {
    crate::governance_api::handle_vote(state, id, body).await
}

async fn governance_execute(
    State(state): State<SharedState>,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    crate::governance_api::handle_execute(state, id).await
}

// GET /v1/public/metrics/history?range=1h
// Read durable samples from the local Prometheus collector. The query is
// constrained to this node's signed network identity and the configured
// primary observer scrape target.
#[derive(Deserialize)]
struct MetricsHistoryParams {
    #[serde(default = "default_metrics_range")]
    range: String,
}
fn default_metrics_range() -> String {
    "1h".to_string()
}

async fn metrics_history(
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

const METRICS_HISTORY_SERIES: [(&str, &str); 7] = [
    ("creg_chain_tip_height", "height"),
    ("creg_validator_set_total", "validator_count"),
    ("creg_active_validators", "active_validators"),
    ("creg_package_count", "package_count"),
    ("creg_pending_pool_size", "pending_tx_count"),
    ("creg_publisher_count", "publisher_count"),
    ("creg_total_stake", "total_stake"),
];

fn metrics_history_range(range: &str) -> Option<(u64, u64)> {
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
async fn query_prometheus_history(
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

fn promql_escape_label_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

// GET /v1/packages?offset=0&limit=50&ecosystem=npm&status=verified
async fn list_packages(
    State(state): State<SharedState>,
    Query(params): Query<ListPackagesParams>,
) -> Response {
    let offset = params.offset.unwrap_or(0);
    let limit = params.limit.unwrap_or(50).min(200);
    let ecosystem = params.ecosystem.as_deref();
    let status_filter = params.status.as_deref().and_then(|s| match s {
        "verified" => Some(PackageStatus::Verified),
        "pending" => Some(PackageStatus::Pending),
        "revoked" => Some(PackageStatus::Revoked {
            reason: String::new(),
        }),
        _ => None,
    });

    let s = state.read().await;
    match s
        .chain
        .list_packages(offset, limit, ecosystem, status_filter.as_ref())
    {
        Ok((records, total)) => {
            #[derive(Serialize)]
            struct ListResp {
                packages: Vec<PackageSummary>,
                total: usize,
                offset: usize,
                limit: usize,
            }

            #[derive(Serialize)]
            struct PackageSummary {
                canonical: String,
                ecosystem: String,
                name: String,
                version: String,
                status: String,
                publisher: String,
                published_at: String,
                analysis_bundles: common::AnalysisBundleRefs,
                evidence_digest: String,
                deterministic_risk: common::DeterministicRiskSummary,
            }

            let packages: Vec<PackageSummary> = records
                .into_iter()
                .map(|r| PackageSummary {
                    canonical: r.id.canonical(),
                    ecosystem: r.id.ecosystem.clone(),
                    name: r.id.name.clone(),
                    version: r.id.version.clone(),
                    status: match &r.status {
                        PackageStatus::Verified => "verified".into(),
                        PackageStatus::Pending => "pending".into(),
                        PackageStatus::Quarantined { .. } => "quarantined".into(),
                        PackageStatus::Revoked { .. } => "revoked".into(),
                    },
                    publisher: r.publisher_pubkey.clone(),
                    published_at: r.published_at.to_rfc3339(),
                    analysis_bundles: r.analysis_bundles.clone(),
                    evidence_digest: r.evidence_digest.clone(),
                    deterministic_risk: r.deterministic_risk.clone(),
                })
                .collect();

            Json(ListResp {
                packages,
                total,
                offset,
                limit,
            })
            .into_response()
        }
        Err(e) => server_err(format!("Failed to list packages: {}", e)),
    }
}

/// BFT evidence quorum: ⌊2n/3⌋ + 1 (matches `/v1/consensus/state`).
fn evidence_quorum(total_validators: usize) -> usize {
    if total_validators == 0 {
        1
    } else {
        (2 * total_validators / 3) + 1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PackagePipelineStages {
    evidence_phase: &'static str,
    block_phase: &'static str,
    chain_status: &'static str,
}

fn derive_evidence_phase(
    round: Option<&crate::state::PackageRound>,
    quorum: usize,
) -> &'static str {
    let Some(round) = round else {
        return "none";
    };
    let mut approvals = 0usize;
    let mut rejections = 0usize;
    for sig in round.signatures() {
        match &sig.vote {
            ValidatorVote::Approve => approvals += 1,
            ValidatorVote::Reject { .. } => rejections += 1,
        }
    }
    if rejections >= quorum {
        "rejected"
    } else if approvals >= quorum {
        "quorum-reached"
    } else if round.vote_count() > 0 {
        "voting"
    } else {
        "none"
    }
}

fn derive_block_phase(
    canonical: &str,
    evidence_phase: &str,
    on_chain: bool,
    pbft_engine: &crate::state::PbftEngine,
) -> &'static str {
    if on_chain {
        return "committed";
    }
    if pbft_engine.canonical_in_non_terminal_round(canonical) {
        return "proposed";
    }
    if evidence_phase == "quorum-reached" {
        return "queued";
    }
    "none"
}

fn derive_chain_status(
    record_status: Option<&PackageStatus>,
    in_pending_pool: bool,
) -> &'static str {
    match record_status {
        Some(PackageStatus::Verified) => "verified",
        Some(PackageStatus::Quarantined { .. }) => "quarantined",
        Some(PackageStatus::Revoked { .. }) => "rejected",
        Some(PackageStatus::Pending) => "pending",
        None if in_pending_pool => "pending",
        None => "pending",
    }
}

fn package_pipeline_stages(
    canonical: &str,
    record_status: Option<&PackageStatus>,
    in_pending_pool: bool,
    state: &crate::NodeState,
) -> PackagePipelineStages {
    let on_chain = record_status.is_some();
    let quorum = evidence_quorum(state.validator_set.validators.len());
    let mut evidence_phase = derive_evidence_phase(state.package_round(canonical), quorum);
    if on_chain
        && matches!(
            record_status,
            Some(PackageStatus::Verified) | Some(PackageStatus::Revoked { .. })
        )
    {
        evidence_phase = "quorum-reached";
    }
    let block_phase = derive_block_phase(canonical, evidence_phase, on_chain, &state.pbft_engine);
    let chain_status = derive_chain_status(record_status, in_pending_pool);
    PackagePipelineStages {
        evidence_phase,
        block_phase,
        chain_status,
    }
}

#[derive(Serialize)]
struct PackageResp {
    canonical: String,
    status: &'static str,
    evidence_phase: &'static str,
    block_phase: &'static str,
    chain_status: &'static str,
    block_hash: Option<String>,
    content_hash: Option<String>,
    ipfs_cid: Option<String>,
    publisher: Option<String>,
    published_at: Option<String>,
    revocation_reason: Option<String>,
    /// Committee hold reason; present only for `status == "quarantined"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantine_reason: Option<String>,
    /// Unix seconds at which the hold fails closed into `Revoked`.
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantine_expires_at_unix: Option<i64>,
    analysis_bundles: Option<common::AnalysisBundleRefs>,
    evidence_digest: Option<String>,
    deterministic_risk: Option<common::DeterministicRiskSummary>,
    // Committee info now embedded in ChainRecord for verified packages
    analysis_committee: Option<serde_json::Value>,
}

// GET /v1/packages/:canonical
async fn get_package(State(state): State<SharedState>, Path(canonical): Path<String>) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;
    let in_pending_pool = s.pending_pool.contains(&canonical);

    // Check verified chain first.
    if let Ok(Some(record)) = s.chain.get_package(&canonical) {
        let stages = package_pipeline_stages(&canonical, Some(&record.status), in_pending_pool, &s);
        let (quarantine_reason, quarantine_expires_at_unix) = match &record.status {
            PackageStatus::Quarantined {
                reason,
                expires_at_unix,
            } => (Some(reason.clone()), Some(*expires_at_unix)),
            _ => (None, None),
        };
        let resp = PackageResp {
            canonical: record.id.canonical(),
            // ECA-07: a committee hold is reported as `quarantined`, never as
            // `pending` (which clients treat as break-glass installable).
            status: match &record.status {
                PackageStatus::Verified => "verified",
                PackageStatus::Revoked { .. } => "revoked",
                PackageStatus::Quarantined { .. } => "quarantined",
                PackageStatus::Pending => "pending",
            },
            quarantine_reason,
            quarantine_expires_at_unix,
            evidence_phase: stages.evidence_phase,
            block_phase: stages.block_phase,
            chain_status: stages.chain_status,
            block_hash: Some(record.block_hash.clone()),
            content_hash: Some(record.content_hash.clone()),
            ipfs_cid: Some(record.ipfs_cid.clone()),
            publisher: Some(record.publisher_pubkey.clone()),
            published_at: Some(record.published_at.to_rfc3339()),
            revocation_reason: if let PackageStatus::Revoked { reason } = &record.status {
                Some(reason.clone())
            } else {
                None
            },
            analysis_bundles: Some(record.analysis_bundles.clone()),
            evidence_digest: Some(record.evidence_digest.clone()),
            deterministic_risk: Some(record.deterministic_risk.clone()),
            analysis_committee: record.analysis_committee.as_ref().map(|c| {
                let members_detailed: Vec<serde_json::Value> = c.members.iter().map(|m| {
                    let score_at_final = c.member_performance_at_finalization.get(m).copied().unwrap_or(0);
                    serde_json::json!({ "id": m, "performance_score_at_finalization": score_at_final })
                }).collect();
                serde_json::json!({
                    "size": c.size,
                    "members": members_detailed,
                    "seed": c.seed,
                    "effective_size": c.effective_size,
                    "performance_bias": c.performance_bias,
                    "member_performance_at_finalization": c.member_performance_at_finalization,
                })
            }),
        };
        return Json(resp).into_response();
    }

    // Check pending pool.
    if in_pending_pool {
        let stages = package_pipeline_stages(&canonical, None, true, &s);
        return Json(serde_json::json!({
            "canonical": canonical,
            "status": "pending",
            "evidence_phase": stages.evidence_phase,
            "block_phase": stages.block_phase,
            "chain_status": stages.chain_status,
            "analysis_bundles": serde_json::Value::Null,
            "evidence_digest": serde_json::Value::Null,
            "deterministic_risk": serde_json::Value::Null
        }))
        .into_response();
    }

    not_found(format!("Package not found: {}", canonical))
}

// GET /v1/packages/:canonical/intelligence  (Lane C — non-binding deep analysis)
//
// ADR-019 §11 #7 (`ECA-03`): public surfaces carry only the quantized
// `IntelligenceSummaryV1` (status, score, closed risk tier, degraded flag,
// digest). LLM-authored text stays on the operator route.
async fn get_package_intelligence(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;
    let store = crate::intelligence::IntelligenceStore::new(&s.config.data_dir);
    let content_hash = s
        .chain
        .get_package(&canonical)
        .ok()
        .flatten()
        .map(|record| record.content_hash);
    let report = content_hash
        .as_deref()
        .and_then(|hash| store.get_by_content_hash(hash));
    Json(registry_view::IntelligenceSummaryV1::from_report(
        &canonical,
        content_hash.as_deref(),
        report.as_ref(),
    ))
    .into_response()
}

// GET /v1/packages/:canonical/committee - Explorer/API surface for committee membership
async fn get_package_committee(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;

    if let Some(c) = s.pending_pool.get_committee(&canonical) {
        let members_detailed: Vec<serde_json::Value> = c
            .members
            .iter()
            .map(|mid| {
                let perf = s
                    .validator_set
                    .validators
                    .iter()
                    .find(|v| &v.id == mid)
                    .map(|v| v.performance_score)
                    .unwrap_or(0);
                serde_json::json!({ "id": mid, "performance_score": perf })
            })
            .collect();
        return Json(serde_json::json!({
            "canonical": canonical,
            "size": c.size,
            "members": members_detailed,
            "seed": c.seed,
            "effective_size": c.effective_size,
            "performance_bias": c.performance_bias,
        }))
        .into_response();
    }

    if let Ok(Some(record)) = s.chain.get_package(&canonical) {
        if let Some(c) = record.get_analysis_committee() {
            // Full or reconstructed committee. For modern records, member_performance_at_finalization
            // has the scores captured at the exact moment of finalization (including this package's effect).
            let members_detailed: Vec<serde_json::Value> = c
                .members
                .iter()
                .map(|mid| {
                    let score_at_final = c
                        .member_performance_at_finalization
                        .get(mid)
                        .copied()
                        .unwrap_or(0);
                    // Live score may have changed since finalization
                    let live_score = s
                        .validator_set
                        .validators
                        .iter()
                        .find(|v| &v.id == mid)
                        .map(|v| v.performance_score)
                        .unwrap_or(0);
                    serde_json::json!({
                        "id": mid,
                        "performance_score_at_finalization": score_at_final,
                        "current_performance_score": live_score,
                    })
                })
                .collect();
            return Json(serde_json::json!({
                "canonical": canonical,
                "size": c.size,
                "members": members_detailed,
                "seed": c.seed,
                "effective_size": c.effective_size,
                "performance_bias": c.performance_bias,
                "mandatory_contributed": record.analysis_mandatory_contributed,
                "note": if record.analysis_committee.is_some() {
                    "at-finalization-time scores captured in member_performance_at_finalization"
                } else {
                    "legacy record - members list not available, scores not captured"
                },
            }))
            .into_response();
        }
        // Legacy fallback
        return Json(serde_json::json!({
            "canonical": canonical,
            "size": record.analysis_committee_size,
            "seed": record.analysis_selection_seed,
            "effective_size": record.analysis_effective_size,
            "mandatory_contributed": record.analysis_mandatory_contributed,
            "note": "no committee data; very old record"
        }))
        .into_response();
    }

    Json(serde_json::json!({"error": "no committee info for package"})).into_response()
}

// POST /v1/operator/packages/:canonical/intelligence/generate
async fn generate_package_intelligence(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    if !crate::intelligence::intelligence_enabled() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "CREG_INTELLIGENCE_ENABLED is not set on this node"
            })),
        )
            .into_response();
    }

    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let (record, data_dir) = {
        let s = state.read().await;
        let Some(record) = s.chain.get_package(&canonical).ok().flatten() else {
            return not_found(format!("Package not found: {}", canonical));
        };
        (record, s.config.data_dir.clone())
    };

    // Generated by creg-agent-runner (Zone 4); the operator route keeps the
    // full report.
    match crate::intelligence::generate_and_store(&record, &data_dir).await {
        Ok(report) => Json(serde_json::json!({
            "canonical": canonical,
            "status": report.status,
            "report": report,
        }))
        .into_response(),
        Err(error) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

// POST /v1/packages
async fn submit_package(
    State(state): State<SharedState>,
    Extension(p2p_handle): Extension<crate::p2p::P2PHandle>,
    Extension(_event_bus): Extension<events::EventBus>,
    Json(request): Json<PublishRequest>,
) -> Response {
    let canonical = request.id.canonical();
    tracing::info!("Publish request: {}", canonical);

    let gossip_req = common::GossipMessage::PublishRequest(request.clone());
    let receipt = match crate::package_admission::admit_publish_request(
        &state,
        request.clone(),
        crate::package_admission::AdmissionOptions {
            surface: crate::package_admission::AdmissionSurface::Rest,
            verify_publisher_auth: true,
        },
    )
    .await
    {
        Ok(receipt) => receipt,
        Err(error) => return rest_admission_error(error),
    };

    // ── 3. Broadcast to P2P network ───────────────────────────────────────────
    let _ = p2p_handle
        .sender
        .send(crate::p2p::P2PCommand::Broadcast {
            topic: "creg/v1/submissions".into(),
            data: serde_json::to_vec(&gossip_req).unwrap_or_default(),
        })
        .await;
    tracing::info!(
        "{} added to pending pool ({} pending)",
        receipt.canonical,
        receipt.pending_count
    );

    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "status":    "accepted",
            "canonical": receipt.canonical,
            "message":   "Package submitted. Validator pipeline will pick it up shortly."
        })),
    )
        .into_response()
}

fn rest_admission_error(error: crate::package_admission::AdmissionError) -> Response {
    use crate::package_admission::{AdmissionError, PublisherAdmissionError};
    tracing::error!("E2E DEBUG: Admission rejected: {:?}", error);

    let status = match &error {
        AdmissionError::InvalidPackageId(_)
        | AdmissionError::InvalidPublisherSignature(_)
        | AdmissionError::ShieldedPublishDisabled(_)
        | AdmissionError::Scanner(
            crate::admission_scan::AdmissionScanError::Rejected { .. }
            | crate::admission_scan::AdmissionScanError::ContentHashMismatch { .. },
        )
        | AdmissionError::Publisher(PublisherAdmissionError::InvalidAddress(_)) => {
            StatusCode::BAD_REQUEST
        }
        AdmissionError::Publisher(PublisherAdmissionError::Unstaked(_))
        | AdmissionError::Revoked(_) => StatusCode::FORBIDDEN,
        AdmissionError::Publisher(PublisherAdmissionError::Unavailable(_))
        | AdmissionError::CertifiedCommitteeRequired(_)
        | AdmissionError::Scanner(
            crate::admission_scan::AdmissionScanError::RulesUnavailable
            | crate::admission_scan::AdmissionScanError::IpfsFetch { .. }
            | crate::admission_scan::AdmissionScanError::ExtractionFailed { .. },
        ) => StatusCode::SERVICE_UNAVAILABLE,
        AdmissionError::Scanner(crate::admission_scan::AdmissionScanError::PayloadTooLarge {
            ..
        }) => StatusCode::PAYLOAD_TOO_LARGE,
        AdmissionError::AlreadyVerified(_)
        | AdmissionError::AlreadyPending(_)
        | AdmissionError::NamespaceOwned(_) => StatusCode::CONFLICT,
        AdmissionError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };

    (
        status,
        Json(ErrorResponse {
            error: error.to_string(),
        }),
    )
        .into_response()
}

// POST /v1/packages/:canonical/revoke
//
// Security: the caller MUST be either a registered validator or the original
// publisher of the package.  They prove their identity by signing the message
// `"{canonical}:revoke:{reason}"` with their Ed25519 key.
#[derive(Deserialize)]
struct RevokeReq {
    reason: String,
    /// Hex-encoded Ed25519 public key of the revoker.
    revoker_pubkey: String,
    /// Hex-encoded Ed25519 signature of `"{canonical}:revoke:{reason}"`.
    signature: String,
    #[serde(default)]
    signature_version: u8,
    #[serde(default)]
    chain_id: Option<String>,
    #[serde(default)]
    genesis_hash: Option<String>,
    /// ADR-017 §10.11: the revoker's ML-DSA-44 key and signature half, for
    /// a hybrid revocation (signature version 1).
    #[serde(default)]
    revoker_pq_pubkey: Option<String>,
    #[serde(default)]
    pq_signature: Option<String>,
}

async fn revoke_package(
    State(state): State<SharedState>,
    Extension(_event_bus): Extension<EventBus>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Extension(p2p_handle): Extension<crate::p2p::P2PHandle>,
    Path(canonical): Path<String>,
    Json(req): Json<RevokeReq>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();

    // ── 1. Verify the Ed25519 or hybrid signature ─────────────────────────────
    if req.signature_version > 1
        || (req.signature_version == 1 && (req.chain_id.is_none() || req.genesis_hash.is_none()))
    {
        return bad_request("Chain-bound revocation requires its chain ID and genesis hash");
    }
    let (chain_id, genesis_hash, is_validator_node, policy) = {
        let s = state.read().await;
        let genesis = match s.chain.get_block_by_height(0) {
            Ok(Some(block)) => block.hash(),
            _ => return server_err("Canonical genesis is unavailable".to_owned()),
        };
        let next_height = s.chain.tip_height().unwrap_or(0).saturating_add(1);
        (
            s.config.chain_id.clone(),
            genesis,
            s.config.is_validator,
            s.config.publisher_signature_policy_at(next_height),
        )
    };
    let proof = common::SignedRevocationRequest {
        chain_id: req.chain_id.clone().unwrap_or(chain_id),
        genesis_hash: req.genesis_hash.clone().unwrap_or(genesis_hash),
        package_canonical: canonical.clone(),
        reason: req.reason.clone(),
        revoker_pubkey: req.revoker_pubkey.clone(),
        signature: req.signature.clone(),
        signature_version: req.signature_version,
        revoker_pq_pubkey: req.revoker_pq_pubkey.clone(),
        pq_signature: req.pq_signature.clone(),
    };
    // Chain state may also bind the revoker to an ML-DSA-44 key; block
    // validation checks that binding.
    let sig_valid = proof.verify_signature_with_policy(policy, None);

    if let Err(e) = sig_valid {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: format!("Invalid revocation signature: {}", e),
            }),
        )
            .into_response();
    }

    let (is_authorised, package_record) = {
        let s = state.read().await;

        let is_validator = s.validator_set.validators.iter().any(|v| {
            v.pubkey == req.revoker_pubkey && common::validator_status_is_active(&v.status)
        });
        let package_record = match s.chain.get_package(&canonical) {
            Ok(record) => record,
            Err(e) => return server_err(e.to_string()),
        };
        let is_publisher = package_record
            .as_ref()
            .map(|r| r.publisher_pubkey == req.revoker_pubkey)
            .unwrap_or(false);

        (is_validator || is_publisher, package_record)
    };

    if !is_authorised {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: format!(
                    "Revoker pubkey {} is not a registered validator or the original publisher of {}",
                    &req.revoker_pubkey[..req.revoker_pubkey.len().min(16)],
                    canonical
                ),
            }),
        )
            .into_response();
    }

    // ── 3. Queue the revocation transaction ───────────────────────────────────
    match package_record {
        Some(record) => {
            let tx = crate::revocation_gossip::transaction(&proof, &record.content_hash);
            match crate::revocation_gossip::admit(&state, &proof).await {
                Ok(false) => {
                    return Json(serde_json::json!({ "status": "already_committed",
                    "message": "Package is already revoked on the canonical chain" }))
                    .into_response()
                }
                Ok(true) => {}
                Err(error) => return bad_request(format!("Revocation was not admitted: {error}")),
            }
            if is_validator_node && tx_sender.send(tx).await.is_err() {
                tracing::warn!(
                    "Revocation notification unavailable; durable producer queue retained"
                );
            }
            if let Err(error) = crate::revocation_gossip::broadcast(&p2p_handle, proof).await {
                tracing::warn!(%error, "Revocation delivery deferred; durable signed proof retained");
            }
            tracing::info!(
                canonical = %canonical,
                revoker = %&req.revoker_pubkey[..req.revoker_pubkey.len().min(16)],
                reason = %req.reason,
                "Package revocation queued"
            );
            Json(serde_json::json!({
                "status": "queued",
                "message": "Revocation will be included in the next block",
                "revoked_by": req.revoker_pubkey,
            }))
            .into_response()
        }
        None => not_found(format!("Package not found: {}", canonical)),
    }
}

// GET /v1/packages/:canonical/proof  (light-client SPV proof)
async fn get_proof(State(state): State<SharedState>, Path(canonical): Path<String>) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;

    match crate::proof::build_proof(
        &canonical,
        &s.chain,
        &s.validator_set_bootstrap,
        &s.config.data_dir,
    ) {
        Ok(Some(proof)) => Json(proof).into_response(),
        Ok(None) => not_found(format!("No proof available for: {}", canonical)),
        Err(e) => server_err(e.to_string()),
    }
}

// Transparency-log endpoints deliberately expose unsigned data only. Clients
// must require a configured, independently witnessed SignedTreeHead before
// treating a returned proof as install-eligible.
async fn get_transparency_head(
    State(state): State<SharedState>,
    Path(log_id): Path<String>,
) -> Response {
    let state = state.read().await;
    match state.chain.transparency_tree_head(&log_id) {
        Ok(Some(head)) => Json(head).into_response(),
        Ok(None) => not_found(format!("No transparency tree head for log: {log_id}")),
        Err(error) => server_err(error.to_string()),
    }
}

fn transparency_log_signer(
) -> std::result::Result<Option<(String, common::crypto::SigningKey)>, String> {
    let Ok(raw) = std::env::var("CREG_TRANSPARENCY_LOG_KEY") else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    // ADR-017 §10.10: a 32-byte Ed25519 seed, or a v2 hybrid key file whose
    // heads then carry hybrid signatures for clients that pin its key.
    let key = common::keyfile::signing_key_from_secret_text(&raw)
        .map_err(|error| format!("CREG_TRANSPARENCY_LOG_KEY is invalid: {error}"))?;
    let signer_id = std::env::var("CREG_TRANSPARENCY_LOG_SIGNER_ID")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "log-operator".into());
    Ok(Some((signer_id, key)))
}

/// Signed tree heads for witnesses. Unsigned GET /head stays monitoring-only.
async fn get_transparency_signed_head(
    State(state): State<SharedState>,
    Path(log_id): Path<String>,
) -> Response {
    let signer = match transparency_log_signer() {
        Ok(Some(signer)) => signer,
        Ok(None) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "signed tree heads are not enabled on this node",
                    "install_eligible": false,
                    "note": "Unsigned GET /head is monitoring only. Set CREG_TRANSPARENCY_LOG_KEY on the log operator to emit SignedTreeHead for witnesses.",
                })),
            )
                .into_response();
        }
        Err(error) => return server_err(error),
    };
    let state = state.read().await;
    match state.chain.transparency_tree_head(&log_id) {
        Ok(Some(head)) => {
            let (signer_id, key) = signer;
            Json(sign_tree_head(head, signer_id, &key)).into_response()
        }
        Ok(None) => not_found(format!("No transparency tree head for log: {log_id}")),
        Err(error) => server_err(error.to_string()),
    }
}

async fn get_transparency_inclusion_proof(
    State(state): State<SharedState>,
    Path((log_id, sequence)): Path<(String, u64)>,
) -> Response {
    let state = state.read().await;
    match state.chain.transparency_inclusion_proof(&log_id, sequence) {
        Ok(proof) => Json(proof).into_response(),
        Err(error) => not_found(error.to_string()),
    }
}

async fn get_transparency_consistency_proof(
    State(state): State<SharedState>,
    Path((log_id, tree_size)): Path<(String, u64)>,
) -> Response {
    let state = state.read().await;
    match state
        .chain
        .transparency_consistency_proof(&log_id, tree_size)
    {
        Ok(proof) => Json(proof).into_response(),
        Err(error) => not_found(error.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct TransparencySubjectQuery {
    #[serde(default)]
    subject: String,
}

// Subject lookup returns an unsigned head plus inclusion. Clients must still
// require independently distributed witnessed SignedTreeHeads before install.
async fn get_transparency_latest_event(
    State(state): State<SharedState>,
    Path(log_id): Path<String>,
    Query(query): Query<TransparencySubjectQuery>,
) -> Response {
    if query.subject.trim().is_empty() {
        return bad_request("query parameter subject is required");
    }
    let state = state.read().await;
    match state
        .chain
        .transparency_latest_event_for_subject(&log_id, &query.subject)
    {
        Ok(Some(event)) => {
            match state
                .chain
                .transparency_inclusion_proof(&log_id, event.sequence)
            {
                Ok(inclusion) => match state.chain.transparency_tree_head(&log_id) {
                    Ok(Some(head)) => Json(serde_json::json!({
                        "event": event,
                        "inclusion": inclusion,
                        "head": head,
                        "install_eligible": false,
                        "note": "Unsigned head for monitoring only. Clients must require a witnessed SignedTreeHead before install.",
                    }))
                    .into_response(),
                    Ok(None) => not_found(format!("No transparency tree head for log: {log_id}")),
                    Err(error) => server_err(error.to_string()),
                },
                Err(error) => not_found(error.to_string()),
            }
        }
        Ok(None) => not_found(format!(
            "No transparency event for subject '{}' in log {log_id}",
            query.subject
        )),
        Err(error) => server_err(error.to_string()),
    }
}

/// Serialize a Block to JSON with top-level `hash` and `finalized` fields injected.
/// `Block` only stores `header` + `transactions`; the hash is computed on-the-fly
/// via `block.hash()`.  Clients (explorer, TUI) expect a `hash` field in the response.
///
/// Every block returned from the chain store is, by definition, finalized —
/// it was either the genesis block or survived PBFT consensus. We inject
/// `finalized: true` so the UI never labels stored blocks as "Pending".
fn block_to_json(b: &common::Block) -> serde_json::Value {
    let mut v = serde_json::to_value(b).unwrap_or_default();
    if let serde_json::Value::Object(ref mut map) = v {
        map.insert("hash".into(), serde_json::Value::String(b.hash()));
        map.insert("finalized".into(), serde_json::Value::Bool(true));
    }
    v
}

// GET /v1/blocks/:height
async fn get_block_by_height(
    State(state): State<SharedState>,
    Path(height): Path<u64>,
) -> Response {
    let s = state.read().await;
    match s.chain.get_block_by_height(height) {
        Ok(Some(b)) => Json(block_to_json(&b)).into_response(),
        Ok(None) => not_found(format!("No block at height {}", height)),
        Err(e) => server_err(e.to_string()),
    }
}

// GET /v1/blocks/hash/:hash
async fn get_block_by_hash(State(state): State<SharedState>, Path(hash): Path<String>) -> Response {
    let s = state.read().await;
    match s.chain.get_block_by_hash(&hash) {
        Ok(Some(b)) => Json(block_to_json(&b)).into_response(),
        Ok(None) => not_found(format!("No block with hash {}", hash)),
        Err(e) => server_err(e.to_string()),
    }
}

// GET /v1/blocks?offset=0&limit=20
//     /v1/blocks?before_height=H&limit=20  — cursor: heights < H
//     /v1/blocks?after_height=H&limit=20   — cursor: heights > H
//
// Returns blocks in descending height order (newest first).
// limit is capped at 100 to prevent large response payloads.
// Response includes X-Total-Height for UI pagination.
#[derive(Deserialize)]
struct ListBlocksParams {
    offset: Option<u64>,
    limit: Option<u64>,
    before_height: Option<u64>,
    after_height: Option<u64>,
}

async fn list_blocks_paginated(
    State(state): State<SharedState>,
    Query(params): Query<ListBlocksParams>,
) -> Response {
    let limit = params.limit.unwrap_or(20).min(100);

    let s = state.read().await;
    let tip = match s.chain.tip_height() {
        Ok(h) => h,
        Err(e) => return server_err(format!("Failed to read tip height: {}", e)),
    };

    // Cursor mode takes precedence over offset.
    let (offset, next_before, next_after) = if let Some(before) = params.before_height {
        // Blocks strictly below `before`, newest first → start at before-1.
        let start = before.saturating_sub(1);
        let computed_offset = tip.saturating_sub(start);
        let next_before = start.saturating_sub(limit.saturating_sub(1));
        (computed_offset, Some(next_before), None)
    } else if let Some(after) = params.after_height {
        // Blocks strictly above `after`, newest first → tip down to after+1.
        if after >= tip {
            (0, None, Some(after))
        } else {
            let window_top = tip.min(after.saturating_add(limit));
            let computed_offset = tip.saturating_sub(window_top);
            (computed_offset, None, Some(window_top))
        }
    } else {
        (params.offset.unwrap_or(0), None, None)
    };

    match s.chain.list_blocks(offset, limit) {
        Ok(mut blocks) => {
            blocks.retain(|b| {
                params.before_height.is_none_or(|h| b.header.height < h)
                    && params.after_height.is_none_or(|h| b.header.height > h)
            });
            let mut next_before_height = next_before;
            if next_before_height.is_none() && params.before_height.is_some() {
                next_before_height = blocks.last().map(|b| b.header.height);
            }

            let builder = axum::http::Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .header("X-Total-Height", tip.to_string())
                .header("X-Offset", offset.to_string())
                .header("X-Limit", limit.to_string());

            let blocks_with_hash: Vec<serde_json::Value> =
                blocks.iter().map(block_to_json).collect();
            let body = serde_json::json!({
                "blocks": blocks_with_hash,
                "tip_height": tip,
                "offset": offset,
                "limit": limit,
                "next_before_height": next_before_height,
                "next_after_height": next_after,
            });

            builder
                .body(axum::body::Body::from(
                    serde_json::to_vec(&body).unwrap_or_default(),
                ))
                .unwrap_or_else(|_| server_err("Response build error"))
        }
        Err(e) => server_err(format!("Failed to list blocks: {}", e)),
    }
}

// GET /v1/transactions/:canonical
//
// Searches on-chain blocks for a transaction matching the given canonical ID
// (e.g., "npm/express@4.18.0").  Returns the transaction plus the block height
// and hash it was included in.  Scans the most recent 200 blocks.
async fn get_transaction(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;

    // Scan recent blocks for a matching transaction.
    let blocks = match s.chain.list_blocks(0, 200) {
        Ok(b) => b,
        Err(e) => return server_err(format!("Failed to read blocks: {}", e)),
    };

    for block in &blocks {
        for tx in &block.transactions {
            let tx_canonical = match tx {
                common::Transaction::Publish(record) => record.id.canonical(),
                common::Transaction::PublishAuthorizedV1 { record, .. } => record.id.canonical(),
                common::Transaction::Revoke {
                    package_canonical, ..
                } => package_canonical.clone(),
                common::Transaction::RevokeV2 { request, .. } => request.package_canonical.clone(),
                common::Transaction::Slash { validator_id, .. } => validator_id.clone(),
                common::Transaction::ValidatorJoin { validator_id, .. } => validator_id.clone(),
                common::Transaction::ValidatorLeave { validator_id } => validator_id.clone(),
                common::Transaction::RotatePublisherKey {
                    canonical_prefix, ..
                } => canonical_prefix.clone(),
                common::Transaction::NamespaceLifecycle(event) => event.namespace.clone(),
                common::Transaction::NamespaceLifecycleV2(event) => event.namespace.clone(),
                common::Transaction::QuarantineV1 { record, .. } => record.id.canonical(),
                common::Transaction::QuarantineResolutionV1 {
                    package_canonical, ..
                } => package_canonical.clone(),
            };

            if tx_canonical == canonical {
                return Json(serde_json::json!({
                    "transaction": tx,
                    "block_height": block.header.height,
                    "block_hash": block.hash(),
                }))
                .into_response();
            }
        }
    }

    not_found(format!("Transaction not found: {}", canonical))
}

// POST /v1/blocks/announce
//
// The proposer proves identity by signing `"{block_hash}:{height}"` with their
// Ed25519 key.  The key must belong to a registered validator.  This prevents
// anonymous nodes from injecting fake block announcements.
#[derive(Deserialize)]
struct BlockAnnounceReq {
    /// Height of the announced block.
    height: u64,
    /// Hex-encoded SHA-256 block hash.
    block_hash: String,
    /// Validator ID of the proposer.
    proposer: String,
    /// Hex-encoded Ed25519 public key of the proposer.
    proposer_pubkey: String,
    /// Hex-encoded Ed25519 signature of `"{block_hash}:{height}"`.
    signature: String,
}

async fn receive_block_announcement(
    State(state): State<SharedState>,
    Json(ann): Json<BlockAnnounceReq>,
) -> impl IntoResponse {
    use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

    // ── 1. Verify Ed25519 signature ───────────────────────────────────────────
    let sig_msg = format!("{}:{}", ann.block_hash, ann.height);
    let sig_valid: Result<(), _> = (|| {
        let pk_bytes = hex::decode(&ann.proposer_pubkey)
            .map_err(|_| anyhow::anyhow!("proposer_pubkey is not valid hex"))?;
        let vk = PublicKey::from_bytes(SignatureScheme::Ed25519, &pk_bytes)
            .map_err(|_| anyhow::anyhow!("proposer_pubkey is not a valid Ed25519 key"))?;
        let sig_bytes = hex::decode(&ann.signature)
            .map_err(|_| anyhow::anyhow!("signature is not valid hex"))?;
        let sig = Signature::from_bytes(SignatureScheme::Ed25519, &sig_bytes)
            .map_err(|_| anyhow::anyhow!("signature is not a valid Ed25519 signature"))?;
        vk.verify(sig_msg.as_bytes(), &sig, VerifyMode::Strict)
            .map_err(|_| anyhow::anyhow!("Signature verification failed"))
    })();

    if let Err(e) = sig_valid {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": format!("Invalid proposer signature: {}", e) })),
        )
            .into_response();
    }

    // ── 2. Proposer must be a registered validator ────────────────────────────
    let s = state.read().await;
    let is_validator = s
        .validator_set
        .validators
        .iter()
        .any(|v| v.pubkey == ann.proposer_pubkey);

    if !is_validator {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!(
                    "Proposer pubkey {} is not a registered validator",
                    &ann.proposer_pubkey[..ann.proposer_pubkey.len().min(16)]
                )
            })),
        )
            .into_response();
    }

    tracing::debug!(
        proposer = %ann.proposer,
        height = ann.height,
        hash = %&ann.block_hash[..ann.block_hash.len().min(12)],
        "Block announcement accepted"
    );
    Json(serde_json::json!({ "status": "noted" })).into_response()
}

// GET /v1/publishers/:pubkey
async fn get_publisher(State(state): State<SharedState>, Path(pubkey): Path<String>) -> Response {
    let s = state.read().await;
    match s.publisher_index.get(&pubkey) {
        Some(stats) => Json(stats.clone()).into_response(),
        None => not_found(format!("Publisher not found: {}", pubkey)),
    }
}

// ─── Address endpoints ────────────────────────────────────────────────────────
//
// EVM addresses surface in multiple places: as validator evm_address, as block
// proposer_id, and as revoker_by in Revoke txs.  These handlers aggregate
// across those for per-address profile and transaction-history views.

const ADDRESS_DEFAULT_SCAN_BLOCKS: u64 = 500;
const ADDRESS_MAX_SCAN_BLOCKS: u64 = 5000;

fn is_evm_address_like(s: &str) -> bool {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    stripped.len() == 40 && stripped.chars().all(|c| c.is_ascii_hexdigit())
}

fn tx_kind_label(tx: &Transaction) -> &'static str {
    match tx {
        Transaction::Publish(_) => "publish",
        Transaction::PublishAuthorizedV1 { .. } => "publish-authorized-v1",
        Transaction::Revoke { .. } => "revoke",
        Transaction::RevokeV2 { .. } => "revoke-v2",
        Transaction::Slash { .. } => "slash",
        Transaction::ValidatorJoin { .. } => "validator-join",
        Transaction::ValidatorLeave { .. } => "validator-leave",
        Transaction::RotatePublisherKey { .. } => "rotate-key",
        Transaction::NamespaceLifecycle(_) => "namespace-lifecycle",
        Transaction::NamespaceLifecycleV2(_) => "namespace-lifecycle-v2",
        Transaction::QuarantineV1 { .. } => "quarantine-v1",
        Transaction::QuarantineResolutionV1 { .. } => "quarantine-resolution-v1",
    }
}

fn tx_canonical(tx: &Transaction) -> Option<String> {
    match tx {
        Transaction::Publish(rec) => Some(rec.id.canonical()),
        Transaction::PublishAuthorizedV1 { record, .. } => Some(record.id.canonical()),
        Transaction::QuarantineV1 { record, .. } => Some(record.id.canonical()),
        Transaction::QuarantineResolutionV1 {
            package_canonical, ..
        } => Some(package_canonical.clone()),
        Transaction::Revoke {
            package_canonical, ..
        } => Some(package_canonical.clone()),
        Transaction::RevokeV2 { request, .. } => Some(request.package_canonical.clone()),
        Transaction::RotatePublisherKey {
            canonical_prefix, ..
        } => Some(canonical_prefix.clone()),
        Transaction::NamespaceLifecycle(event) => Some(event.namespace.clone()),
        Transaction::NamespaceLifecycleV2(event) => Some(event.namespace.clone()),
        _ => None,
    }
}

/// True if the given tx references `addr` (case-insensitive) in any role.
fn tx_touches_address(tx: &Transaction, addr: &str) -> bool {
    match tx {
        Transaction::Revoke { revoked_by, .. } => revoked_by.to_ascii_lowercase() == addr,
        Transaction::RevokeV2 { request, .. } => request.revoker_pubkey.eq_ignore_ascii_case(addr),
        Transaction::Slash { validator_id, .. } => validator_id.to_ascii_lowercase() == addr,
        Transaction::ValidatorJoin { validator_id, .. } => {
            validator_id.to_ascii_lowercase() == addr
        }
        Transaction::ValidatorLeave { validator_id } => validator_id.to_ascii_lowercase() == addr,
        Transaction::PublishAuthorizedV1 { authorization, .. } => {
            authorization.publisher_address.eq_ignore_ascii_case(addr)
        }
        Transaction::NamespaceLifecycleV2(event) => event.next_controller_evm_address == addr,
        // Publish / ownership lifecycle events use Ed25519 pubkeys, not EVM addresses — skip here.
        _ => false,
    }
}

// GET /v1/addresses/:address
async fn get_address(State(state): State<SharedState>, Path(address): Path<String>) -> Response {
    if !is_evm_address_like(&address) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Not a valid EVM address: {}", address),
            }),
        )
            .into_response();
    }
    let normalized = address.to_ascii_lowercase();
    let s = state.read().await;

    let registration = s
        .validator_registrations
        .get(&normalized)
        .cloned()
        .map(|r| serde_json::to_value(&r).unwrap_or(serde_json::Value::Null));

    let active = s
        .validator_set
        .validators
        .iter()
        .find(|v| v.eth_address.eq_ignore_ascii_case(&normalized))
        .cloned();

    let scan = ADDRESS_DEFAULT_SCAN_BLOCKS;
    let blocks = s.chain.list_blocks(0, scan).unwrap_or_default();
    let scanned_blocks = blocks.len() as u64;

    let mut blocks_proposed = 0u32;
    let mut tx_count = 0u32;
    let proposer_id = active
        .as_ref()
        .map(|v| v.id.as_str())
        .unwrap_or(&normalized);
    for b in &blocks {
        if b.header.proposer_id.eq_ignore_ascii_case(proposer_id) {
            blocks_proposed += 1;
        }
        for tx in &b.transactions {
            if tx_touches_address(tx, &normalized)
                || active.as_ref().is_some_and(|v| {
                    tx_touches_address(tx, &v.id.to_ascii_lowercase())
                        || tx_touches_address(tx, &v.pubkey.to_ascii_lowercase())
                })
            {
                tx_count += 1;
            }
        }
    }

    Json(serde_json::json!({
        "address": normalized,
        "is_validator": registration.is_some() || active.is_some(),
        "is_active_validator": active.is_some(),
        "validator": registration,
        "active_status": active.as_ref().map(|v| v.status.clone()),
        "stake": active.as_ref().map(|v| v.stake.to_string()),
        "stake_unit": "CREG",
        "node_id": active.as_ref().map(|v| v.id.clone()),
        "reputation": active.as_ref().map(|v| v.reputation),
        "blocks_proposed": blocks_proposed,
        "tx_count": tx_count,
        "scanned_blocks": scanned_blocks,
    }))
    .into_response()
}

// GET /v1/addresses/:address/transactions
#[derive(Deserialize)]
struct AddressTxParams {
    limit: Option<usize>,
    scan: Option<u64>,
}

async fn get_address_transactions(
    State(state): State<SharedState>,
    Path(address): Path<String>,
    Query(params): Query<AddressTxParams>,
) -> Response {
    if !is_evm_address_like(&address) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Not a valid EVM address: {}", address),
            }),
        )
            .into_response();
    }
    let normalized = address.to_ascii_lowercase();
    let limit = params.limit.unwrap_or(50).min(500);
    let scan = params
        .scan
        .unwrap_or(ADDRESS_DEFAULT_SCAN_BLOCKS)
        .min(ADDRESS_MAX_SCAN_BLOCKS);

    let s = state.read().await;
    let blocks = s.chain.list_blocks(0, scan).unwrap_or_default();
    let scanned_blocks = blocks.len() as u64;

    let mut results: Vec<serde_json::Value> = Vec::new();
    let active = s
        .validator_set
        .validators
        .iter()
        .find(|v| v.eth_address.eq_ignore_ascii_case(&normalized));
    let proposer_id = active.map(|v| v.id.as_str()).unwrap_or(&normalized);
    for b in &blocks {
        let block_hash = b.hash();
        let ts = b.header.timestamp.to_rfc3339();
        let proposer_match = b.header.proposer_id.eq_ignore_ascii_case(proposer_id);
        if proposer_match {
            results.push(serde_json::json!({
                "block_height": b.header.height,
                "block_hash": block_hash,
                "tx_index": 0,
                "kind": "propose",
                "canonical": serde_json::Value::Null,
                "timestamp": ts,
            }));
        }
        for (idx, tx) in b.transactions.iter().enumerate() {
            if tx_touches_address(tx, &normalized)
                || active.is_some_and(|v| {
                    tx_touches_address(tx, &v.id.to_ascii_lowercase())
                        || tx_touches_address(tx, &v.pubkey.to_ascii_lowercase())
                })
            {
                results.push(serde_json::json!({
                    "block_height": b.header.height,
                    "block_hash": block_hash,
                    "tx_index": idx,
                    "kind": tx_kind_label(tx),
                    "canonical": tx_canonical(tx),
                    "timestamp": ts,
                }));
            }
        }
        if results.len() >= limit {
            break;
        }
    }
    results.truncate(limit);

    Json(serde_json::json!({
        "address": normalized,
        "transactions": results,
        "scanned_blocks": scanned_blocks,
        "total": results.len(),
    }))
    .into_response()
}

// GET /v1/validators/:address
async fn get_validator_profile(
    State(state): State<SharedState>,
    Path(address): Path<String>,
) -> Response {
    let normalized = address.to_ascii_lowercase();
    let s = state.read().await;

    // Support either EVM address or node id for lookup
    let active = s
        .validator_set
        .validators
        .iter()
        .find(|v| {
            v.eth_address.eq_ignore_ascii_case(&normalized)
                || v.id.eq_ignore_ascii_case(&normalized)
        })
        .cloned();
    let certified = s
        .chain
        .tip_height()
        .ok()
        .and_then(|tip| {
            crate::validator_set_history::verification_set_at(
                &s.config.data_dir,
                tip.saturating_add(1),
                &s.validator_set_bootstrap,
            )
            .ok()
        })
        .and_then(|authority| {
            authority.validators.into_iter().find(|validator| {
                common::validator_status_is_active(&validator.status)
                    && (validator.eth_address.eq_ignore_ascii_case(&normalized)
                        || validator.id.eq_ignore_ascii_case(&normalized))
            })
        });
    let registration = s
        .validator_registrations
        .get(&normalized)
        .or_else(|| {
            certified.as_ref().and_then(|validator| {
                s.validator_registrations
                    .get(&validator.eth_address.to_ascii_lowercase())
            })
        })
        .cloned();
    let registration_conflict =
        registration
            .as_ref()
            .zip(certified.as_ref())
            .is_some_and(|(registration, validator)| {
                let identity = registration.identity.normalized();
                identity.node_id != validator.id
                    || !identity
                        .ed25519_pubkey
                        .eq_ignore_ascii_case(&validator.pubkey)
                    || !identity
                        .evm_address
                        .eq_ignore_ascii_case(&validator.eth_address)
            });
    let active = certified.clone().or(active);

    if registration.is_none() && active.is_none() {
        return not_found(format!("Validator not found: {}", address));
    }

    let (stake, reputation, status, in_active_set, performance_score, contribution_count) =
        match active.as_ref() {
            Some(v) => (
                v.stake.to_string(),
                v.reputation,
                v.status.clone(),
                true,
                v.performance_score,
                v.contribution_count,
            ),
            None => (
                registration
                    .as_ref()
                    .map(|r| r.stake.to_string())
                    .unwrap_or_default(),
                registration.as_ref().map(|r| r.reputation).unwrap_or(0),
                registration
                    .as_ref()
                    .map(|r| r.status.clone())
                    .unwrap_or_else(|| "unknown".to_string()),
                false,
                0u32,
                0u32,
            ),
        };

    let blocks = s.chain.list_blocks(0, 500).unwrap_or_default();
    let proposer_id = active
        .as_ref()
        .map(|v| v.id.as_str())
        .unwrap_or(&normalized);
    let recent_proposals: Vec<serde_json::Value> = blocks
        .iter()
        .filter(|b| b.header.proposer_id.eq_ignore_ascii_case(proposer_id))
        .take(25)
        .map(block_to_json)
        .collect();

    Json(serde_json::json!({
        "address": normalized,
        "registration": registration,
        "certified_membership": certified.as_ref().map(|validator| serde_json::json!({
            "node_id": validator.id,
            "evm_address": validator.eth_address,
            "ed25519_pubkey": validator.pubkey,
            "stake_creg": validator.stake,
            // ADR-017: the certified ML-DSA-44 key, once enrolled.
            "pq_pubkey": validator.pq_pubkey,
        })),
        "registration_conflict": registration_conflict,
        "in_active_set": in_active_set,
        "stake": stake,
        "stake_unit": "CREG",
        "reputation": reputation,
        "status": status,
        "performance_score": performance_score,
        "contribution_count": contribution_count,
        "recent_proposals": recent_proposals,
        "scanned_blocks": blocks.len(),
        "proposal_limit": 25,
        "node_id": active.as_ref().map(|v| v.id.clone()),
        "eth_address": active.as_ref().map(|v| v.eth_address.clone()),
        "pubkey": active.as_ref().map(|v| v.pubkey.clone()),
        "incentives": {
            "validator_rewards_contract": s.config.validator_rewards_addr.clone(),
            "treasury_addr": s.config.treasury_addr.clone(),
            "treasury_balance": s.treasury_balance,
            "total_rewards_distributed": s.total_rewards_distributed,
            "rewards_pool_balance": s.rewards_pool_balance,
            "last_refresh": s.last_incentives_refresh,
            "performance_score": performance_score,
            "contribution_count": contribution_count,
            "note": "See §9.12 in CREG_SYSTEM_WORKFLOW.md: rewards emitted via L1 distributeWorkRewards on Verified (base 0.00001 CREG + bonuses). performance_score feeds future mandatory committee selection. Treasury is the funding source (governance mints)."
        },
        "note": "performance_score reflects observed analysis reliability (higher = better resources/performance for mandatory committees). Full reward/points math and flows in workflow §9.12."
    }))
    .into_response()
}

// GET /v1/pending
async fn list_pending(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    Json(serde_json::json!({
        "count":    s.pending_pool.len(),
        "packages": s.pending_pool.all_canonicals()
    }))
}

// ─── Search endpoint ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct SearchParams {
    q: String,
}

#[derive(Serialize)]
struct SearchMatch {
    kind: &'static str,
    href: String,
    title: String,
    subtitle: String,
}

/// GET /v1/search?q=<query>
///
/// Smart-classifies the query string and returns matching entities:
///  - All digits → block by height
///  - 0x + 40 hex → EVM address (check validator set)
///  - 0x + 64 hex → try block by hash, then transaction
///  - Contains '@' → package canonical
///  - Otherwise → scan package names, validator aliases
async fn search_handler(
    State(state): State<SharedState>,
    Query(params): Query<SearchParams>,
) -> Response {
    let q = params.q.trim().to_string();
    if q.is_empty() {
        return Json(serde_json::json!({ "matches": Vec::<serde_json::Value>::new() }))
            .into_response();
    }

    let s = state.read().await;
    let mut matches: Vec<SearchMatch> = Vec::new();
    const MAX_RESULTS: usize = 10;

    // 1. All digits → block height
    if q.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(height) = q.parse::<u64>() {
            if let Ok(Some(_)) = s.chain.get_block_by_height(height) {
                matches.push(SearchMatch {
                    kind: "block",
                    href: format!("/block/{}", height),
                    title: format!("Block #{}", height),
                    subtitle: "Block by height".into(),
                });
            }
        }
    }

    // 2. 0x + 40 hex → EVM address
    let stripped = q.strip_prefix("0x").unwrap_or(&q);
    if stripped.len() == 40 && stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        let normalized = q.to_ascii_lowercase();
        matches.push(SearchMatch {
            kind: "address",
            href: format!("/address/{}", normalized),
            title: normalized.clone(),
            subtitle: "EVM address".into(),
        });
        // Check if it's a validator
        let clean = normalized
            .strip_prefix("0x")
            .unwrap_or(&normalized)
            .to_string();
        let is_validator = s.validator_registrations.contains_key(&normalized)
            || s.validator_registrations.contains_key(&clean)
            || s.validator_set
                .validators
                .iter()
                .any(|v| v.eth_address.eq_ignore_ascii_case(&normalized));
        if is_validator {
            matches.push(SearchMatch {
                kind: "validator",
                href: format!("/validator/{}", normalized),
                title: normalized.clone(),
                subtitle: "Validator".into(),
            });
        }
    }

    // 3. 0x + 64 hex → block hash or tx hash
    if stripped.len() == 64 && stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        let hash_lower = q.to_ascii_lowercase();
        if let Ok(Some(block)) = s.chain.get_block_by_hash(&hash_lower) {
            matches.push(SearchMatch {
                kind: "block",
                href: format!("/block/{}", block.header.height),
                title: format!("Block #{}", block.header.height),
                subtitle: format!("hash: {}…", &hash_lower[..16]),
            });
        }
    }

    // 4. Contains '@' → package canonical
    if q.contains('@') && !q.starts_with("0x") {
        if let Ok(Some(record)) = s.chain.get_package(&q) {
            let status_str = match &record.status {
                PackageStatus::Verified => "verified",
                PackageStatus::Pending => "pending",
                PackageStatus::Quarantined { .. } => "quarantined",
                PackageStatus::Revoked { .. } => "revoked",
            };
            matches.push(SearchMatch {
                kind: "package",
                href: format!("/package/{}", urlencoding::encode(&q)),
                title: record.id.canonical(),
                subtitle: format!("status: {}", status_str),
            });
        } else if s.pending_pool.contains(&q) {
            matches.push(SearchMatch {
                kind: "package",
                href: format!("/package/{}", urlencoding::encode(&q)),
                title: q.clone(),
                subtitle: "pending".into(),
            });
        }
    }

    // 5. Free text — search validator aliases and publisher index
    if matches.is_empty()
        || (!q.starts_with("0x") && !q.chars().all(|c| c.is_ascii_digit()) && !q.contains('@'))
    {
        let q_lower = q.to_ascii_lowercase();
        // Package names are the primary free-text search target. The scan is
        // bounded; direct canonical lookup above remains available for older
        // entries beyond this window.
        if let Ok((packages, _)) = s.chain.list_packages(0, 1000, None, None) {
            for record in packages {
                if matches.len() >= MAX_RESULTS {
                    break;
                }
                let canonical = record.id.canonical();
                if canonical.to_ascii_lowercase().contains(&q_lower)
                    && !matches.iter().any(|m| m.title == canonical)
                {
                    matches.push(SearchMatch {
                        kind: "package",
                        href: format!("/package/{}", urlencoding::encode(&canonical)),
                        title: canonical,
                        subtitle: "committed package".into(),
                    });
                }
            }
        }
        // Scan validator aliases
        for (key, reg) in s.validator_registrations.iter() {
            if matches.len() >= MAX_RESULTS {
                break;
            }
            if reg.alias.to_ascii_lowercase().contains(&q_lower) || key.contains(&q_lower) {
                let addr = key.clone();
                if !matches.iter().any(|m| m.href.contains(&addr)) {
                    matches.push(SearchMatch {
                        kind: "validator",
                        href: format!("/validator/{}", addr),
                        title: if reg.alias.is_empty() {
                            addr.clone()
                        } else {
                            reg.alias.clone()
                        },
                        subtitle: format!("validator: {}", addr),
                    });
                }
            }
        }
        // Scan publisher index
        for stats in s.publisher_index.all_stats() {
            if matches.len() >= MAX_RESULTS {
                break;
            }
            let pubkey = &stats.pubkey;
            if pubkey.to_ascii_lowercase().contains(&q_lower)
                && !matches.iter().any(|m| m.href.contains(pubkey))
            {
                matches.push(SearchMatch {
                    kind: "publisher",
                    href: format!("/publisher/{}", urlencoding::encode(pubkey)),
                    title: pubkey.clone(),
                    subtitle: "publisher".into(),
                });
            }
        }
    }

    matches.truncate(MAX_RESULTS);
    Json(serde_json::json!({ "matches": matches })).into_response()
}

// POST /v1/publishers/rotate-key
#[derive(Deserialize)]
pub struct RotateKeyRequest {
    pub canonical_prefix: String,
    pub old_pubkey: String,
    pub new_pubkey: String,
    pub sig_from_old: String,
    pub sig_from_new: String,
    /// Monotonic nonce — must be strictly greater than the publisher's last
    /// rotation nonce.  Prevents replay of old rotation requests.
    #[serde(default)]
    pub nonce: u64,
}

async fn rotate_publisher_key(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(req): Json<RotateKeyRequest>,
) -> Response {
    use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

    if let Err(error) = common::validate_namespace_prefix(&req.canonical_prefix) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Invalid canonical namespace prefix: {}", error),
            }),
        )
            .into_response();
    }

    // 1. Both keys authorize this exact namespace, successor key, and nonce.
    // Signing only the other key would permit replaying a legitimate rotation
    // across every namespace owned by the same publisher.
    let verify_sig = |pubkey_hex: &str, msg: &str, sig_hex: &str| -> anyhow::Result<()> {
        let pk_bytes = hex::decode(pubkey_hex)?;
        let sig_bytes = hex::decode(sig_hex)?;
        let vk = PublicKey::from_bytes(SignatureScheme::Ed25519, &pk_bytes)
            .map_err(|_| anyhow::anyhow!("bad pubkey"))?;
        let sig = Signature::from_bytes(SignatureScheme::Ed25519, &sig_bytes)
            .map_err(|_| anyhow::anyhow!("bad signature"))?;
        vk.verify(msg.as_bytes(), &sig, VerifyMode::Strict)
            .map_err(|_| anyhow::anyhow!("signature verification failed"))
    };

    let rotation_message = common::publisher_rotation_message(
        &req.canonical_prefix,
        &req.old_pubkey,
        &req.new_pubkey,
        req.nonce,
    );
    if let Err(e) = verify_sig(&req.old_pubkey, &rotation_message, &req.sig_from_old) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Invalid sig_from_old: {}", e),
            }),
        )
            .into_response();
    }
    if let Err(e) = verify_sig(&req.new_pubkey, &rotation_message, &req.sig_from_new) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Invalid sig_from_new: {}", e),
            }),
        )
            .into_response();
    }

    // 2. Replay protection: nonce must be strictly greater than the
    //    publisher's last rotation nonce, and timestamp must be recent.
    let now = chrono::Utc::now();
    {
        let s = state.read().await;
        let last_nonce = s
            .chain
            .publisher_rotation_nonce(&req.old_pubkey)
            .unwrap_or(0);
        if req.nonce <= last_nonce {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!(
                        "Rotation nonce {} must be > last nonce {}. Replay rejected.",
                        req.nonce, last_nonce
                    ),
                }),
            )
                .into_response();
        }

        // 2b. Time-lock: enforce a minimum cooldown between rotations to
        //     prevent rapid unauthorized rotation attacks.
        const ROTATION_COOLDOWN_SECS: i64 = 3600; // 1 hour
        if let Some(last_time) = s.chain.publisher_last_rotation_time(&req.old_pubkey) {
            let elapsed = now.signed_duration_since(last_time).num_seconds();
            if elapsed < ROTATION_COOLDOWN_SECS {
                let remaining = ROTATION_COOLDOWN_SECS - elapsed;
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(ErrorResponse {
                        error: format!(
                            "Key rotation cooldown: {} seconds remaining. Last rotation was {}s ago (minimum {}s).",
                            remaining, elapsed, ROTATION_COOLDOWN_SECS
                        ),
                    }),
                )
                    .into_response();
            }
        }
    }

    // 3. Verify old_pubkey owns at least one package matching the prefix.
    let has_match = state
        .read()
        .await
        .chain
        .has_publisher_for_prefix(&req.canonical_prefix, &req.old_pubkey);
    if !has_match {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: format!(
                    "old_pubkey does not own any package matching {}",
                    req.canonical_prefix
                ),
            }),
        )
            .into_response();
    }

    // 4. Queue the rotation transaction.
    let tx = common::Transaction::RotatePublisherKey {
        canonical_prefix: req.canonical_prefix.clone(),
        old_pubkey: req.old_pubkey.clone(),
        new_pubkey: req.new_pubkey.clone(),
        sig_from_old: req.sig_from_old.clone(),
        sig_from_new: req.sig_from_new.clone(),
        timestamp: now,
        nonce: req.nonce,
    };

    if let Err(error) = crate::finalized_tx::persist_and_notify(&state, &tx_sender, tx).await {
        return server_err(format!("Failed to persist key-rotation work: {}", error));
    }

    Json(serde_json::json!({
        "status": "queued",
        "message": "Key rotation will be included in the next block"
    }))
    .into_response()
}

// POST /v1/publisher/namespaces/lifecycle
//
// Delegate and transfer are authorized by both controllers over a
// domain-separated event. Recovery requires a v2 event carrying an
// independently verified, prior-set-quorum namespace-authority certificate.
#[allow(clippy::large_enum_variant)]
#[derive(Deserialize)]
#[serde(untagged)]
enum NamespaceLifecycleSubmission {
    V2(common::NamespaceLifecycleEventV2),
    V1(common::NamespaceLifecycleEvent),
}

impl NamespaceLifecycleSubmission {
    fn action(&self) -> common::NamespaceLifecycleAction {
        match self {
            Self::V2(event) => event.action,
            Self::V1(event) => event.action,
        }
    }
}

async fn submit_namespace_lifecycle(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(submission): Json<NamespaceLifecycleSubmission>,
) -> Response {
    submit_namespace_lifecycle_inner(state, tx_sender, submission, None).await
}

async fn submit_namespace_delegate(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(submission): Json<NamespaceLifecycleSubmission>,
) -> Response {
    submit_namespace_lifecycle_inner(
        state,
        tx_sender,
        submission,
        Some(common::NamespaceLifecycleAction::Delegate),
    )
    .await
}

async fn submit_namespace_transfer(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(submission): Json<NamespaceLifecycleSubmission>,
) -> Response {
    submit_namespace_lifecycle_inner(
        state,
        tx_sender,
        submission,
        Some(common::NamespaceLifecycleAction::Transfer),
    )
    .await
}

async fn submit_namespace_recovery(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(submission): Json<NamespaceLifecycleSubmission>,
) -> Response {
    submit_namespace_lifecycle_inner(
        state,
        tx_sender,
        submission,
        Some(common::NamespaceLifecycleAction::Recover),
    )
    .await
}

async fn submit_namespace_lifecycle_inner(
    state: SharedState,
    tx_sender: FinalizedTxSender,
    submission: NamespaceLifecycleSubmission,
    required_action: Option<common::NamespaceLifecycleAction>,
) -> Response {
    if required_action.is_some_and(|required| submission.action() != required) {
        return bad_request("Namespace lifecycle action does not match the requested endpoint");
    }
    let now = chrono::Utc::now();
    let (tx, namespace, current_controller, nonce) = match submission {
        NamespaceLifecycleSubmission::V1(event) => {
            if let Err(error) = event.verify_controller_signatures() {
                return bad_request(format!("Invalid namespace lifecycle signatures: {error}"));
            }
            if event.issued_at > now + chrono::Duration::minutes(5)
                || event.expires_at <= now
                || event.expires_at > now + chrono::Duration::hours(24)
            {
                return bad_request(
                    "Namespace lifecycle event is outside the permitted validity window",
                );
            }
            if matches!(event.action, common::NamespaceLifecycleAction::Recover) {
                return (
                    StatusCode::CONFLICT,
                    Json(ErrorResponse {
                        error: "Legacy recovery has no replay-verifiable certificate and remains disabled".into(),
                    }),
                )
                    .into_response();
            }
            (
                common::Transaction::NamespaceLifecycle(event.clone()),
                event.namespace,
                event.current_controller_ed25519_pubkey,
                event.nonce,
            )
        }
        NamespaceLifecycleSubmission::V2(event) => {
            if let Err(error) = event.verify_controller_signatures() {
                return bad_request(format!(
                    "Invalid namespace lifecycle v2 signatures: {error}"
                ));
            }
            let now_seconds = now.timestamp();
            if event.issued_at > now_seconds.saturating_add(300)
                || event.expires_at <= now_seconds
                || event.expires_at > now_seconds.saturating_add(86_400)
            {
                return bad_request(
                    "Namespace lifecycle v2 event is outside the permitted validity window",
                );
            }
            let tx = common::Transaction::NamespaceLifecycleV2(event.clone());
            (
                tx,
                event.namespace,
                event.current_controller_ed25519_pubkey,
                event.nonce,
            )
        }
    };

    let queued = {
        let state = state.read().await;
        let tip_height = match state.chain.tip_height() {
            Ok(height) => height,
            Err(error) => {
                return server_err(format!(
                    "Canonical chain height unavailable for namespace lifecycle admission: {error}"
                ))
            }
        };
        let tip_hash = match state.chain.tip_hash() {
            Ok(hash) => hash,
            Err(error) => {
                return server_err(format!(
                    "Canonical chain tip unavailable for namespace lifecycle admission: {error}"
                ))
            }
        };
        let next_height = tip_height.saturating_add(1);

        match &tx {
            common::Transaction::NamespaceLifecycle(_) => {
                if state
                    .config
                    .namespace_authority_activation_height
                    .is_some_and(|height| next_height >= height)
                {
                    return (
                        StatusCode::CONFLICT,
                        Json(ErrorResponse {
                            error: "Legacy lifecycle v1 is retired after namespace-authority activation; submit the chain-bound v2 event".into(),
                        }),
                    )
                        .into_response();
                }
            }
            common::Transaction::NamespaceLifecycleV2(_) => {
                let parent = match state.chain.get_block_by_height(tip_height) {
                    Ok(Some(parent)) => parent,
                    Ok(None) => {
                        return server_err(format!(
                            "Canonical parent block {tip_height} is unavailable for namespace lifecycle admission"
                        ))
                    }
                    Err(error) => {
                        return server_err(format!(
                            "Canonical parent block {tip_height} is unavailable for namespace lifecycle admission: {error}"
                        ))
                    }
                };
                if parent.hash() != tip_hash {
                    return server_err(
                        "Canonical chain tip changed while preparing namespace lifecycle admission",
                    );
                }
                let timestamp =
                    match crate::block_time::next_live_timestamp(parent.header.timestamp, now) {
                        Ok(timestamp) => timestamp,
                        Err(error) => {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(ErrorResponse {
                                    error: format!(
                                        "Namespace lifecycle admission cannot derive a live block timestamp: {error}"
                                    ),
                                }),
                            )
                                .into_response()
                        }
                    };
                let block = common::Block {
                    header: common::BlockHeader {
                        height: next_height,
                        prev_hash: tip_hash,
                        merkle_root: common::merkle_root(std::slice::from_ref(&tx)),
                        proposer_id: "namespace-lifecycle-api-preflight".into(),
                        timestamp,
                        validator_set_hash: common::canonical_validator_set_hash(
                            &state.validator_set,
                        ),
                        vrf_output: None,
                        vrf_proof: None,
                        view_number: 0,
                        view_change_certificate: vec![],
                        status_root: None,
                    },
                    transactions: vec![tx.clone()],
                    pbft_signatures: vec![],
                };
                let config = crate::namespace_consensus::NamespaceConsensusConfig::from_node_config(
                    &state.config,
                );
                if let Err(error) = crate::namespace_consensus::validate_block_transitions(
                    &state.chain,
                    &block,
                    &config,
                ) {
                    return (
                        StatusCode::CONFLICT,
                        Json(ErrorResponse {
                            error: format!("Namespace lifecycle v2 rejected: {error}"),
                        }),
                    )
                        .into_response();
                }
            }
            _ => unreachable!("lifecycle submission always creates a lifecycle transaction"),
        }

        #[cfg(test)]
        pause_namespace_lifecycle_after_preflight(&namespace);

        let Some(controller) = state.chain.publisher_for_prefix(&namespace) else {
            return not_found(format!(
                "Namespace {namespace} has no established controller"
            ));
        };
        if !controller.eq_ignore_ascii_case(&current_controller) {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Namespace lifecycle current controller does not own this namespace"
                        .into(),
                }),
            )
                .into_response();
        }
        state
            .chain
            .enqueue_namespace_lifecycle_work(&tx, &namespace, &current_controller, nonce)
    };
    match queued {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "Namespace lifecycle nonce has already been used".into(),
                }),
            )
                .into_response()
        }
        Err(error) => {
            return server_err(format!(
                "Failed to persist namespace lifecycle event: {error}"
            ))
        }
    }
    if tx_sender.send(tx).await.is_err() {
        tracing::warn!(
            namespace = %namespace,
            nonce,
            "Namespace lifecycle event is durable but its in-memory notification was deferred"
        );
    }

    Json(serde_json::json!({
        "status": "queued",
        "message": "Namespace lifecycle event will be included in the next block"
    }))
    .into_response()
}

static AUTHORITY_VERIFIER_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Debug, Deserialize)]
pub struct NamespaceAuthorityAttestationRequest {
    pub adapter_id: String,
    pub adapter_version: String,
    pub authority: common::OwnershipAuthority,
    pub evidence_url: String,
    pub artifact_url: String,
    pub expected_issuer: String,
    pub expected_subject: String,
    pub challenge: AuthorityChallengeV1,
    pub anchor_height: u64,
    pub anchor_block_hash: String,
    pub validator_set_hash: String,
}

#[derive(Debug, Serialize)]
pub struct NamespaceAuthorityAttestationResponse {
    pub statement: common::NamespaceAuthorityStatement,
    pub validators: common::ValidatorSet,
    pub signature: common::NamespaceAuthoritySignature,
}

fn authority_env_usize(name: &str, default: usize, maximum: usize) -> Result<usize, String> {
    let value = match std::env::var(name) {
        Ok(value) => value
            .parse::<usize>()
            .map_err(|_| format!("{name} must be an unsigned integer"))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{name} is not valid Unicode"))
        }
    };
    if value == 0 || value > maximum {
        return Err(format!("{name} must be between 1 and {maximum}"));
    }
    Ok(value)
}

fn authority_env_u64(name: &str, default: u64, maximum: u64) -> Result<u64, String> {
    let value = match std::env::var(name) {
        Ok(value) => value
            .parse::<u64>()
            .map_err(|_| format!("{name} must be an unsigned integer"))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{name} is not valid Unicode"))
        }
    };
    if value == 0 || value > maximum {
        return Err(format!("{name} must be between 1 and {maximum}"));
    }
    Ok(value)
}

fn authority_adapter_config(
    policy: &common::NamespaceAuthorityPolicySpec,
    data_dir: &std::path::Path,
) -> Result<AuthorityAdapterConfig, String> {
    let path_env = match policy.authority {
        common::OwnershipAuthority::NpmTrustedPublisher => {
            "CREG_NAMESPACE_AUTHORITY_NPM_VERIFIER_PATH"
        }
        common::OwnershipAuthority::PypiTrustedPublisher => {
            "CREG_NAMESPACE_AUTHORITY_PYPI_VERIFIER_PATH"
        }
    };
    let verifier_path = std::env::var(path_env)
        .map(PathBuf::from)
        .map_err(|_| format!("{path_env} is required on authority-attesting validators"))?;
    let timeout_seconds =
        authority_env_usize("CREG_NAMESPACE_AUTHORITY_VERIFIER_TIMEOUT_SECS", 30, 120)?;
    let max_evidence_bytes = authority_env_usize(
        "CREG_NAMESPACE_AUTHORITY_MAX_EVIDENCE_BYTES",
        DEFAULT_MAX_EVIDENCE_BYTES,
        HARD_MAX_EVIDENCE_BYTES,
    )?;
    let max_artifact_bytes = authority_env_usize(
        "CREG_NAMESPACE_AUTHORITY_MAX_ARTIFACT_BYTES",
        DEFAULT_MAX_ARTIFACT_BYTES,
        HARD_MAX_ARTIFACT_BYTES,
    )?;
    let max_result_bytes = authority_env_usize(
        "CREG_NAMESPACE_AUTHORITY_MAX_RESULT_BYTES",
        DEFAULT_MAX_RESULT_BYTES,
        HARD_MAX_RESULT_BYTES,
    )?;
    let canonical_data_dir = std::fs::canonicalize(data_dir).map_err(|error| {
        format!("cannot resolve node data directory for verifier scratch: {error}")
    })?;
    Ok(AuthorityAdapterConfig {
        verifier_path,
        scratch_root: canonical_data_dir.join("authority-verifier-scratch"),
        verifier_sha256: policy.verifier_sha256.clone(),
        adapter_id: policy.adapter_id.clone(),
        adapter_version: policy.adapter_version.clone(),
        policy_sha256: policy.policy_sha256.clone(),
        trust_root_sha256: policy.trust_root_sha256.clone(),
        timeout: StdDuration::from_secs(timeout_seconds as u64),
        max_evidence_bytes,
        max_artifact_bytes,
        max_result_bytes,
    })
}

fn authority_archive_policy(
    adapter: &AuthorityAdapterConfig,
) -> Result<AuthorityArchivePolicy, String> {
    let policy = AuthorityArchivePolicy {
        max_bytes: authority_env_u64(
            "CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_BYTES",
            DEFAULT_ARCHIVE_MAX_BYTES,
            HARD_MAX_ARCHIVE_BYTES,
        )?,
        max_entries: authority_env_usize(
            "CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_ENTRIES",
            DEFAULT_ARCHIVE_MAX_ENTRIES,
            HARD_MAX_ARCHIVE_ENTRIES,
        )?,
        minimum_retention: StdDuration::from_secs(authority_env_u64(
            "CREG_NAMESPACE_AUTHORITY_ARCHIVE_MIN_RETENTION_SECS",
            DEFAULT_ARCHIVE_MIN_RETENTION_SECS,
            HARD_MAX_ARCHIVE_MIN_RETENTION_SECS,
        )?),
    };
    policy.validate()?;
    let maximum_observation_bytes = (adapter.max_evidence_bytes as u64)
        .checked_add(adapter.max_artifact_bytes as u64)
        .ok_or_else(|| "authority archive observation limit overflowed".to_owned())?;
    if policy.max_bytes < maximum_observation_bytes {
        return Err(format!(
            "CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_BYTES must be at least \
             {maximum_observation_bytes} for the configured evidence and artifact limits"
        ));
    }
    if policy.max_entries < 2 {
        return Err("CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_ENTRIES must be at least 2".to_owned());
    }
    Ok(policy)
}

fn authority_adapter_error_response(error: AuthorityAdapterError) -> Response {
    let message = format!("Authority evidence rejected: {error}");
    match error {
        AuthorityAdapterError::InvalidRequest(_)
        | AuthorityAdapterError::EvidenceTooLarge
        | AuthorityAdapterError::EvidenceEncoding
        | AuthorityAdapterError::EvidenceDigestMismatch
        | AuthorityAdapterError::ArtifactTooLarge
        | AuthorityAdapterError::ArtifactEncoding
        | AuthorityAdapterError::ArtifactDigestMismatch
        | AuthorityAdapterError::VerifierRejected
        | AuthorityAdapterError::InvalidResultJson(_)
        | AuthorityAdapterError::NonCanonicalResult
        | AuthorityAdapterError::ResultMismatch(_) => bad_request(message),
        AuthorityAdapterError::InvalidConfig(_)
        | AuthorityAdapterError::VerifierUnavailable
        | AuthorityAdapterError::VerifierDigestMismatch
        | AuthorityAdapterError::ProcessContainmentUnavailable
        | AuthorityAdapterError::Spawn(_)
        | AuthorityAdapterError::Timeout
        | AuthorityAdapterError::UnexpectedDiagnostics
        | AuthorityAdapterError::ResultTooLarge => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error: message }),
        )
            .into_response(),
        AuthorityAdapterError::Io(_) => server_err(message),
    }
}

async fn fetch_authority_resource(
    authority: common::OwnershipAuthority,
    url: &str,
    maximum: usize,
    artifact: bool,
) -> Result<Vec<u8>, String> {
    if artifact {
        crate::authority_adapter::validate_artifact_url(url, authority)
            .map_err(|error| error.to_string())?;
    } else {
        crate::authority_adapter::validate_evidence_url(url, authority)
            .map_err(|error| error.to_string())?;
    }
    let resource = if artifact { "artifact" } else { "evidence" };
    let accept = if artifact {
        "application/octet-stream"
    } else {
        "application/json"
    };
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(StdDuration::from_secs(10))
        .timeout(StdDuration::from_secs(30))
        .build()
        .map_err(|error| format!("cannot construct authority evidence client: {error}"))?;
    let response = client
        .get(url)
        .header("accept", accept)
        .header("accept-encoding", "identity")
        .send()
        .await
        .map_err(|error| format!("authority {resource} fetch failed: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "authority {resource} endpoint returned HTTP {}",
            response.status()
        ));
    }
    if response
        .content_length()
        .is_some_and(|length| length > maximum as u64)
    {
        return Err(format!(
            "authority {resource} exceeds the configured size limit"
        ));
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk =
            chunk.map_err(|error| format!("authority {resource} stream failed: {error}"))?;
        if bytes.len().saturating_add(chunk.len()) > maximum {
            return Err(format!(
                "authority {resource} exceeds the configured size limit"
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err(format!(
            "authority {resource} endpoint returned an empty body"
        ));
    }
    Ok(bytes)
}

async fn attest_namespace_authority(
    State(state): State<SharedState>,
    Json(request): Json<NamespaceAuthorityAttestationRequest>,
) -> Response {
    let now = chrono::Utc::now().timestamp();
    if let Err(error) = request.challenge.validate_at(now) {
        return bad_request(format!("Invalid namespace authority challenge: {error}"));
    }
    if request.challenge.authority_ecosystem() != request.authority.ecosystem() {
        return bad_request("Authority ecosystem does not match the challenge namespace");
    }

    let (
        policy,
        validators,
        validator_id,
        validator_pubkey,
        signing_keys,
        hybrid_activation_height,
        data_dir,
    ) = {
        let node = state.read().await;
        if !node.config.is_validator {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Only validator nodes may issue namespace authority attestations".into(),
                }),
            )
                .into_response();
        }
        let namespace_config =
            crate::namespace_consensus::NamespaceConsensusConfig::from_node_config(&node.config);
        if namespace_config.activation_height.is_none()
            || !namespace_config.policy_source_verified
            || namespace_config.validate().is_err()
        {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Namespace authority attestation requires a complete signature-verified chain-spec policy".into(),
                }),
            )
                .into_response();
        }
        if request.challenge.chain_id != node.config.chain_id
            || request.challenge.genesis_hash != node.config.network_genesis_hash
        {
            return bad_request("Authority challenge targets a different chain or genesis");
        }
        let matching: Vec<_> = node
            .config
            .namespace_authority_policies
            .iter()
            .filter(|policy| {
                policy.authority == request.authority
                    && policy.adapter_id == request.adapter_id
                    && policy.adapter_version == request.adapter_version
            })
            .cloned()
            .collect();
        if matching.len() != 1 {
            return bad_request(
                "Authority adapter selection is absent or ambiguous in the signed chain spec",
            );
        }
        let Some(anchor) = node
            .chain
            .get_block_by_height(request.anchor_height)
            .map_err(|error| error.to_string())
            .unwrap_or(None)
        else {
            return bad_request("Authority certificate anchor block is not canonical");
        };
        if anchor.hash() != request.anchor_block_hash
            || anchor.header.validator_set_hash != request.validator_set_hash
        {
            return bad_request("Authority certificate anchor identity does not match chain state");
        }
        let tip = node.chain.tip_height().unwrap_or(0);
        if tip.saturating_sub(request.anchor_height)
            > common::MAX_NAMESPACE_AUTHORITY_ANCHOR_LAG_BLOCKS
        {
            return bad_request("Authority certificate anchor is too old");
        }
        let mut validators = match crate::validator_set_history::verification_set_at(
            &node.config.data_dir,
            request.anchor_height,
            &node.validator_set_bootstrap,
        ) {
            Ok(validators) => validators,
            Err(error) => {
                return bad_request(format!("Authority anchor has no trusted set: {error}"))
            }
        };
        validators.validators.sort_by(|left, right| {
            left.id
                .cmp(&right.id)
                .then_with(|| left.pubkey.cmp(&right.pubkey))
        });
        if common::canonical_validator_set_hash(&validators) != request.validator_set_hash {
            return bad_request("Authority anchor validator set does not match its block header");
        }
        let signing_keys = match node.config.validator_signing_keys() {
            Ok(Some(keys)) => keys,
            Ok(None) => return server_err("Validator authority signer key is unavailable"),
            Err(error) => return server_err(format!("Validator authority signer key: {error}")),
        };
        let validator_pubkey =
            common::validator_signature::validator_ed25519_pubkey_hex(&signing_keys.ed25519);
        let Some(validator) = validators
            .validators
            .iter()
            .find(|validator| validator.pubkey == validator_pubkey)
        else {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "This node is not a member of the authority anchor validator set".into(),
                }),
            )
                .into_response();
        };
        // ADR-017: from the hybrid activation height the anchor set must
        // certify the ML-DSA-44 key this node signs with, or the signature
        // would never verify. A rotation that took effect after the anchor
        // needs a fresher anchor.
        let hybrid_activation_height = node.config.vote_v4_activation_height;
        if common::validator_signature::hybrid_signatures_required(
            hybrid_activation_height,
            request.anchor_height,
        ) {
            let signer_pq_pubkey = signing_keys
                .hybrid
                .as_ref()
                .and_then(common::validator_signature::validator_mldsa44_pubkey_hex);
            let certified_matches =
                match (signer_pq_pubkey.as_deref(), validator.pq_pubkey.as_deref()) {
                    (Some(signer), Some(certified)) => {
                        certified.trim().eq_ignore_ascii_case(signer)
                    }
                    _ => false,
                };
            if !certified_matches {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ErrorResponse {
                        error: "This node's ML-DSA-44 key is not the one the authority anchor validator set certifies".into(),
                    }),
                )
                    .into_response();
            }
        }
        let validator_id = validator.id.clone();
        (
            matching.into_iter().next().expect("one matching policy"),
            validators,
            validator_id,
            validator_pubkey,
            signing_keys,
            hybrid_activation_height,
            node.config.data_dir.clone(),
        )
    };

    let adapter_config = match authority_adapter_config(&policy, &data_dir) {
        Ok(config) => config,
        Err(error) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error }),
            )
                .into_response()
        }
    };
    let archive_policy = match authority_archive_policy(&adapter_config) {
        Ok(policy) => policy,
        Err(error) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error }),
            )
                .into_response()
        }
    };
    let concurrent = match authority_env_usize(
        "CREG_NAMESPACE_AUTHORITY_MAX_CONCURRENT_VERIFICATIONS",
        2,
        4,
    ) {
        Ok(value) => value,
        Err(error) => return server_err(error),
    };
    let semaphore = AUTHORITY_VERIFIER_SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(concurrent)))
        .clone();
    let _permit = match semaphore.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorResponse {
                    error: "All namespace authority verifier slots are busy".into(),
                }),
            )
                .into_response()
        }
    };

    let (evidence, artifact) = tokio::join!(
        fetch_authority_resource(
            request.authority,
            &request.evidence_url,
            adapter_config.max_evidence_bytes,
            false,
        ),
        fetch_authority_resource(
            request.authority,
            &request.artifact_url,
            adapter_config.max_artifact_bytes,
            true,
        )
    );
    let evidence = match evidence {
        Ok(evidence) => evidence,
        Err(error) => return bad_request(error),
    };
    let artifact = match artifact {
        Ok(artifact) => artifact,
        Err(error) => return bad_request(error),
    };
    let evidence_digest = common::sha256_hex(&evidence);
    let artifact_digest_algorithm = ArtifactDigestAlgorithm::for_authority(request.authority);
    let artifact_digest = artifact_digest_algorithm.digest(&artifact);
    let adapter_request = AuthorityAdapterRequestV2 {
        schema_version: crate::authority_adapter::AUTHORITY_ADAPTER_PROTOCOL_VERSION,
        authority: request.authority,
        evidence_url: request.evidence_url,
        evidence_sha256: evidence_digest.clone(),
        evidence_hex: hex::encode(&evidence),
        artifact_url: request.artifact_url,
        artifact_digest_algorithm,
        artifact_digest: artifact_digest.clone(),
        artifact_hex: hex::encode(&artifact),
        expected_issuer: request.expected_issuer,
        expected_subject: request.expected_subject,
        expected_audience: request.authority.expected_audience().to_owned(),
        challenge: request.challenge,
    };
    let observation = match crate::authority_adapter::verify_with_sidecar(
        &adapter_config,
        &adapter_request,
    )
    .await
    {
        Ok(observation) => observation,
        Err(error) => return authority_adapter_error_response(error),
    };
    let archive_outcome = match crate::authority_archive::archive_authority_observation(
        &data_dir,
        archive_policy,
        &evidence_digest,
        &evidence,
        artifact_digest_algorithm,
        &artifact_digest,
        &artifact,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => return server_err(error),
    };
    if archive_outcome.reclaimed_entries > 0 {
        tracing::info!(
            reclaimed_entries = archive_outcome.reclaimed_entries,
            reclaimed_bytes = archive_outcome.reclaimed_bytes,
            "garbage-collected retention-eligible namespace authority archive entries"
        );
    }
    let statement = match observation.into_statement(
        request.anchor_height,
        request.anchor_block_hash,
        request.validator_set_hash,
    ) {
        Ok(statement) => statement,
        Err(error) => return server_err(error.to_string()),
    };
    let (ed25519_signature, pq_signature) = match signing_keys.sign_at(
        hybrid_activation_height,
        statement.anchor_height,
        statement.signing_message().as_bytes(),
    ) {
        Ok(signature) => signature,
        Err(error) => return server_err(error.to_string()),
    };
    let signature = common::NamespaceAuthoritySignature {
        validator_id,
        validator_pubkey,
        signature: ed25519_signature,
        pq_signature,
    };
    Json(NamespaceAuthorityAttestationResponse {
        statement,
        validators,
        signature,
    })
    .into_response()
}

async fn assemble_namespace_authority_certificate(
    State(state): State<SharedState>,
    Json(certificate): Json<common::CertifiedNamespaceAuthority>,
) -> Response {
    let node = state.read().await;
    let target_height = node.chain.tip_height().unwrap_or(0).saturating_add(1);
    let config =
        crate::namespace_consensus::NamespaceConsensusConfig::from_node_config(&node.config);
    if config.activation_height.is_none()
        || !config.policy_source_verified
        || config.validate().is_err()
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "Namespace authority certificate validation requires a complete signature-verified chain-spec policy".into(),
            }),
        )
            .into_response();
    }
    if let Err(error) = crate::namespace_consensus::validate_authority_certificate(
        &node.chain,
        target_height,
        &config,
        &certificate,
        certificate.statement.purpose,
        chrono::Utc::now().timestamp(),
    ) {
        return bad_request(format!("Authority certificate rejected: {error}"));
    }
    Json(serde_json::json!({
        "certificate_digest": certificate.digest(),
        "certificate": certificate,
    }))
    .into_response()
}

// GET /v1/consensus/state
//
// Returns a lightweight snapshot of the current PBFT consensus activity
// derived from the accumulated vote map and active validator set.  The TUI
// and web explorer use this to draw the PBFT gauge / consensus panel.
async fn consensus_state(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;

    let total_validators = s.validator_set.validators.len();
    // Standard BFT quorum: ⌊2n/3⌋ + 1
    let quorum = if total_validators == 0 {
        1
    } else {
        (2 * total_validators / 3) + 1
    };

    #[derive(Serialize)]
    struct VoteSummary {
        validator_id: String,
        decision: &'static str,
        reject_reason: Option<String>,
        ml_model_version: String,
        analysis_bundles: common::AnalysisBundleRefs,
        evidence_digest: String,
        deterministic_risk: common::DeterministicRiskSummary,
    }

    #[derive(Serialize)]
    struct RoundSummary {
        consensus_subject: String,
        vote_count: usize,
        approvals: usize,
        rejections: usize,
        phase: &'static str,
        /// Validator IDs that have cast a vote in this round.
        voters: Vec<String>,
        /// Subset of voters that cast Approve.
        approvers: Vec<String>,
        /// Subset of voters that cast Reject (with reason attached).
        rejecters: Vec<String>,
        votes: Vec<VoteSummary>,
        /// Milliseconds since the earliest vote in this round (round age).
        age_ms: i64,
    }

    let now = chrono::Utc::now();
    let mut active_rounds: Vec<RoundSummary> = s
        .package_rounds
        .iter()
        .map(|(consensus_subject, round)| {
            let mut approvers = Vec::new();
            let mut rejecters = Vec::new();
            let mut voters = Vec::with_capacity(round.vote_count());
            let mut votes = Vec::with_capacity(round.vote_count());
            for sig in round.signatures() {
                voters.push(sig.validator_id.clone());
                let (decision, reject_reason) = match &sig.vote {
                    common::ValidatorVote::Approve => {
                        approvers.push(sig.validator_id.clone());
                        ("approve", None)
                    }
                    common::ValidatorVote::Reject { reason } => {
                        rejecters.push(sig.validator_id.clone());
                        ("reject", Some(reason.clone()))
                    }
                };
                votes.push(VoteSummary {
                    validator_id: sig.validator_id.clone(),
                    decision,
                    reject_reason,
                    ml_model_version: sig.ml_model_version.clone(),
                    analysis_bundles: sig.analysis_bundles.clone(),
                    evidence_digest: sig.evidence_digest.clone(),
                    deterministic_risk: sig.deterministic_risk.clone(),
                });
            }
            let approvals = approvers.len();
            let rejections = rejecters.len();
            let phase = if approvals >= quorum {
                "quorum-reached"
            } else if rejections > 0 {
                "contested"
            } else {
                "collecting-votes"
            };
            let age_ms = now
                .signed_duration_since(round.first_vote_at)
                .num_milliseconds();
            votes.sort_by(|left, right| left.validator_id.cmp(&right.validator_id));

            RoundSummary {
                consensus_subject: consensus_subject.clone(),
                vote_count: round.vote_count(),
                approvals,
                rejections,
                phase,
                voters,
                approvers,
                rejecters,
                votes,
                age_ms,
            }
        })
        .collect();

    // Sort descending by vote count so the most active round is first.
    active_rounds.sort_by_key(|r| std::cmp::Reverse(r.vote_count));

    // Cap to the 10 most active rounds to keep the response bounded.
    active_rounds.truncate(10);

    #[derive(Serialize)]
    struct ValidatorSnapshot {
        id: String,
        alias: String,
        stake: u64,
        reputation: u32,
        status: String,
    }
    let validators: Vec<ValidatorSnapshot> = s
        .validator_set
        .validators
        .iter()
        .map(|v| ValidatorSnapshot {
            id: v.id.clone(),
            alias: v.alias.clone(),
            stake: v.stake,
            reputation: v.reputation,
            status: v.status.clone(),
        })
        .collect();

    Json(serde_json::json!({
        "total_validators": total_validators,
        "quorum": quorum,
        "active_rounds": active_rounds,
        "pending_count": s.pending_pool.len(),
        "validators": validators,
    }))
}

// GET /v1/consensus/pbft
//
// Snapshot of PBFT *block* consensus rounds (distinct from evidence vote rounds
// exposed by `/v1/consensus/state`).
async fn consensus_pbft(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    let rounds = s.pbft_engine.observability_snapshot();
    Json(serde_json::json!({
        "active_round_count": rounds.len(),
        "max_non_terminal_phase_age_seconds": s.pbft_engine.max_non_terminal_phase_age_seconds(),
        "rounds": rounds,
    }))
}

// POST /v1/consensus/vote
#[derive(Deserialize, Serialize)]
pub struct VoteMessage {
    /// Package-consensus subject identifier.
    ///
    /// Deserializes legacy `block_hash` payloads during the field rename.
    #[serde(alias = "block_hash")]
    pub consensus_subject: String,
    /// SHA-256 of the tarball bytes — bound into the signed message to prevent
    /// cross-version replay. Defaults to empty for backwards compatibility.
    #[serde(default)]
    pub content_hash: String,
    #[serde(default)]
    pub publisher_authorization_digest: String,
    pub validator_id: String,
    pub phase: String,
    /// Hex-encoded Ed25519 signature of `gossip::canonical_vote_message(...)`.
    pub signature: String,
    /// Hex-encoded Ed25519 public key of the voting validator.
    pub validator_pubkey: String,
    /// ML model version used by this validator during deep scan.
    #[serde(default)]
    pub ml_model_version: String,
    /// Versioned analysis bundles active for this vote.
    #[serde(default)]
    pub analysis_bundles: common::AnalysisBundleRefs,
    /// Digest over deterministic evidence considered by the voting validator.
    #[serde(default)]
    pub evidence_digest: String,
    /// Compact deterministic risk summary captured when the vote was formed.
    #[serde(default)]
    pub deterministic_risk: common::DeterministicRiskSummary,
    pub approved: bool,
    pub reject_reason: Option<String>,
    #[serde(default)]
    pub is_mandatory: bool,
}

async fn receive_vote(
    State(state): State<SharedState>,
    Extension(_event_bus): Extension<EventBus>,
    Json(vote): Json<VoteMessage>,
) -> Response {
    // ── Authenticate: verify the vote is from a known validator ──────────────
    {
        use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

        let s = state.read().await;

        // 1. Check the claimed validator is in the active validator set
        //    AND that the supplied pubkey matches the registered pubkey.
        let validator = s
            .validator_set
            .validators
            .iter()
            .find(|v| v.id == vote.validator_id);
        let Some(validator) = validator else {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: format!("Unknown validator: {}", vote.validator_id),
                }),
            )
                .into_response();
        };
        // Every validator must have a registered pubkey — reject if missing,
        // because an empty pubkey would allow unauthenticated vote submission.
        if validator.pubkey.is_empty() {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: format!(
                        "Validator {} has no registered public key; \
                         vote authentication impossible",
                        vote.validator_id
                    ),
                }),
            )
                .into_response();
        }
        if vote.validator_pubkey != validator.pubkey {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: format!(
                        "Validator pubkey mismatch for {}: expected {}, got {}",
                        vote.validator_id, validator.pubkey, vote.validator_pubkey
                    ),
                }),
            )
                .into_response();
        }

        if !common::is_consensus_grade_vote(
            &vote.ml_model_version,
            &vote.analysis_bundles,
            &vote.evidence_digest,
        ) {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "Vote is missing consensus-grade scanner profile or evidence digest"
                        .into(),
                }),
            )
                .into_response();
        }

        // 2. Verify the Ed25519 signature.
        let pubkey_bytes = match hex::decode(&vote.validator_pubkey) {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "Invalid validator_pubkey hex".into(),
                    }),
                )
                    .into_response()
            }
        };
        let vk = match PublicKey::from_bytes(SignatureScheme::Ed25519, &pubkey_bytes) {
            Ok(k) => k,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "Invalid Ed25519 public key".into(),
                    }),
                )
                    .into_response()
            }
        };
        let sig_bytes = match hex::decode(&vote.signature) {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "Invalid signature hex".into(),
                    }),
                )
                    .into_response()
            }
        };
        let sig = match Signature::from_bytes(SignatureScheme::Ed25519, &sig_bytes) {
            Ok(s) => s,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "Invalid Ed25519 signature format".into(),
                    }),
                )
                    .into_response()
            }
        };

        // Canonical domain-separated vote message — must match exactly what
        // validator_pipeline.rs::gossip_sig produces via
        // gossip::canonical_vote_message.
        let scanner_profile =
            common::scanner_profile_digest(&vote.ml_model_version, &vote.analysis_bundles);
        let vote_metadata = crate::gossip::vote_metadata_digest(
            vote.is_mandatory,
            &vote.deterministic_risk,
            vote.reject_reason.as_deref(),
        );
        let msg = if vote.publisher_authorization_digest.is_empty() {
            crate::gossip::canonical_vote_message(
                &vote.consensus_subject,
                &vote.content_hash,
                vote.approved,
                &vote.validator_pubkey,
                &scanner_profile,
                &vote.evidence_digest,
            )
        } else {
            crate::gossip::canonical_authorized_vote_message(
                &vote.consensus_subject,
                &vote.content_hash,
                vote.approved,
                &vote.validator_pubkey,
                &scanner_profile,
                &vote.evidence_digest,
                &vote.publisher_authorization_digest,
                &vote_metadata,
            )
        };
        if vk.verify(msg.as_bytes(), &sig, VerifyMode::Strict).is_err() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vote signature verification failed".into(),
                }),
            )
                .into_response();
        }
    }

    let mut s = state.write().await;

    let sig = common::ValidatorSignature {
        validator_id: vote.validator_id.clone(),
        validator_pubkey: vote.validator_pubkey.clone(),
        signature: vote.signature.clone(),
        vote: if vote.approved {
            common::ValidatorVote::Approve
        } else {
            common::ValidatorVote::Reject {
                reason: vote.reject_reason.clone().unwrap_or_default(),
            }
        },
        signed_at: chrono::Utc::now(),
        ml_model_version: vote.ml_model_version.clone(),
        analysis_bundles: vote.analysis_bundles.clone(),
        evidence_digest: vote.evidence_digest.clone(),
        deterministic_risk: vote.deterministic_risk.clone(),
        is_mandatory: vote.is_mandatory,
        ..Default::default()
    };

    s.record_package_vote(vote.consensus_subject.clone(), sig);
    // Accepted signed consensus message over REST (WP-3.2).
    crate::liveness::record(&vote.validator_id);

    Json(serde_json::json!({ "status": "accepted" })).into_response()
}

// ─── Appeals & AAA ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[allow(dead_code)]
pub struct AuditSubmission {
    pub approved: bool,
    pub proof: String,
    pub rationales: Vec<validator::report::Rationale>,
}

async fn submit_audit(
    Path(id): Path<u64>,
    Json(_audit): Json<AuditSubmission>,
) -> impl IntoResponse {
    // No model-proof verifier, deployed Appeal transaction path, or durable
    // outbox is wired here. Do not acknowledge a submission that cannot run.
    (StatusCode::NOT_IMPLEMENTED, Json(serde_json::json!({
        "status": "unavailable",
        "appeal_id": id,
        "error": "Audit finalization is unavailable until the real proof verifier and Appeal contract delivery are configured"
    }))).into_response()
}

// GET /metrics  (Prometheus text format)
async fn prometheus_metrics(State(state): State<SharedState>) -> impl IntoResponse {
    let body = crate::metrics::render(Arc::clone(&state)).await;
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        body,
    )
}

// ─── Sprint 5: Scale & Observability ──────────────────────────────────────────

/// GET /v1/reorgs — History of chain reorganizations
#[utoipa::path(
    get,
    path = "/v1/reorgs",
    tag = "Chain",
    responses(
        (status = 200, description = "Reorg history")
    )
)]
async fn reorgs(State(state): State<SharedState>) -> impl IntoResponse {
    let reorgs = state.read().await.reorgs.clone();
    Json(reorgs).into_response()
}

/// GET /v1/public/evidence/equivocation — evidence that a validator signed two
/// conflicting PBFT blocks, as observed by this node (ADR-016, detection only).
/// Each entry is self-contained and can be verified without trusting this node.
async fn list_equivocation_evidence(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    let monitor = &s.equivocation;
    Json(serde_json::json!({
        "detection_enabled": monitor.is_enabled(),
        "count": monitor.evidence_count(),
        "tracked_votes": monitor.tracked_votes(),
        "pending_votes": monitor.pending_votes(),
        "cached_headers": monitor.cached_headers(),
        "stats": monitor.stats(),
        "evidence": monitor.evidence(),
    }))
    .into_response()
}

/// GET /v1/public/evidence/equivocation/:evidence_id
async fn get_equivocation_evidence(
    State(state): State<SharedState>,
    Path(evidence_id): Path<String>,
) -> impl IntoResponse {
    let s = state.read().await;
    match s.equivocation.get(&evidence_id) {
        Some(evidence) => Json(evidence.clone()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "unknown equivocation evidence id" })),
        )
            .into_response(),
    }
}

/// GET /v1/richlist — Top staked accounts
#[utoipa::path(
    get,
    path = "/v1/richlist",
    tag = "Diagnostics",
    responses(
        (status = 200, description = "Top accounts by stake")
    )
)]
async fn richlist(State(state): State<SharedState>) -> impl IntoResponse {
    let mut top: Vec<_> = state
        .read()
        .await
        .validator_registrations
        .values()
        .cloned()
        .collect();

    // Sort descending by stake
    top.sort_by_key(|v| std::cmp::Reverse(v.stake));

    // Truncate to top 500
    top.truncate(500);

    Json(top).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        consensus_admission::AttestationStore,
        events::new_event_bus,
        p2p::P2PHandle,
        pending_pool::PendingPool,
        publisher_index::PublisherIndex,
        rate_limit::{RateLimitConfig, RateLimiter},
        BridgeStatus, P2PStatus,
    };
    use axum::{
        body::{to_bytes, Body},
        http::{Request, StatusCode},
        routing::post,
        Json, Router,
    };
    use common::proto::{registry_service_server::RegistryService, SubmitRequest};
    use common::{ChainRecord, PackageId, PackageManifest, PackageStatus};
    use ed25519_dalek::{Signer, SigningKey};
    use k256::ecdsa::SigningKey as K256SigningKey;
    use rand::rngs::OsRng;
    use serde_json::Value;
    use std::{collections::HashMap, sync::Arc};
    use tempfile::TempDir;
    use tokio::{
        net::TcpListener,
        sync::{mpsc, Mutex, RwLock},
    };
    use tonic::{Code, Request as GrpcRequest};
    use tower::ServiceExt;

    fn api_env_lock() -> &'static Mutex<()> {
        crate::config::global_test_env_lock()
    }

    #[test]
    fn validator_transition_record_errors_have_stable_http_classification() {
        use crate::validator_set_history::RecordAuthenticatedError;

        assert_eq!(
            validator_transition_record_status(&RecordAuthenticatedError::InvalidCertificate(
                "insufficient quorum".into()
            )),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            validator_transition_record_status(&RecordAuthenticatedError::Conflict(
                "persisted authority differs".into()
            )),
            StatusCode::CONFLICT
        );
        assert_eq!(
            validator_transition_record_status(&RecordAuthenticatedError::Persistence {
                source: anyhow::Error::new(std::io::Error::other("disk unavailable")),
            }),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    struct EnvRestore {
        key: &'static str,
        previous: Option<String>,
    }

    impl EnvRestore {
        fn set(key: &'static str, value: impl AsRef<str>) -> Self {
            let previous = std::env::var(key).ok();
            std::env::set_var(key, value.as_ref());
            Self { key, previous }
        }

        fn remove(key: &'static str) -> Self {
            let previous = std::env::var(key).ok();
            std::env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn make_keypair() -> (SigningKey, String) {
        let sk = SigningKey::generate(&mut OsRng);
        let pk = hex::encode(sk.verifying_key().as_bytes());
        (sk, pk)
    }

    fn make_evm_keypair() -> (K256SigningKey, String) {
        let signing_key = K256SigningKey::random(&mut OsRng);
        let uncompressed = signing_key.verifying_key().to_encoded_point(false);
        let hashed = keccak256(&uncompressed.as_bytes()[1..]);
        let address = Address::from_slice(&hashed.as_slice()[12..])
            .to_string()
            .to_ascii_lowercase();
        (signing_key, address)
    }

    fn sign_evm_personal_message(signing_key: &K256SigningKey, message: &str) -> String {
        let digest = ethereum_personal_message_digest(message);
        let (signature, recovery_id) = signing_key
            .sign_prehash_recoverable(digest.as_slice())
            .expect("test EVM signature should be produced");
        let mut bytes = [0u8; 65];
        bytes[..64].copy_from_slice(&signature.to_bytes());
        bytes[64] = recovery_id.to_byte() + 27;
        hex::encode(bytes)
    }

    fn identity_proof_request(
        chain_id: &str,
        evm_signing_key: &K256SigningKey,
        evm_address: &str,
        ed25519_signing_key: &SigningKey,
        ed25519_pubkey: &str,
    ) -> serde_json::Value {
        let node_id = "node-1";
        let nonce = "registration-test-nonce";
        let message = validator_identity_registration_message(
            chain_id,
            evm_address,
            node_id,
            ed25519_pubkey,
            nonce,
        );
        serde_json::json!({
            "evm_address": evm_address,
            "node_id": node_id,
            "ed25519_pubkey": ed25519_pubkey,
            "nonce": nonce,
            "evm_signature": sign_evm_personal_message(evm_signing_key, &message),
            "ed25519_signature": hex::encode(ed25519_signing_key.sign(message.as_bytes()).to_bytes()),
            "alias": "Node One",
        })
    }

    fn validator(id: &str, pubkey: &str) -> common::Validator {
        common::Validator {
            id: id.into(),
            alias: id.into(),
            pubkey: pubkey.into(),
            eth_address: String::new(),
            stake: 100,
            reputation: 100,
            status: "online".into(),
            performance_score: 500,
            contribution_count: 0,
            pq_pubkey: None,
        }
    }

    fn make_vote_message(
        canonical: &str,
        content_hash: &str,
        validator_id: &str,
        signing_key: &SigningKey,
        validator_pubkey: &str,
        ml_model_version: &str,
        approved: bool,
    ) -> VoteMessage {
        let analysis_bundles = test_analysis_bundles();
        let evidence_digest = common::sha256_hex(
            format!("{canonical}:{content_hash}:{validator_id}:{ml_model_version}").as_bytes(),
        );
        let message = crate::gossip::canonical_vote_message(
            canonical,
            content_hash,
            approved,
            validator_pubkey,
            &common::scanner_profile_digest(ml_model_version, &analysis_bundles),
            &evidence_digest,
        );

        VoteMessage {
            consensus_subject: canonical.into(),
            content_hash: content_hash.into(),
            publisher_authorization_digest: String::new(),
            validator_id: validator_id.into(),
            phase: "commit".into(),
            signature: hex::encode(signing_key.sign(message.as_bytes()).to_bytes()),
            validator_pubkey: validator_pubkey.into(),
            ml_model_version: ml_model_version.into(),
            analysis_bundles,
            evidence_digest,
            deterministic_risk: common::DeterministicRiskSummary::default(),
            approved,
            reject_reason: None,
            is_mandatory: false,
        }
    }

    fn test_analysis_bundles() -> common::AnalysisBundleRefs {
        common::AnalysisBundleRefs {
            policy_bundle_id: "policy-v1".into(),
            feature_schema_id: "features-v2".into(),
            expert_bundle_id: "experts-v3".into(),
            embedding_model_id: "embed-v1".into(),
            index_epoch: "2026-05-07".into(),
            threshold_profile_id: "thresholds-v1".into(),
            llm_prompt_profile_id: "prompt-v2".into(),
            osv_snapshot_epoch: "osv-off".into(),
        }
    }

    fn test_deterministic_risk() -> common::DeterministicRiskSummary {
        common::DeterministicRiskSummary {
            score: 67,
            deterministic_score: 67,
            advisory_score: 18,
            band: "elevated".into(),
            disposition: "review".into(),
            deterministic_findings: 2,
            advisory_findings: 1,
            critical_findings: 0,
            high_findings: 1,
            medium_findings: 1,
            low_findings: 0,
            reasons: vec!["[SA001] Suspicious install script".into()],
        }
    }

    fn make_request_with_sigs(
        publisher_pubkeys: Vec<String>,
        signatures: Vec<String>,
        threshold: usize,
    ) -> PublishRequest {
        PublishRequest {
            id: PackageId::new("npm", "test", "1.0.0"),
            content_hash: common::sha256_hex(b"test"),
            ipfs_cid: "bafytest".into(),
            publisher_address: "0x1111111111111111111111111111111111111111".into(),
            publisher_pubkey: publisher_pubkeys.first().cloned().unwrap_or_default(),
            signature: signatures.first().cloned().unwrap_or_default(),
            manifest: PackageManifest::default(),
            submitted_at: chrono::Utc::now(),
            shielded: false,
            key_bundle: None,
            pgp_signature: None,
            pgp_public_key: None,
            threshold,
            publisher_pubkeys,
            signatures,
            ..Default::default()
        }
    }

    fn make_signed_request(chain_id: &str, staking_contract: &str) -> PublishRequest {
        let (ed25519_key, ed25519_pubkey) = make_keypair();
        let (evm_key, publisher_address) = make_evm_keypair();
        let mut req = make_request_with_sigs(vec![], vec![], 0);
        req.publisher_address = publisher_address;
        req.publisher_pubkey = ed25519_pubkey;
        req.publisher_chain_id = chain_id.into();
        req.publisher_staking_contract = staking_contract.into();
        req.publisher_nonce = format!("api-unstaked-{}", uuid::Uuid::new_v4());
        req.publisher_expires_at =
            (req.submitted_at + chrono::Duration::hours(1)).timestamp() as u64;
        req.source_hash = common::sha256_hex(b"api-unstaked-source");
        req.manifest_hash = common::sha256_hex(&serde_json::to_vec(&req.manifest).unwrap());
        req.ownership_claim = format!("{}:{}", req.id.ecosystem, req.id.name);
        let message = common::publish_signature_message_v2(
            &req.publisher_chain_id,
            &req.publisher_staking_contract,
            &req.id,
            &req.content_hash,
            &req.source_hash,
            &req.manifest_hash,
            &req.publisher_pubkey,
            &req.publisher_address,
            &req.ownership_claim,
            &req.publisher_nonce,
            req.submitted_at.timestamp(),
            req.publisher_expires_at,
        );
        req.signature = hex::encode(ed25519_key.sign(message.as_bytes()).to_bytes());
        req.publisher_evm_signature = sign_evm_personal_message(&evm_key, &message);
        req
    }

    fn signed_namespace_lifecycle_event(
        action: common::NamespaceLifecycleAction,
        namespace: &str,
        current: &SigningKey,
        next: &SigningKey,
        nonce: u64,
        issued_at: chrono::DateTime<chrono::Utc>,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> common::NamespaceLifecycleEvent {
        let mut event = common::NamespaceLifecycleEvent {
            schema_version: common::OWNERSHIP_SCHEMA_VERSION,
            action,
            namespace: namespace.into(),
            current_controller_ed25519_pubkey: hex::encode(current.verifying_key().as_bytes()),
            next_controller_ed25519_pubkey: hex::encode(next.verifying_key().as_bytes()),
            nonce,
            issued_at,
            expires_at,
            current_controller_signature: String::new(),
            next_controller_signature: String::new(),
            authority_proof_digest: if matches!(action, common::NamespaceLifecycleAction::Recover) {
                "a".repeat(64)
            } else {
                String::new()
            },
        };
        let message = event.signing_message();
        if !matches!(action, common::NamespaceLifecycleAction::Recover) {
            event.current_controller_signature =
                hex::encode(current.sign(message.as_bytes()).to_bytes());
        }
        event.next_controller_signature = hex::encode(next.sign(message.as_bytes()).to_bytes());
        event
    }

    #[allow(clippy::too_many_arguments)]
    fn signed_namespace_lifecycle_event_v2(
        chain_id: &str,
        genesis_hash: &str,
        namespace: &str,
        current: &SigningKey,
        next: &SigningKey,
        nonce: u64,
        issued_at: i64,
        expires_at: i64,
    ) -> common::NamespaceLifecycleEventV2 {
        let mut event = common::NamespaceLifecycleEventV2 {
            schema_version: 2,
            chain_id: chain_id.into(),
            genesis_hash: genesis_hash.into(),
            action: common::NamespaceLifecycleAction::Transfer,
            namespace: namespace.into(),
            current_controller_ed25519_pubkey: hex::encode(current.verifying_key().as_bytes()),
            current_controller_evm_address: String::new(),
            next_controller_ed25519_pubkey: hex::encode(next.verifying_key().as_bytes()),
            next_controller_evm_address: "0x2222222222222222222222222222222222222222".into(),
            delegation_scopes: Vec::new(),
            delegation_expires_at: None,
            nonce,
            issued_at,
            expires_at,
            current_controller_signature: String::new(),
            next_controller_signature: String::new(),
            current_controller_pq_pubkey: None,
            current_controller_pq_signature: None,
            next_controller_pq_pubkey: None,
            next_controller_pq_signature: None,
            authority_proof_digest: String::new(),
            authority_certificate: None,
        };
        let message = event.signing_message();
        event.current_controller_signature =
            hex::encode(current.sign(message.as_bytes()).to_bytes());
        event.next_controller_signature = hex::encode(next.sign(message.as_bytes()).to_bytes());
        event
    }

    async fn establish_test_namespace_controller(
        state: &SharedState,
        namespace_name: &str,
        controller_pubkey: String,
    ) -> anyhow::Result<String> {
        let record = ChainRecord {
            id: PackageId::new("npm", namespace_name, "1.0.0"),
            content_hash: common::sha256_hex(namespace_name.as_bytes()),
            ipfs_cid: "bafylifecycletest".into(),
            publisher_pubkey: controller_pubkey,
            block_hash: "0xabc123".into(),
            published_at: chrono::Utc::now(),
            status: PackageStatus::Verified,
            ..ChainRecord::default()
        };
        let namespace = common::package_namespace_prefix(&record.id);
        state.read().await.chain.save_package(&record)?;
        Ok(namespace)
    }

    async fn spawn_mock_staking_rpc(staked_balance: u64) -> String {
        async fn handle_rpc(Json(payload): Json<Value>, staked_result: String) -> Json<Value> {
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": payload.get("id").cloned().unwrap_or_else(|| serde_json::json!(1)),
                "result": staked_result,
            }))
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let staked_result = format!("0x{:064x}", staked_balance);
        let app = Router::new().route(
            "/",
            post({
                let staked_result = staked_result.clone();
                move |payload| handle_rpc(payload, staked_result.clone())
            }),
        );

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        format!("http://{}", addr)
    }

    async fn make_test_state(
        staked_balance: u64,
    ) -> anyhow::Result<(
        SharedState,
        TempDir,
        P2PHandle,
        FinalizedTxSender,
        crate::finalized_tx::FinalizedTxReceiver,
    )> {
        let rpc_url = spawn_mock_staking_rpc(staked_balance).await;
        let tempdir = tempfile::tempdir()?;
        let chain = crate::chain_store::ChainStore::open(tempdir.path())?;
        let (p2p_sender, _p2p_receiver) = mpsc::channel(4);
        let p2p_handle = P2PHandle { sender: p2p_sender };
        let (tx_sender, tx_receiver) = crate::finalized_tx::channel();

        let state = Arc::new(RwLock::new(crate::NodeState {
            chain,
            pending_pool: PendingPool::new(),
            publisher_index: PublisherIndex::new(),
            validator_set_bootstrap: common::ValidatorSet::default(),
            validator_set_snapshot: Arc::new(crate::state::ArcSwap::from_pointee(
                common::ValidatorSet::default(),
            )),
            validator_set: common::ValidatorSet::default(),
            package_rounds: HashMap::new(),
            package_committees: HashMap::new(),
            config: crate::config::NodeConfig {
                chain_id: "creg-api-test".into(),
                data_dir: tempdir.path().to_path_buf(),
                eth_rpc_url: rpc_url,
                staking_addr: "0x1000000000000000000000000000000000000001".into(),
                ..Default::default()
            },
            p2p_status: P2PStatus::default(),
            bridge_status: BridgeStatus::default(),
            vrf_proofs: HashMap::new(),
            decryption_shares: HashMap::new(),
            validator_registrations: HashMap::new(),
            validator_set_sync: crate::state::ValidatorSetSyncStatus::default(),
            view_change_certs: HashMap::new(),
            reorgs: Vec::new(),
            pbft_engine: crate::state::PbftEngine::new(),
            forced_inclusion_tracker: crate::state::ForcedInclusionTracker::new(),
            sync_lag_blocks: 0,
            sync_max_peer_tip: 0,
            reward_emissions_succeeded: 0,
            reward_emissions_failed: 0,
            reward_emissions_skipped: 0,
            treasury_balance: 0,
            pending_rewards_estimate: 0,
            total_rewards_distributed: 0,
            rewards_pool_balance: 0,
            last_incentives_refresh: None,
            publisher_stake_cache: HashMap::new(),
            equivocation: crate::equivocation_monitor::EquivocationMonitor::disabled(),
        }));

        Ok((state, tempdir, p2p_handle, tx_sender, tx_receiver))
    }

    fn transition_request_for_tip(
        effective_from_height: u64,
        previous_block_hash: String,
    ) -> common::AuthenticatedValidatorSetSnapshot {
        let validators = common::ValidatorSet::default();
        common::AuthenticatedValidatorSetSnapshot {
            schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
            effective_from_height,
            previous_block_hash,
            previous_validator_set_hash: common::canonical_validator_set_hash(&validators),
            validator_set_hash: common::canonical_validator_set_hash(&validators),
            validators,
            transition_signatures: Vec::new(),
        }
    }

    fn signed_checkpoint_for_tip(
        effective_from_height: u64,
        previous_block_hash: String,
    ) -> common::AuthenticatedValidatorSetSnapshot {
        let signing_key = SigningKey::from_bytes(&[71u8; 32]);
        let validator = common::Validator {
            id: "checkpoint-validator".into(),
            alias: "checkpoint-validator".into(),
            pubkey: hex::encode(signing_key.verifying_key().as_bytes()),
            eth_address: String::new(),
            stake: 100,
            reputation: 100,
            status: "online".into(),
            performance_score: 500,
            contribution_count: 0,
            pq_pubkey: None,
        };
        let validators = common::ValidatorSet::new(vec![validator]);
        let mut checkpoint = common::AuthenticatedValidatorSetSnapshot {
            schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
            effective_from_height,
            previous_block_hash,
            previous_validator_set_hash: common::canonical_validator_set_hash(&validators),
            validator_set_hash: common::canonical_validator_set_hash(&validators),
            validators,
            transition_signatures: Vec::new(),
        };
        let message = common::validator_set_transition_message(&checkpoint);
        let signer_id = checkpoint.validators.validators[0].id.clone();
        let signer_pubkey = checkpoint.validators.validators[0].pubkey.clone();
        checkpoint
            .transition_signatures
            .push(common::ValidatorSetTransitionSignature {
                validator_id: signer_id,
                validator_pubkey: signer_pubkey,
                signature: hex::encode(signing_key.sign(message.as_bytes()).to_bytes()),
                pq_signature: None,
            });
        checkpoint
    }

    #[tokio::test]
    async fn equivocation_evidence_is_served_and_verifiable_by_clients() -> anyhow::Result<()> {
        let (state, tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        {
            let mut s = state.write().await;
            s.equivocation = crate::equivocation_monitor::EquivocationMonitor::new(
                true,
                Some(
                    tempdir
                        .path()
                        .join(crate::equivocation_monitor::EVIDENCE_DIR),
                ),
            );
            // Two different proposals for the next height, and one validator
            // PREPARE-signing both of them.
            let mut first = common::Block::genesis().header;
            first.height = s.chain.tip_height()? + 1;
            first.prev_hash = s.chain.tip_hash()?;
            first.merkle_root = common::sha256_hex(b"first");
            let mut second = first.clone();
            second.merkle_root = common::sha256_hex(b"second");
            s.observe_proposal_for_equivocation(&first);
            s.observe_proposal_for_equivocation(&second);

            let key = SigningKey::from_bytes(&[7u8; 32]);
            for header in [&first, &second] {
                let block_hash = consensus::slashing_relay::header_hash(header);
                let message = consensus::pbft::pbft_signature_message("prepare", &block_hash);
                let signature = common::BlockSignature {
                    validator_id: "validator-1".into(),
                    pubkey: hex::encode(key.verifying_key().as_bytes()),
                    signature: hex::encode(key.sign(message.as_bytes()).to_bytes()),
                    pq_signature: None,
                };
                s.observe_vote_for_equivocation(
                    consensus::slashing_relay::VotePhase::Prepare,
                    &block_hash,
                    &signature,
                );
            }
            assert_eq!(s.equivocation.evidence_count(), 1);
        }

        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let response = app
            .clone()
            .oneshot(Request::get("/v1/public/evidence/equivocation").body(Body::empty())?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await?)?;
        assert_eq!(body["detection_enabled"], true);
        assert_eq!(body["count"], 1);

        // A client verifies the served evidence without trusting this node.
        let served: consensus::slashing_relay::EquivocationEvidence =
            serde_json::from_value(body["evidence"][0].clone())?;
        served.verify()?;

        let one = app
            .clone()
            .oneshot(
                Request::get(format!(
                    "/v1/public/evidence/equivocation/{}",
                    served.evidence_id
                ))
                .body(Body::empty())?,
            )
            .await?;
        assert_eq!(one.status(), StatusCode::OK);
        let missing = app
            .oneshot(Request::get("/v1/public/evidence/equivocation/00").body(Body::empty())?)
            .await?;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    #[tokio::test]
    async fn exact_configured_checkpoint_bootstraps_pruned_node_and_returns_accepted(
    ) -> anyhow::Result<()> {
        let (state, tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let tip_hash = state.read().await.chain.tip_hash()?;
        let checkpoint = signed_checkpoint_for_tip(1, tip_hash);
        let mut received_without_configured_witness = checkpoint.clone();
        received_without_configured_witness
            .transition_signatures
            .clear();

        // Model a rebuilt node whose pre-checkpoint authority history was
        // intentionally pruned. The prior validator set must not be required
        // to install the exact independently configured trust root.
        let history_path = tempdir.path().join("validator-set-history.json");
        if history_path.exists() {
            std::fs::remove_file(&history_path)?;
        }
        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let response = crate::validator_set_history::with_checkpoint_env_override(
            Some(serde_json::to_string(&checkpoint)?),
            app.oneshot(
                Request::post("/v1/validator/set-transitions")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(
                        &received_without_configured_witness,
                    )?))?,
            ),
        )
        .await?;

        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let persisted = crate::validator_set_history::load_checked(tempdir.path())?;
        assert_eq!(persisted.len(), 1);
        let persisted_checkpoint = persisted[0]
            .certificate
            .as_ref()
            .expect("checkpoint certificate is persisted");
        assert_eq!(
            common::validator_snapshot_certificate_hash(persisted_checkpoint),
            common::validator_snapshot_certificate_hash(&checkpoint)
        );
        assert_eq!(
            common::validator_snapshot_witness_hash(persisted_checkpoint),
            common::validator_snapshot_witness_hash(&checkpoint),
            "API ingress must retain and gossip the configured witness, never received alternate bytes"
        );
        Ok(())
    }

    #[tokio::test]
    async fn transition_routes_distinguish_local_corruption_stale_and_bad_checkpoint(
    ) -> anyhow::Result<()> {
        let (state, tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let app = router(
            state.clone(),
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let tip_hash = state.read().await.chain.tip_hash()?;
        let history_path = tempdir.path().join("validator-set-history.json");
        std::fs::write(&history_path, b"{malformed-history")?;

        let get_response = app
            .clone()
            .oneshot(Request::get("/v1/validator/set-transitions").body(Body::empty())?)
            .await?;
        assert_eq!(get_response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let next = transition_request_for_tip(1, tip_hash.clone());
        let post_response = crate::validator_set_history::with_checkpoint_env_override(
            None,
            app.clone().oneshot(
                Request::post("/v1/validator/set-transitions")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&next)?))?,
            ),
        )
        .await?;
        assert_eq!(post_response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        std::fs::remove_file(&history_path)?;
        let stale = transition_request_for_tip(2, tip_hash);
        let stale_response = crate::validator_set_history::with_checkpoint_env_override(
            None,
            app.clone().oneshot(
                Request::post("/v1/validator/set-transitions")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&stale)?))?,
            ),
        )
        .await?;
        assert_eq!(stale_response.status(), StatusCode::CONFLICT);

        let checkpoint_response = crate::validator_set_history::with_checkpoint_env_override(
            Some("{not-json".into()),
            app.oneshot(
                Request::post("/v1/validator/set-transitions")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&stale)?))?,
            ),
        )
        .await?;
        assert_eq!(
            checkpoint_response.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        Ok(())
    }

    #[tokio::test]
    async fn transition_post_has_a_one_mibibyte_route_cap() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let response = app
            .oneshot(
                Request::post("/v1/validator/set-transitions")
                    .header("content-type", "application/json")
                    .body(Body::from(vec![
                        b' ';
                        VALIDATOR_TRANSITION_MAX_BODY_BYTES + 1
                    ]))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        Ok(())
    }

    fn make_submit_request(req: &PublishRequest) -> SubmitRequest {
        let manifest_json = serde_json::to_string(&req.manifest).unwrap();
        let manifest_hash = common::sha256_hex(manifest_json.as_bytes());
        SubmitRequest {
            ecosystem: req.id.ecosystem.clone(),
            name: req.id.name.clone(),
            version: req.id.version.clone(),
            content_hash: req.content_hash.clone(),
            ipfs_cid: req.ipfs_cid.clone(),
            publisher_address: req.publisher_address.clone(),
            publisher_pubkey: req.publisher_pubkey.clone(),
            signature: req.signature.clone(),
            // CR-02: legacy ZK admission attestations are retired and must be empty.
            publisher_attestation_proof: vec![],
            claimed_static_analysis_score: 0,
            claimed_sandbox_safe: false,
            publisher_pubkeys: req.publisher_pubkeys.clone(),
            signatures: req.signatures.clone(),
            threshold: req.threshold as u32,
            manifest_json,
            manifest_hash,
            publisher_evm_signature: req.publisher_evm_signature.clone(),
            publisher_nonce: req.publisher_nonce.clone(),
            publisher_expires_at: req.publisher_expires_at,
            source_hash: req.source_hash.clone(),
            ownership_claim: req.ownership_claim.clone(),
            publisher_chain_id: req.publisher_chain_id.clone(),
            publisher_staking_contract: req.publisher_staking_contract.clone(),
            publisher_issued_at: req.submitted_at.timestamp(),
            publisher_authorization_version: req.publisher_authorization_version as u32,
            publisher_genesis_hash: req.publisher_genesis_hash.clone(),
            ownership_proof_json: req
                .ownership_proof
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .unwrap()
                .unwrap_or_default(),
            namespace_authority_certificate_json: req
                .namespace_authority_certificate
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .unwrap()
                .unwrap_or_default(),
            shielded: req.shielded,
            key_bundle: req.key_bundle.clone().unwrap_or_default(),
            pgp_signature: req.pgp_signature.clone().unwrap_or_default(),
            pgp_public_key: req.pgp_public_key.clone().unwrap_or_default(),
            publisher_pq_pubkeys: req.publisher_pq_pubkeys.clone(),
            pq_signatures: req.pq_signatures.clone(),
        }
    }

    #[test]
    fn single_sig_verifies() {
        let (sk, pk) = make_keypair();
        let req = make_request_with_sigs(vec![], vec![], 0);
        let msg =
            common::publish_signature_message(&req.id, &req.content_hash, &req.publisher_address);
        let sig = sk.sign(msg.as_bytes());

        let req = PublishRequest {
            publisher_pubkey: pk,
            signature: hex::encode(sig.to_bytes()),
            ..req
        };
        assert!(verify_publish_sig(&req).is_ok());
    }

    #[test]
    fn single_sig_rejects_bad_signature() {
        let (_sk, pk) = make_keypair();
        let req = PublishRequest {
            publisher_pubkey: pk,
            signature: "deadbeef".repeat(8),
            ..make_request_with_sigs(vec![], vec![], 0)
        };
        assert!(verify_publish_sig(&req).is_err());
    }

    #[test]
    fn multisig_2_of_3_verifies() {
        let (sk1, pk1) = make_keypair();
        let (sk2, pk2) = make_keypair();
        let (_sk3, pk3) = make_keypair();

        let publisher_address = "0x1111111111111111111111111111111111111111";

        let msg = common::publish_signature_message(
            &PackageId::new("npm", "test", "1.0.0"),
            &common::sha256_hex(b"test"),
            publisher_address,
        );
        let sig1 = sk1.sign(msg.as_bytes());
        let sig2 = sk2.sign(msg.as_bytes());

        let mut req = make_request_with_sigs(
            vec![pk1.clone(), pk2.clone(), pk3.clone()],
            vec![
                hex::encode(sig1.to_bytes()),
                hex::encode(sig2.to_bytes()),
                String::new(),
            ],
            2,
        );
        req.publisher_address = publisher_address.into();
        assert!(verify_publish_sig(&req).is_ok());
    }

    #[test]
    fn multisig_rejects_insufficient_sigs() {
        let (sk1, pk1) = make_keypair();
        let (_sk2, pk2) = make_keypair();
        let (_sk3, pk3) = make_keypair();

        let publisher_address = "0x1111111111111111111111111111111111111111";

        let msg = common::publish_signature_message(
            &PackageId::new("npm", "test", "1.0.0"),
            &common::sha256_hex(b"test"),
            publisher_address,
        );
        let sig1 = sk1.sign(msg.as_bytes());

        let mut req = make_request_with_sigs(
            vec![pk1.clone(), pk2.clone(), pk3.clone()],
            vec![hex::encode(sig1.to_bytes()), String::new(), String::new()],
            2,
        );
        req.publisher_address = publisher_address.into();
        assert!(verify_publish_sig(&req).is_err());
    }

    #[test]
    fn multisig_3_of_3_verifies() {
        let (sk1, pk1) = make_keypair();
        let (sk2, pk2) = make_keypair();
        let (sk3, pk3) = make_keypair();

        let publisher_address = "0x1111111111111111111111111111111111111111";

        let msg = common::publish_signature_message(
            &PackageId::new("npm", "test", "1.0.0"),
            &common::sha256_hex(b"test"),
            publisher_address,
        );
        let sig1 = sk1.sign(msg.as_bytes());
        let sig2 = sk2.sign(msg.as_bytes());
        let sig3 = sk3.sign(msg.as_bytes());

        let mut req = make_request_with_sigs(
            vec![pk1.clone(), pk2.clone(), pk3.clone()],
            vec![
                hex::encode(sig1.to_bytes()),
                hex::encode(sig2.to_bytes()),
                hex::encode(sig3.to_bytes()),
            ],
            3,
        );
        req.publisher_address = publisher_address.into();
        assert!(verify_publish_sig(&req).is_ok());
    }

    #[test]
    fn multisig_rejects_mismatched_counts() {
        let req = make_request_with_sigs(vec!["aa".into(), "bb".into()], vec!["cc".into()], 2);
        assert!(verify_publish_sig(&req).is_err());
    }

    #[test]
    fn multisig_rejects_duplicate_pubkeys_even_with_duplicate_signatures() {
        let (sk, pk) = make_keypair();
        let req_base = make_request_with_sigs(vec![], vec![], 0);
        let msg = common::publish_signature_message(
            &req_base.id,
            &req_base.content_hash,
            &req_base.publisher_address,
        );
        let sig = hex::encode(sk.sign(msg.as_bytes()).to_bytes());
        let req = PublishRequest {
            publisher_pubkeys: vec![pk.clone(), pk],
            signatures: vec![sig.clone(), sig],
            threshold: 2,
            ..req_base
        };
        assert!(verify_publish_sig(&req).is_err());
    }

    #[test]
    fn validator_identity_registration_accepts_dual_ownership_proofs() {
        let (evm_key, evm_address) = make_evm_keypair();
        let (ed_key, ed_pubkey) = make_keypair();
        let message = validator_identity_registration_message(
            "creg-testnet-1",
            &evm_address,
            "node-1",
            &ed_pubkey,
            "nonce-1",
        );
        let evm_signature = sign_evm_personal_message(&evm_key, &message);
        let ed25519_signature = hex::encode(ed_key.sign(message.as_bytes()).to_bytes());

        assert!(verify_validator_identity_proofs(
            "creg-testnet-1",
            &evm_address,
            "node-1",
            &ed_pubkey,
            "nonce-1",
            &evm_signature,
            &ed25519_signature,
        )
        .is_ok());
    }

    #[test]
    fn validator_identity_registration_rejects_wrong_evm_signer() {
        let (_evm_key, evm_address) = make_evm_keypair();
        let (attacker_key, _) = make_evm_keypair();
        let (ed_key, ed_pubkey) = make_keypair();
        let message = validator_identity_registration_message(
            "creg-testnet-1",
            &evm_address,
            "node-1",
            &ed_pubkey,
            "nonce-1",
        );
        let evm_signature = sign_evm_personal_message(&attacker_key, &message);
        let ed25519_signature = hex::encode(ed_key.sign(message.as_bytes()).to_bytes());

        assert!(verify_validator_identity_proofs(
            "creg-testnet-1",
            &evm_address,
            "node-1",
            &ed_pubkey,
            "nonce-1",
            &evm_signature,
            &ed25519_signature,
        )
        .is_err());
    }

    #[test]
    fn validator_identity_registration_rejects_wrong_ed25519_signer() {
        let (evm_key, evm_address) = make_evm_keypair();
        let (_ed_key, ed_pubkey) = make_keypair();
        let (attacker_ed_key, _) = make_keypair();
        let message = validator_identity_registration_message(
            "creg-testnet-1",
            &evm_address,
            "node-1",
            &ed_pubkey,
            "nonce-1",
        );
        let evm_signature = sign_evm_personal_message(&evm_key, &message);
        let ed25519_signature = hex::encode(attacker_ed_key.sign(message.as_bytes()).to_bytes());

        assert!(verify_validator_identity_proofs(
            "creg-testnet-1",
            &evm_address,
            "node-1",
            &ed_pubkey,
            "nonce-1",
            &evm_signature,
            &ed25519_signature,
        )
        .is_err());
    }

    #[tokio::test]
    async fn rest_register_validator_identity_requires_ownership_proofs() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let chain_id = {
            let s = state.read().await;
            node_chain_id(&s.config)
        };
        let (evm_key, evm_address) = make_evm_keypair();
        let (ed_key, ed_pubkey) = make_keypair();
        let event_bus = new_event_bus();
        let app = router(
            state.clone(),
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let valid_request =
            identity_proof_request(&chain_id, &evm_key, &evm_address, &ed_key, &ed_pubkey);
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/validators/register")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&valid_request)?))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert!(state
            .read()
            .await
            .validator_registrations
            .contains_key(&evm_address));

        let (attacker_key, _) = make_evm_keypair();
        let invalid_request =
            identity_proof_request(&chain_id, &attacker_key, &evm_address, &ed_key, &ed_pubkey);
        let response = app
            .oneshot(
                Request::post("/v1/validators/register")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&invalid_request)?))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        Ok(())
    }

    #[tokio::test]
    async fn rest_register_validator_identity_binds_a_verified_pq_key() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let chain_id = {
            let s = state.read().await;
            node_chain_id(&s.config)
        };
        let (evm_key, evm_address) = make_evm_keypair();
        let (ed_key, ed_pubkey) = make_keypair();
        let hybrid = common::crypto::SigningKey::hybrid_from_seeds(&ed_key.to_bytes(), &[42; 32]);
        let binding = common::PqKeyBindingV1::sign_with("node-1", chain_id.clone(), &hybrid)?;
        let app = router(
            state.clone(),
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let post = |body: serde_json::Value| {
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(
                        Request::post("/v1/validators/register")
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&body)?))?,
                    )
                    .await?;
                anyhow::Ok(response.status())
            }
        };
        let stored_pq = || async {
            state
                .read()
                .await
                .validator_registrations
                .get(&evm_address)
                .and_then(|registration| registration.pq_pubkey.clone())
        };
        let classical =
            identity_proof_request(&chain_id, &evm_key, &evm_address, &ed_key, &ed_pubkey);

        // Half a binding is malformed.
        let mut half = classical.clone();
        half["pq_pubkey"] = serde_json::json!(binding.pq_pubkey);
        assert_eq!(post(half).await?, StatusCode::BAD_REQUEST);

        // A binding signed for another chain is not proof for this one.
        let foreign = common::PqKeyBindingV1::sign_with("node-1", "creg-other-1", &hybrid)?;
        let mut wrong_chain = classical.clone();
        wrong_chain["pq_pubkey"] = serde_json::json!(foreign.pq_pubkey);
        wrong_chain["pq_binding_signature"] = serde_json::json!(foreign.compact_signature());
        assert_eq!(post(wrong_chain).await?, StatusCode::UNAUTHORIZED);
        assert_eq!(stored_pq().await, None);

        let mut bound = classical.clone();
        bound["pq_pubkey"] = serde_json::json!(binding.pq_pubkey);
        bound["pq_binding_signature"] = serde_json::json!(binding.compact_signature());
        assert_eq!(post(bound).await?, StatusCode::ACCEPTED);
        assert_eq!(stored_pq().await, Some(binding.pq_pubkey.clone()));

        // Replaying the classical proof keeps the bound key.
        assert_eq!(post(classical).await?, StatusCode::ACCEPTED);
        assert_eq!(stored_pq().await, Some(binding.pq_pubkey.clone()));

        // Another wallet cannot claim the same ML-DSA-44 key.
        let (other_evm_key, other_evm_address) = make_evm_keypair();
        let (other_ed_key, other_ed_pubkey) = make_keypair();
        let other_hybrid =
            common::crypto::SigningKey::hybrid_from_seeds(&other_ed_key.to_bytes(), &[42; 32]);
        let mut other = identity_proof_request(
            &chain_id,
            &other_evm_key,
            &other_evm_address,
            &other_ed_key,
            &other_ed_pubkey,
        );
        // A distinct node ID, so only the ML-DSA-44 key collides.
        let message = validator_identity_registration_message(
            &chain_id,
            &other_evm_address,
            "node-2",
            &other_ed_pubkey,
            "registration-test-nonce",
        );
        other["node_id"] = serde_json::json!("node-2");
        other["evm_signature"] =
            serde_json::json!(sign_evm_personal_message(&other_evm_key, &message));
        other["ed25519_signature"] = serde_json::json!(hex::encode(
            other_ed_key.sign(message.as_bytes()).to_bytes()
        ));
        let other_binding = common::PqKeyBindingV1::sign_with("node-2", chain_id, &other_hybrid)?;
        assert_eq!(other_binding.pq_pubkey, binding.pq_pubkey);
        other["pq_pubkey"] = serde_json::json!(other_binding.pq_pubkey);
        other["pq_binding_signature"] = serde_json::json!(other_binding.compact_signature());
        assert_eq!(post(other).await?, StatusCode::CONFLICT);

        Ok(())
    }

    #[tokio::test]
    async fn rest_register_validator_identity_records_a_verified_pq_rotation() -> anyhow::Result<()>
    {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let chain_id = {
            let s = state.read().await;
            node_chain_id(&s.config)
        };
        let (evm_key, evm_address) = make_evm_keypair();
        let (ed_key, ed_pubkey) = make_keypair();
        let current = common::crypto::SigningKey::hybrid_from_seeds(&ed_key.to_bytes(), &[42; 32]);
        let next = common::crypto::SigningKey::hybrid_from_seeds(&ed_key.to_bytes(), &[43; 32]);
        let old_binding = common::PqKeyBindingV1::sign_with("node-1", chain_id.clone(), &current)?;
        let new_binding = common::PqKeyBindingV1::sign_with("node-1", chain_id.clone(), &next)?;
        let rotation =
            common::sign_pq_key_rotation("node-1", &chain_id, &current, &new_binding.pq_pubkey)?;
        let app = router(
            state.clone(),
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let post = |body: serde_json::Value| {
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(
                        Request::post("/v1/validators/register")
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&body)?))?,
                    )
                    .await?;
                anyhow::Ok(response.status())
            }
        };
        let stored = || async {
            state
                .read()
                .await
                .validator_registrations
                .get(&evm_address)
                .map(|registration| {
                    (
                        registration.pq_pubkey.clone(),
                        registration.pq_rotation_from.clone(),
                    )
                })
        };
        let classical =
            identity_proof_request(&chain_id, &evm_key, &evm_address, &ed_key, &ed_pubkey);
        let bound = |binding: &common::PqKeyBindingV1| {
            let mut request = classical.clone();
            request["pq_pubkey"] = serde_json::json!(binding.pq_pubkey);
            request["pq_binding_signature"] = serde_json::json!(binding.compact_signature());
            request
        };
        let rotating = |previous: &str, signature: &str| {
            let mut request = bound(&new_binding);
            request["pq_previous_pubkey"] = serde_json::json!(previous);
            request["pq_rotation_signature"] = serde_json::json!(signature);
            request
        };

        assert_eq!(post(bound(&old_binding)).await?, StatusCode::ACCEPTED);
        assert_eq!(
            stored().await,
            Some((Some(old_binding.pq_pubkey.clone()), None))
        );

        // Half a rotation, or one without the new key's binding, is malformed.
        let mut half = bound(&new_binding);
        half["pq_previous_pubkey"] = serde_json::json!(old_binding.pq_pubkey);
        assert_eq!(post(half).await?, StatusCode::BAD_REQUEST);
        let mut unbound = classical.clone();
        unbound["pq_previous_pubkey"] = serde_json::json!(old_binding.pq_pubkey);
        unbound["pq_rotation_signature"] = serde_json::json!(rotation);
        assert_eq!(post(unbound).await?, StatusCode::BAD_REQUEST);
        // Only the previous key can authorise it: the new key cannot.
        let by_new =
            common::sign_pq_key_rotation("node-1", &chain_id, &next, &old_binding.pq_pubkey)?;
        assert_eq!(
            post(rotating(&old_binding.pq_pubkey, &by_new)).await?,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            stored().await,
            Some((Some(old_binding.pq_pubkey.clone()), None))
        );

        assert_eq!(
            post(rotating(&old_binding.pq_pubkey, &rotation)).await?,
            StatusCode::ACCEPTED
        );
        let pending = Some((
            Some(new_binding.pq_pubkey.clone()),
            Some(old_binding.pq_pubkey.clone()),
        ));
        assert_eq!(stored().await, pending);

        // Replaying the old key's binding or the classical proof keeps it.
        assert_eq!(post(bound(&old_binding)).await?, StatusCode::ACCEPTED);
        assert_eq!(stored().await, pending);
        assert_eq!(post(classical.clone()).await?, StatusCode::ACCEPTED);
        assert_eq!(stored().await, pending);

        // Stripping the rotation from the gossiped proof does not cancel it.
        assert_eq!(post(bound(&new_binding)).await?, StatusCode::ACCEPTED);
        assert_eq!(stored().await, pending);

        // Binding a third key (which needs that key) replaces the rotation.
        let third = common::crypto::SigningKey::hybrid_from_seeds(&ed_key.to_bytes(), &[44; 32]);
        let third_binding = common::PqKeyBindingV1::sign_with("node-1", chain_id, &third)?;
        assert_eq!(post(bound(&third_binding)).await?, StatusCode::ACCEPTED);
        assert_eq!(stored().await, Some((Some(third_binding.pq_pubkey), None)));
        Ok(())
    }

    #[tokio::test]
    async fn certified_identity_survives_conflicting_registration_and_can_repair_it(
    ) -> anyhow::Result<()> {
        let (state, _tempdir, _, _, _) = make_test_state(0).await?;
        let (wallet_key, wallet) = make_evm_keypair();
        let (node_key, pubkey) = make_keypair();
        let (wrong_key, wrong_pubkey) = make_keypair();
        let chain_id = {
            let mut state = state.write().await;
            state
                .validator_set_bootstrap
                .validators
                .push(common::Validator {
                    id: "node-1".into(),
                    eth_address: wallet.clone(),
                    pubkey: pubkey.clone(),
                    stake: 100,
                    status: "active".into(),
                    ..Default::default()
                });
            state.validator_registrations.insert(
                wallet.clone(),
                ValidatorRegistrationStatus {
                    identity: ValidatorIdentity {
                        evm_address: wallet.clone(),
                        node_id: "another-node".into(),
                        ed25519_pubkey: wrong_pubkey.clone(),
                    },
                    registered_with_node: true,
                    ..Default::default()
                },
            );
            node_chain_id(&state.config)
        };
        let store = AttestationStore::new();
        let report = crate::consensus_admission::build_admission_status_report(
            &state,
            &store,
            Some(&wallet),
            Some("node-1"),
        )
        .await;
        assert_eq!(report.applicants.len(), 1);
        let applicant = &report.applicants[0];
        assert_eq!(applicant.ed25519_pubkey, pubkey);
        assert_eq!(applicant.stake_creg, 100);
        assert!(applicant.certified_member && applicant.registration_conflict);
        assert_eq!(applicant.stage, "activated_awaiting_first_vote");

        let proof = |key, pubkey: &str| {
            serde_json::from_value(identity_proof_request(
                &chain_id,
                &wallet_key,
                &wallet,
                key,
                pubkey,
            ))
        };
        let rejection = apply_validator_registration(&state, &proof(&wrong_key, &wrong_pubkey)?)
            .await
            .expect_err("wrong key must be rejected");
        assert_eq!(rejection.0, StatusCode::CONFLICT);
        assert_eq!(
            state.read().await.validator_registrations[&wallet]
                .identity
                .node_id,
            "another-node"
        );
        let repaired = apply_validator_registration(&state, &proof(&node_key, &pubkey)?)
            .await
            .map_err(|(_, error)| anyhow::anyhow!(error))?;
        assert_eq!(repaired.identity.node_id, "node-1");
        assert_eq!(repaired.identity.ed25519_pubkey, pubkey);
        Ok(())
    }

    #[tokio::test]
    async fn grouped_validator_register_alias_requires_ownership_proofs() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let chain_id = {
            let s = state.read().await;
            node_chain_id(&s.config)
        };
        let (evm_key, evm_address) = make_evm_keypair();
        let (ed_key, ed_pubkey) = make_keypair();
        let event_bus = new_event_bus();
        let app = router(
            state.clone(),
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let (attacker_key, _) = make_evm_keypair();
        let invalid_request =
            identity_proof_request(&chain_id, &attacker_key, &evm_address, &ed_key, &ed_pubkey);
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/validator/register")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&invalid_request)?))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!state
            .read()
            .await
            .validator_registrations
            .contains_key(&evm_address));

        let valid_request =
            identity_proof_request(&chain_id, &evm_key, &evm_address, &ed_key, &ed_pubkey);
        let response = app
            .oneshot(
                Request::post("/v1/validator/register")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&valid_request)?))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert!(state
            .read()
            .await
            .validator_registrations
            .contains_key(&evm_address));

        Ok(())
    }

    #[tokio::test]
    async fn rest_submit_package_rejects_unstaked_publishers() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let event_bus = new_event_bus();
        let app = router(
            state.clone(),
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let (chain_id, staking_contract) = {
            let state = state.read().await;
            (
                state.config.chain_id.clone(),
                state.config.staking_addr.clone(),
            )
        };
        let request = make_signed_request(&chain_id, &staking_contract);
        let canonical = request.id.canonical();

        let response = app
            .oneshot(
                Request::post("/v1/packages")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&request)?))?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_text = String::from_utf8(body.to_vec())?;
        assert!(body_text.contains("has no on-chain stake"));
        assert!(!state.read().await.pending_pool.contains(&canonical));

        Ok(())
    }

    #[tokio::test]
    async fn grouped_publisher_packages_alias_uses_admission() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let event_bus = new_event_bus();
        let app = router(
            state.clone(),
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let (chain_id, staking_contract) = {
            let state = state.read().await;
            (
                state.config.chain_id.clone(),
                state.config.staking_addr.clone(),
            )
        };
        let request = make_signed_request(&chain_id, &staking_contract);
        let canonical = request.id.canonical();

        let response = app
            .oneshot(
                Request::post("/v1/publisher/packages")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&request)?))?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_text = String::from_utf8(body.to_vec())?;
        assert!(body_text.contains("has no on-chain stake"));
        assert!(!state.read().await.pending_pool.contains(&canonical));

        Ok(())
    }

    #[tokio::test]
    async fn rest_router_mounts_json_rpc_endpoint() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let response = app
            .oneshot(
                Request::post("/rpc")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "creg_blockNumber",
                        "params": [],
                        "id": 1,
                    }))?))?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["result"], "0x0");
        assert_eq!(body_json["id"], 1);

        Ok(())
    }

    #[tokio::test]
    async fn transparency_latest_event_is_unsigned_and_not_install_eligible() -> anyhow::Result<()>
    {
        let _env_lock = api_env_lock().lock().await;
        let _log_key = EnvRestore::remove("CREG_TRANSPARENCY_LOG_KEY");
        let _signer_id = EnvRestore::remove("CREG_TRANSPARENCY_LOG_SIGNER_ID");
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        {
            let state = state.read().await;
            state.chain.append_transparency_event(
                "creg-test-log",
                "package-finalized",
                "npm:log-test@1.0.0",
                &common::sha256_hex(b"first payload"),
                "test-fixture",
                "2026-07-14T00:00:00Z",
            )?;
            state.chain.append_transparency_event(
                "creg-test-log",
                "revocation",
                "npm:log-test@1.0.0",
                &common::sha256_hex(b"second payload"),
                "test-fixture",
                "2026-07-14T00:01:00Z",
            )?;
        }
        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let missing_subject = app
            .clone()
            .oneshot(
                Request::get("/v1/public/transparency/creg-test-log/latest-event")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(missing_subject.status(), StatusCode::BAD_REQUEST);

        let response = app
            .clone()
            .oneshot(
                Request::get(
                    "/v1/public/transparency/creg-test-log/latest-event?subject=npm%3Alog-test%401.0.0",
                )
                .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["install_eligible"], false);
        assert_eq!(body_json["event"]["kind"], "revocation");
        assert_eq!(body_json["event"]["sequence"], 1);
        assert!(body_json["head"]["signature"].is_null());
        assert!(body_json["note"]
            .as_str()
            .unwrap_or("")
            .contains("Unsigned head"));

        let unsigned_signed_head = app
            .oneshot(
                Request::get("/v1/public/transparency/creg-test-log/signed-head")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(
            unsigned_signed_head.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        Ok(())
    }

    #[tokio::test]
    async fn transparency_signed_head_requires_log_key_and_verifies() -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let log_key = SigningKey::from_bytes(&[9u8; 32]);
        let pubkey = hex::encode(log_key.verifying_key().as_bytes());
        let _log_key =
            EnvRestore::set("CREG_TRANSPARENCY_LOG_KEY", hex::encode(log_key.to_bytes()));
        let _signer_id = EnvRestore::set("CREG_TRANSPARENCY_LOG_SIGNER_ID", "log-operator");
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        {
            let state = state.read().await;
            state.chain.append_transparency_event(
                "creg-test-log",
                "package-finalized",
                "npm:signed-head@1.0.0",
                &common::sha256_hex(b"payload"),
                "test-fixture",
                "2026-08-24T00:00:00Z",
            )?;
        }
        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let response = app
            .oneshot(
                Request::get("/v1/public/transparency/creg-test-log/signed-head")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let signed: common::SignedTreeHead = serde_json::from_slice(&body)?;
        common::verify_signed_tree_head(&signed, &pubkey)?;
        assert_eq!(signed.log_signer_id, "log-operator");
        assert_eq!(signed.head.log_id, "creg-test-log");
        Ok(())
    }

    #[tokio::test]
    async fn health_reports_build_provenance_without_changing_existing_fields() -> anyhow::Result<()>
    {
        let _env_lock = api_env_lock().lock().await;
        let _image_digest = EnvRestore::set("CREG_IMAGE_DIGEST", "sha256:wp14-test");
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let response = app
            .oneshot(Request::get("/v1/health").body(Body::empty())?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body: Value = serde_json::from_slice(&body)?;
        // Existing fields keep their shape (WP-1.4 must be additive).
        assert_eq!(body["status"], "ok");
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
        assert!(body["node_id"].is_string());
        assert!(body["is_validator"].is_boolean());
        assert!(body["sync"]["lag_blocks"].is_number());
        // New build object.
        assert!(body["build"]["git_revision"].is_string());
        assert!(body["build"]["features"].is_string());
        assert_eq!(body["build"]["release_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["build"]["image_digest"], "sha256:wp14-test");
        Ok(())
    }

    #[tokio::test]
    async fn rest_router_mounts_grouped_api_boundary_routes() -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "grouped-boundary-secret");
        let _operator_pubkey = EnvRestore::remove(OPERATOR_PUBKEY_ENV);
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let public_health = app
            .clone()
            .oneshot(Request::get("/v1/public/health").body(Body::empty())?)
            .await?;
        assert_eq!(public_health.status(), StatusCode::OK);

        let response = app
            .oneshot(
                Request::get("/v1/operator/api-boundaries")
                    .header(OPERATOR_KEY_HEADER, "grouped-boundary-secret")
                    .body(Body::empty())?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["preferred_prefixes"]["public"], "/v1/public");
        assert_eq!(
            body_json["preferred_prefixes"]["publisher"],
            "/v1/publisher"
        );
        assert_eq!(body_json["legacy_aliases"], "enabled");
        assert_eq!(body_json["private_route_auth"]["fail_closed"], true);
        assert!(body_json["routes"]
            .as_array()
            .map(|routes| routes.iter().any(|route| route["path"] == "/v1/internal/*"))
            .unwrap_or(false));

        Ok(())
    }

    #[tokio::test]
    async fn private_api_acl_fails_closed_without_operator_secret() -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _api_key = EnvRestore::remove(OPERATOR_API_KEY_ENV);
        let _operator_pubkey = EnvRestore::set(OPERATOR_PUBKEY_ENV, "ab".repeat(32));
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let response = app
            .oneshot(
                Request::get("/v1/operator/api-boundaries")
                    .header(OPERATOR_KEY_HEADER, "anything")
                    .body(Body::empty())?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_text = String::from_utf8(body.to_vec())?;
        assert!(body_text.contains(OPERATOR_API_KEY_ENV));

        Ok(())
    }

    #[tokio::test]
    async fn private_api_acl_protects_operator_and_internal_routes() -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "private-route-secret");
        let _operator_pubkey = EnvRestore::remove(OPERATOR_PUBKEY_ENV);
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let missing_operator_auth = app
            .clone()
            .oneshot(Request::get("/v1/operator/pending").body(Body::empty())?)
            .await?;
        assert_eq!(missing_operator_auth.status(), StatusCode::UNAUTHORIZED);

        let wrong_operator_auth = app
            .clone()
            .oneshot(
                Request::get("/v1/operator/pending")
                    .header(OPERATOR_KEY_HEADER, "wrong-secret")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(wrong_operator_auth.status(), StatusCode::UNAUTHORIZED);

        let authorized_operator = app
            .clone()
            .oneshot(
                Request::get("/v1/operator/pending")
                    .header(OPERATOR_KEY_HEADER, "private-route-secret")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(authorized_operator.status(), StatusCode::OK);

        let missing_internal_auth = app
            .clone()
            .oneshot(
                Request::post("/v1/internal/blocks/announce")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(missing_internal_auth.status(), StatusCode::UNAUTHORIZED);

        let missing_authority_auth = app
            .clone()
            .oneshot(
                Request::post("/v1/validator/namespace-authority/attest")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(missing_authority_auth.status(), StatusCode::UNAUTHORIZED);

        let authorized_authority_reaches_handler = app
            .clone()
            .oneshot(
                Request::post("/v1/validator/namespace-authority/attest")
                    .header(header::AUTHORIZATION, "Bearer private-route-secret")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_ne!(
            authorized_authority_reaches_handler.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_ne!(
            authorized_authority_reaches_handler.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let authorized_internal_reaches_handler = app
            .oneshot(
                Request::post("/v1/internal/blocks/announce")
                    .header(header::AUTHORIZATION, "Bearer private-route-secret")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_ne!(
            authorized_internal_reaches_handler.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_ne!(
            authorized_internal_reaches_handler.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        Ok(())
    }

    #[tokio::test]
    async fn rest_revoke_package_queues_transaction_via_router_sender() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, tx_receiver) = make_test_state(0).await?;
        state.write().await.config.is_validator = true;
        let (signing_key, publisher_pubkey) = make_keypair();
        let record = ChainRecord {
            id: PackageId::new("npm", "test", "1.0.0"),
            content_hash: common::sha256_hex(b"revocation-payload"),
            ipfs_cid: "bafyrevoketest".into(),
            publisher_pubkey: publisher_pubkey.clone(),
            block_hash: "0xabc123".into(),
            published_at: chrono::Utc::now(),
            status: PackageStatus::Verified,
            ..ChainRecord::default()
        };
        let canonical = record.id.canonical();
        {
            let s = state.read().await;
            s.chain.save_package(&record)?;
        }

        let reason = "malware detected".to_string();
        let signature = hex::encode(
            signing_key
                .sign(format!("{}:revoke:{}", canonical, reason).as_bytes())
                .to_bytes(),
        );
        let event_bus = new_event_bus();
        let app = router(
            state.clone(),
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let response = app
            .oneshot(
                Request::post(format!(
                    "/v1/packages/{}/revoke",
                    urlencoding::encode(&canonical)
                ))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&serde_json::json!({
                    "reason": reason.clone(),
                    "revoker_pubkey": publisher_pubkey.clone(),
                    "signature": signature,
                }))?))?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        let queued_tx = tx_receiver
            .lock()
            .await
            .recv()
            .await
            .expect("revoke transaction should be queued");
        match queued_tx {
            Transaction::RevokeV2 {
                request,
                evidence_hash,
                ..
            } => {
                assert_eq!(request.package_canonical, canonical);
                assert_eq!(request.reason, reason);
                assert_eq!(request.revoker_pubkey, publisher_pubkey);
                assert_eq!(evidence_hash, record.content_hash);
            }
            other => panic!("expected revoke transaction, got {:?}", other),
        }

        Ok(())
    }

    #[tokio::test]
    async fn namespace_lifecycle_route_queues_authenticated_transfer() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, tx_receiver) = make_test_state(0).await?;
        let (current, current_pubkey) = make_keypair();
        let (next, next_pubkey) = make_keypair();
        let namespace =
            establish_test_namespace_controller(&state, "lifecycle-route", current_pubkey).await?;
        let now = chrono::Utc::now();
        let event = signed_namespace_lifecycle_event(
            common::NamespaceLifecycleAction::Transfer,
            &namespace,
            &current,
            &next,
            1,
            now,
            now + chrono::Duration::hours(1),
        );
        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let mismatched = app
            .clone()
            .oneshot(
                Request::post("/v1/publisher/namespaces/delegate")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&event)?))?,
            )
            .await?;
        assert_eq!(mismatched.status(), StatusCode::BAD_REQUEST);
        assert!(
            tx_receiver.lock().await.try_recv().is_err(),
            "an action submitted to the wrong lifecycle endpoint must not be queued"
        );

        let response = app
            .oneshot(
                Request::post("/v1/publisher/namespaces/transfer")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&event)?))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let queued = tx_receiver
            .lock()
            .await
            .try_recv()
            .expect("transfer should be queued");
        match queued {
            common::Transaction::NamespaceLifecycle(queued) => {
                assert_eq!(queued.namespace, namespace);
                assert_eq!(queued.next_controller_ed25519_pubkey, next_pubkey);
            }
            other => panic!("expected namespace lifecycle transaction, got {other:?}"),
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn namespace_lifecycle_v2_preflight_and_enqueue_exclude_a_chain_writer(
    ) -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, tx_receiver) = make_test_state(0).await?;
        let (current, current_pubkey) = make_keypair();
        let (next, _next_pubkey) = make_keypair();
        let genesis_hash = "a".repeat(64);
        {
            let mut state = state.write().await;
            state.config.network_genesis_hash = genesis_hash.clone();
        }
        let namespace =
            establish_test_namespace_controller(&state, "lifecycle-v2-race", current_pubkey)
                .await?;
        let now = chrono::Utc::now().timestamp();
        let event = signed_namespace_lifecycle_event_v2(
            "creg-api-test",
            &genesis_hash,
            &namespace,
            &current,
            &next,
            1,
            now,
            now.saturating_add(3_600),
        );

        let preflight_complete = Arc::new(std::sync::Barrier::new(2));
        let resume = Arc::new(std::sync::Barrier::new(2));
        *NAMESPACE_LIFECYCLE_ADMISSION_TEST_HOOK
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(NamespaceLifecycleAdmissionTestHook {
                namespace: namespace.clone(),
                preflight_complete: Arc::clone(&preflight_complete),
                resume: Arc::clone(&resume),
            });

        let app = router(
            state.clone(),
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let request = tokio::spawn(async move {
            app.oneshot(
                Request::post("/v1/publisher/namespaces/transfer")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&event)?))?,
            )
            .await
            .map_err(anyhow::Error::from)
        });

        let reached = Arc::clone(&preflight_complete);
        tokio::task::spawn_blocking(move || {
            reached.wait();
        })
        .await?;

        let writer_state = Arc::clone(&state);
        let (writer_started_tx, writer_started_rx) = tokio::sync::oneshot::channel();
        let mut writer = tokio::spawn(async move {
            let _ = writer_started_tx.send(());
            let state = writer_state.write().await;
            let tip_height = state.chain.tip_height()?;
            let parent = state
                .chain
                .get_block_by_height(tip_height)?
                .ok_or_else(|| anyhow::anyhow!("test canonical parent is unavailable"))?;
            let block = common::Block {
                header: common::BlockHeader {
                    height: tip_height.saturating_add(1),
                    prev_hash: parent.hash(),
                    merkle_root: common::merkle_root(&[]),
                    proposer_id: "concurrent-chain-writer".into(),
                    timestamp: crate::block_time::next_live_timestamp(
                        parent.header.timestamp,
                        chrono::Utc::now(),
                    )?,
                    validator_set_hash: common::canonical_validator_set_hash(&state.validator_set),
                    vrf_output: None,
                    vrf_proof: None,
                    view_number: 0,
                    view_change_certificate: vec![],
                    status_root: None,
                },
                transactions: Vec::new(),
                pbft_signatures: Vec::new(),
            };
            state.chain.insert_block(&block)
        });
        writer_started_rx.await?;
        let early_writer_result =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut writer)
                .await
                .ok();
        let writer_finished_while_preflight_paused = early_writer_result.is_some();

        // Always release the request before asserting, so a regression cannot
        // strand a runtime worker at the test-only barrier.
        let release = Arc::clone(&resume);
        tokio::task::spawn_blocking(move || {
            release.wait();
        })
        .await?;
        let response_result = request.await;
        let writer_result = match early_writer_result {
            Some(result) => result,
            None => writer.await,
        };
        *NAMESPACE_LIFECYCLE_ADMISSION_TEST_HOOK
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;

        let response = response_result??;
        writer_result??;
        assert!(
            !writer_finished_while_preflight_paused,
            "a canonical writer must not advance the chain between lifecycle preflight and enqueue"
        );
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(state.read().await.chain.tip_height()?, 1);
        let queued = state.read().await.chain.finalized_work_for_tracker(99)?;
        assert_eq!(queued.len(), 1);
        assert_eq!(
            queued[0].1, 0,
            "durable work must retain the same tip height used by its preflight"
        );
        assert!(matches!(
            &queued[0].0,
            common::Transaction::NamespaceLifecycleV2(_)
        ));
        assert!(matches!(
            tx_receiver.lock().await.try_recv(),
            Ok(common::Transaction::NamespaceLifecycleV2(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn namespace_lifecycle_route_rejects_conflicting_controller_and_replay(
    ) -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let (controller, controller_pubkey) = make_keypair();
        let (next, _next_pubkey) = make_keypair();
        let namespace =
            establish_test_namespace_controller(&state, "lifecycle-conflict", controller_pubkey)
                .await?;
        let (attacker, _attacker_pubkey) = make_keypair();
        let now = chrono::Utc::now();
        let unauthorized = signed_namespace_lifecycle_event(
            common::NamespaceLifecycleAction::Transfer,
            &namespace,
            &attacker,
            &next,
            1,
            now,
            now + chrono::Duration::hours(1),
        );
        let valid = signed_namespace_lifecycle_event(
            common::NamespaceLifecycleAction::Delegate,
            &namespace,
            &controller,
            &next,
            2,
            now,
            now + chrono::Duration::hours(1),
        );
        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let unauthorized_response = app
            .clone()
            .oneshot(
                Request::post("/v1/publisher/namespaces/lifecycle")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unauthorized)?))?,
            )
            .await?;
        assert_eq!(unauthorized_response.status(), StatusCode::FORBIDDEN);

        let accepted = app
            .clone()
            .oneshot(
                Request::post("/v1/publisher/namespaces/lifecycle")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&valid)?))?,
            )
            .await?;
        assert_eq!(accepted.status(), StatusCode::OK);
        let replay = app
            .oneshot(
                Request::post("/v1/publisher/namespaces/lifecycle")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&valid)?))?,
            )
            .await?;
        assert_eq!(replay.status(), StatusCode::CONFLICT);
        Ok(())
    }

    #[tokio::test]
    async fn namespace_lifecycle_route_rejects_expired_and_unverified_recovery(
    ) -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let (current, current_pubkey) = make_keypair();
        let (next, _next_pubkey) = make_keypair();
        let namespace =
            establish_test_namespace_controller(&state, "lifecycle-expiry", current_pubkey).await?;
        let now = chrono::Utc::now();
        let expired = signed_namespace_lifecycle_event(
            common::NamespaceLifecycleAction::Transfer,
            &namespace,
            &current,
            &next,
            1,
            now - chrono::Duration::hours(2),
            now - chrono::Duration::hours(1),
        );
        let recovery = signed_namespace_lifecycle_event(
            common::NamespaceLifecycleAction::Recover,
            &namespace,
            &current,
            &next,
            2,
            now,
            now + chrono::Duration::hours(1),
        );
        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let expired_response = app
            .clone()
            .oneshot(
                Request::post("/v1/publisher/namespaces/lifecycle")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&expired)?))?,
            )
            .await?;
        assert_eq!(expired_response.status(), StatusCode::BAD_REQUEST);
        let recovery_response = app
            .oneshot(
                Request::post("/v1/publisher/namespaces/lifecycle")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&recovery)?))?,
            )
            .await?;
        assert_eq!(recovery_response.status(), StatusCode::CONFLICT);
        Ok(())
    }

    #[tokio::test]
    async fn grpc_submit_package_rejects_unstaked_publishers() -> anyhow::Result<()> {
        let (state, _tempdir, _p2p_handle, _tx_sender, _tx_receiver) = make_test_state(0).await?;
        let service = crate::grpc::server::MyRegistry::new(state.clone());
        let (chain_id, staking_contract) = {
            let state = state.read().await;
            (
                state.config.chain_id.clone(),
                state.config.staking_addr.clone(),
            )
        };
        let publish_req = make_signed_request(&chain_id, &staking_contract);
        let canonical = publish_req.id.canonical();
        let result = service
            .submit_package(GrpcRequest::new(make_submit_request(&publish_req)))
            .await;

        let status = result.expect_err("unstaked publishers must be rejected");
        assert_eq!(status.code(), Code::PermissionDenied);
        assert!(status.message().contains("has no on-chain stake"));
        assert!(!state.read().await.pending_pool.contains(&canonical));

        Ok(())
    }

    #[tokio::test]
    async fn grpc_dual_key_proof_requires_signed_issued_at() -> anyhow::Result<()> {
        let (state, _tempdir, _p2p_handle, _tx_sender, _tx_receiver) = make_test_state(0).await?;
        let service = crate::grpc::server::MyRegistry::new(state.clone());
        let (chain_id, staking_contract) = {
            let state = state.read().await;
            (
                state.config.chain_id.clone(),
                state.config.staking_addr.clone(),
            )
        };
        let publish_req = make_signed_request(&chain_id, &staking_contract);
        let mut grpc_req = make_submit_request(&publish_req);
        grpc_req.publisher_issued_at = 0;

        let status = service
            .submit_package(GrpcRequest::new(grpc_req))
            .await
            .expect_err("a dual-key proof without its signed issued-at must fail closed");
        assert_eq!(status.code(), Code::InvalidArgument);
        assert!(status.message().contains("publisher_issued_at is required"));

        Ok(())
    }

    #[tokio::test]
    async fn rest_receive_vote_preserves_ml_model_version() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let (signing_key, validator_pubkey) = make_keypair();
        let canonical = "npm:test@1.0.0";
        let content_hash = common::sha256_hex(b"vote-payload");
        let ml_model_version = "creg-detect-v2.0.0";

        {
            let mut s = state.write().await;
            s.set_validator_set(common::ValidatorSet::new(vec![validator(
                "node-1",
                &validator_pubkey,
            )]));
        }

        let event_bus = new_event_bus();
        let app = router(
            state.clone(),
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let vote = make_vote_message(
            canonical,
            &content_hash,
            "node-1",
            &signing_key,
            &validator_pubkey,
            ml_model_version,
            true,
        );

        let response = app
            .oneshot(
                Request::post("/v1/consensus/vote")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&vote)?))?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::OK);

        let s = state.read().await;
        let stored = s
            .package_round(canonical)
            .and_then(|round| round.signatures().first())
            .expect("vote should be stored");
        assert_eq!(stored.ml_model_version, ml_model_version);

        Ok(())
    }

    #[tokio::test]
    async fn rest_receive_vote_rejects_degraded_scanner_profile() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let (signing_key, validator_pubkey) = make_keypair();
        let canonical = "npm:test@1.0.0";
        let content_hash = common::sha256_hex(b"vote-payload");

        {
            let mut s = state.write().await;
            s.set_validator_set(common::ValidatorSet::new(vec![validator(
                "node-1",
                &validator_pubkey,
            )]));
        }

        let event_bus = new_event_bus();
        let app = router(
            state.clone(),
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let vote = make_vote_message(
            canonical,
            &content_hash,
            "node-1",
            &signing_key,
            &validator_pubkey,
            "degraded-no-model",
            true,
        );

        let response = app
            .oneshot(
                Request::post("/v1/consensus/vote")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&vote)?))?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(state.read().await.package_round(canonical).is_none());

        Ok(())
    }

    #[tokio::test]
    async fn rest_receive_vote_replaces_duplicate_validator_entry_in_round() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let (signing_key, validator_pubkey) = make_keypair();
        let canonical = "npm:test@1.0.0";
        let content_hash = common::sha256_hex(b"vote-payload");

        {
            let mut s = state.write().await;
            s.set_validator_set(common::ValidatorSet::new(vec![validator(
                "node-1",
                &validator_pubkey,
            )]));
        }

        let event_bus = new_event_bus();
        let app = router(
            state.clone(),
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let approve_vote = make_vote_message(
            canonical,
            &content_hash,
            "node-1",
            &signing_key,
            &validator_pubkey,
            "creg-detect-v1.0.0",
            true,
        );
        let mut reject_vote = make_vote_message(
            canonical,
            &content_hash,
            "node-1",
            &signing_key,
            &validator_pubkey,
            "creg-detect-v2.0.0",
            false,
        );
        reject_vote.reject_reason = Some("malicious".to_string());

        for vote in [approve_vote, reject_vote] {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/v1/consensus/vote")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&vote)?))?,
                )
                .await?;

            assert_eq!(response.status(), StatusCode::OK);
        }

        let s = state.read().await;
        let round = s.package_round(canonical).expect("round should exist");
        assert_eq!(round.vote_count(), 1);
        let stored = round.signatures().first().expect("vote should be stored");
        assert_eq!(stored.ml_model_version, "creg-detect-v2.0.0");
        assert!(matches!(
            &stored.vote,
            common::ValidatorVote::Reject { reason } if reason == "malicious"
        ));

        Ok(())
    }

    #[tokio::test]
    async fn consensus_state_exposes_vote_metadata() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let (_signing_key, validator_pubkey) = make_keypair();
        let bundles = test_analysis_bundles();
        let deterministic_risk = test_deterministic_risk();
        let canonical = "npm:test@1.0.0";

        {
            let mut s = state.write().await;
            s.set_validator_set(common::ValidatorSet::new(vec![validator(
                "node-1",
                &validator_pubkey,
            )]));
            s.record_package_vote(
                canonical,
                common::ValidatorSignature {
                    validator_id: "node-1".into(),
                    validator_pubkey,
                    signature: "vote-sig".into(),
                    vote: common::ValidatorVote::Approve,
                    signed_at: chrono::Utc::now(),
                    ml_model_version: "creg-detect-v1.0.0".into(),
                    analysis_bundles: bundles.clone(),
                    evidence_digest: "evidence-digest-1".into(),
                    deterministic_risk: deterministic_risk.clone(),
                    is_mandatory: true,
                    ..Default::default()
                },
            );
        }

        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let response = app
            .oneshot(Request::get("/v1/consensus/state").body(Body::empty())?)
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: serde_json::Value = serde_json::from_slice(&body)?;
        let round = &body_json["active_rounds"][0];

        assert_eq!(round["consensus_subject"], canonical);
        assert_eq!(
            round["votes"][0]["analysis_bundles"]["policy_bundle_id"],
            bundles.policy_bundle_id
        );
        assert_eq!(round["votes"][0]["evidence_digest"], "evidence-digest-1");
        assert_eq!(
            round["votes"][0]["deterministic_risk"]["disposition"],
            deterministic_risk.disposition
        );

        Ok(())
    }

    #[tokio::test]
    async fn get_package_exposes_deterministic_risk_and_bundle_metadata() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let (_signing_key, publisher_pubkey) = make_keypair();
        let bundles = test_analysis_bundles();
        let deterministic_risk = test_deterministic_risk();
        let record = ChainRecord {
            id: PackageId::new("npm", "test", "1.0.0"),
            content_hash: common::sha256_hex(b"package-detail"),
            ipfs_cid: "bafydetailmetadata".into(),
            publisher_pubkey,
            block_hash: "0xabc123".into(),
            published_at: chrono::Utc::now(),
            status: PackageStatus::Verified,
            analysis_bundles: bundles.clone(),
            evidence_digest: "detail-evidence-digest".into(),
            deterministic_risk: deterministic_risk.clone(),
            ..ChainRecord::default()
        };
        let canonical = record.id.canonical();

        {
            let s = state.read().await;
            s.chain.save_package(&record)?;
        }

        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let response = app
            .oneshot(
                Request::get(format!("/v1/packages/{}", urlencoding::encode(&canonical)))
                    .body(Body::empty())?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: serde_json::Value = serde_json::from_slice(&body)?;

        assert_eq!(
            body_json["analysis_bundles"]["policy_bundle_id"],
            bundles.policy_bundle_id
        );
        assert_eq!(body_json["evidence_digest"], "detail-evidence-digest");
        assert_eq!(
            body_json["deterministic_risk"]["band"],
            deterministic_risk.band
        );
        assert_eq!(
            body_json["deterministic_risk"]["disposition"],
            deterministic_risk.disposition
        );
        assert_eq!(body_json["status"], "verified");
        assert_eq!(body_json["evidence_phase"], "quorum-reached");
        assert_eq!(body_json["block_phase"], "committed");
        assert_eq!(body_json["chain_status"], "verified");
        assert!(body_json.get("quarantine_reason").is_none());

        Ok(())
    }

    /// ECA-07: a quarantined record must be reported as `quarantined` (with
    /// its reason and deadline), never as the break-glass-installable
    /// `pending`.
    #[tokio::test]
    async fn get_package_reports_quarantine_not_pending() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let (_signing_key, publisher_pubkey) = make_keypair();
        let record = ChainRecord {
            id: PackageId::new("npm", "held", "1.0.0"),
            content_hash: common::sha256_hex(b"held-package"),
            ipfs_cid: "bafyheldpackage".into(),
            publisher_pubkey,
            block_hash: "0xdef456".into(),
            published_at: chrono::Utc::now(),
            status: PackageStatus::Quarantined {
                reason: "class C committee hold".into(),
                expires_at_unix: 1_900_000_000,
            },
            ..ChainRecord::default()
        };
        let canonical = record.id.canonical();
        state.read().await.chain.save_package(&record)?;

        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        for path in [
            format!("/v1/packages/{}", urlencoding::encode(&canonical)),
            format!("/v1/public/packages/{}", urlencoding::encode(&canonical)),
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(&path).body(Body::empty())?)
                .await?;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let body = to_bytes(response.into_body(), usize::MAX).await?;
            let body_json: serde_json::Value = serde_json::from_slice(&body)?;
            assert_eq!(body_json["status"], "quarantined", "{path}");
            assert_eq!(body_json["quarantine_reason"], "class C committee hold");
            assert_eq!(body_json["quarantine_expires_at_unix"], 1_900_000_000);
        }
        Ok(())
    }

    #[tokio::test]
    async fn get_package_pending_with_quorum_exposes_pipeline_stages() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let (_signing_key, validator_pubkey) = make_keypair();
        let req = make_request_with_sigs(vec![], vec![], 0);
        let canonical = req.id.canonical();

        {
            let mut s = state.write().await;
            s.set_validator_set(common::ValidatorSet::new(vec![validator(
                "node-1",
                &validator_pubkey,
            )]));
            s.pending_pool.insert(req);
            s.record_package_vote(
                &canonical,
                common::ValidatorSignature {
                    validator_id: "node-1".into(),
                    validator_pubkey,
                    signature: "vote-sig".into(),
                    vote: common::ValidatorVote::Approve,
                    signed_at: chrono::Utc::now(),
                    ml_model_version: "creg-detect-v1.0.0".into(),
                    analysis_bundles: test_analysis_bundles(),
                    evidence_digest: "evidence-digest-1".into(),
                    deterministic_risk: test_deterministic_risk(),
                    is_mandatory: true,
                    ..Default::default()
                },
            );
        }

        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let response = app
            .oneshot(
                Request::get(format!(
                    "/v1/public/packages/{}",
                    urlencoding::encode(&canonical)
                ))
                .body(Body::empty())?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: serde_json::Value = serde_json::from_slice(&body)?;

        assert_eq!(body_json["status"], "pending");
        assert_eq!(body_json["evidence_phase"], "quorum-reached");
        assert_eq!(body_json["block_phase"], "queued");
        assert_eq!(body_json["chain_status"], "pending");

        Ok(())
    }

    #[tokio::test]
    async fn cors_defaults_block_cross_origin_preflight() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let event_bus = new_event_bus();
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/v1/packages")
                    .header(header::ORIGIN, "http://localhost:4173")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
                    .body(Body::empty())?,
            )
            .await?;

        assert!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
            "default policy should not emit allow-origin for cross-origin requests"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cors_allows_configured_origin_and_credentials() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let event_bus = new_event_bus();
        let cors = crate::config::CorsConfig {
            allowed_origins: vec!["http://localhost:4173".into()],
            allowed_methods: vec![
                "GET".into(),
                "POST".into(),
                "DELETE".into(),
                "OPTIONS".into(),
            ],
            allow_credentials: true,
        };
        let app = router(
            state,
            event_bus,
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            cors,
            tx_sender,
            p2p_handle,
        );

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/v1/packages")
                    .header(header::ORIGIN, "http://localhost:4173")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
                    .body(Body::empty())?,
            )
            .await?;

        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|value| value.to_str().ok()),
            Some("http://localhost:4173")
        );
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .and_then(|value| value.to_str().ok()),
            Some("true")
        );

        Ok(())
    }

    #[tokio::test]
    async fn governance_proposals_unconfigured_returns_200_empty_not_501() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        {
            let mut s = state.write().await;
            s.config.eth_rpc_url.clear();
            s.config.governance_addr.clear();
        }
        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let response = app
            .oneshot(Request::get("/v1/public/governance/proposals").body(Body::empty())?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["source"], "unconfigured");
        assert_eq!(body_json["total"], 0);
        assert_eq!(body_json["proposals"].as_array().map(|a| a.len()), Some(0));
        Ok(())
    }

    #[tokio::test]
    async fn governance_proposals_l1_error_returns_503_not_501() -> anyhow::Result<()> {
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        {
            let mut s = state.write().await;
            s.config.eth_rpc_url = "http://127.0.0.1:1".into();
            s.config.governance_addr = "0x1111111111111111111111111111111111111111".into();
        }
        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );
        let response = app
            .oneshot(Request::get("/v1/governance/proposals?limit=5").body(Body::empty())?)
            .await?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["error"], "governance_l1_unavailable");
        assert_eq!(body_json["proposals"].as_array().map(|a| a.len()), Some(0));
        Ok(())
    }

    // Anvil account #0 — valid secp256k1 material for signer-parse tests only.
    const TEST_GOVERNANCE_KEY: &str =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const GOVERNANCE_SUBMIT_BODY: &str = r#"{"target":"0x1111111111111111111111111111111111111111","calldata":"0x","description":"test proposal"}"#;

    async fn governance_write_app(
        state: SharedState,
        p2p_handle: crate::p2p::P2PHandle,
        tx_sender: FinalizedTxSender,
    ) -> axum::Router {
        router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        )
    }

    #[tokio::test]
    async fn governance_writes_reject_missing_and_wrong_operator_credentials() -> anyhow::Result<()>
    {
        let _env_lock = api_env_lock().lock().await;
        let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
        let _gov_key = EnvRestore::set(
            crate::governance_api::GOVERNANCE_KEY_ENV,
            TEST_GOVERNANCE_KEY,
        );
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        {
            let mut s = state.write().await;
            s.config.eth_rpc_url = "http://127.0.0.1:1".into();
            s.config.governance_addr = "0x1111111111111111111111111111111111111111".into();
        }
        let app = governance_write_app(state, p2p_handle, tx_sender).await;

        let missing = app
            .clone()
            .oneshot(
                Request::post("/v1/operator/governance/proposals")
                    .header("content-type", "application/json")
                    .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
            )
            .await?;
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let wrong_header = app
            .clone()
            .oneshot(
                Request::post("/v1/operator/governance/proposals")
                    .header(OPERATOR_KEY_HEADER, "wrong-secret")
                    .header("content-type", "application/json")
                    .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
            )
            .await?;
        assert_eq!(wrong_header.status(), StatusCode::UNAUTHORIZED);

        let prefix_secret = app
            .clone()
            .oneshot(
                Request::post("/v1/operator/governance/proposals/0/vote")
                    .header(OPERATOR_KEY_HEADER, "gov-write-secret-extra")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"approve":true}"#))?,
            )
            .await?;
        assert_eq!(prefix_secret.status(), StatusCode::UNAUTHORIZED);

        let wrong_bearer = app
            .clone()
            .oneshot(
                Request::post("/v1/operator/governance/proposals/1/execute")
                    .header(header::AUTHORIZATION, "Bearer wrong-secret")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(wrong_bearer.status(), StatusCode::UNAUTHORIZED);

        Ok(())
    }

    #[tokio::test]
    async fn governance_writes_fail_closed_without_operator_secret() -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _api_key = EnvRestore::remove(OPERATOR_API_KEY_ENV);
        let _gov_key = EnvRestore::set(
            crate::governance_api::GOVERNANCE_KEY_ENV,
            TEST_GOVERNANCE_KEY,
        );
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let app = governance_write_app(state, p2p_handle, tx_sender).await;

        let response = app
            .oneshot(
                Request::post("/v1/operator/governance/proposals")
                    .header(OPERATOR_KEY_HEADER, "anything")
                    .header("content-type", "application/json")
                    .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_text = String::from_utf8(body.to_vec())?;
        assert!(body_text.contains(OPERATOR_API_KEY_ENV));
        Ok(())
    }

    #[tokio::test]
    async fn public_and_legacy_governance_paths_do_not_accept_writes() -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
        let _gov_key = EnvRestore::set(
            crate::governance_api::GOVERNANCE_KEY_ENV,
            TEST_GOVERNANCE_KEY,
        );
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let app = governance_write_app(state, p2p_handle, tx_sender).await;

        for path in [
            "/v1/public/governance/proposals",
            "/v1/governance/proposals",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                        .header("content-type", "application/json")
                        .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
                )
                .await?;
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{path} must not accept POST"
            );
        }

        let public_get = app
            .oneshot(Request::get("/v1/public/governance/proposals").body(Body::empty())?)
            .await?;
        assert_ne!(public_get.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn governance_writes_do_not_use_bridge_key_and_require_dedicated_signer(
    ) -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
        let _gov_key = EnvRestore::remove(crate::governance_api::GOVERNANCE_KEY_ENV);
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        {
            let mut s = state.write().await;
            s.config.bridge_privkey = Some(TEST_GOVERNANCE_KEY.into());
            s.config.eth_rpc_url = "http://127.0.0.1:1".into();
            s.config.governance_addr = "0x1111111111111111111111111111111111111111".into();
        }
        let app = governance_write_app(state, p2p_handle, tx_sender).await;

        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/operator/governance/proposals")
                    .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                    .header("content-type", "application/json")
                    .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["error"], "governance_signer_unconfigured");
        let message = body_json["message"].as_str().unwrap_or_default();
        assert!(message.contains(crate::governance_api::GOVERNANCE_KEY_ENV));
        assert!(message.contains("CREG_BRIDGE_KEY"));

        let malformed = {
            let _bad_key = EnvRestore::set(crate::governance_api::GOVERNANCE_KEY_ENV, "deadbeef");
            app.oneshot(
                Request::post("/v1/operator/governance/proposals/3/vote")
                    .header(header::AUTHORIZATION, "Bearer gov-write-secret")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"approve":false}"#))?,
            )
            .await?
        };
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
        let malformed_body = to_bytes(malformed.into_body(), usize::MAX).await?;
        let malformed_json: Value = serde_json::from_slice(&malformed_body)?;
        assert_eq!(malformed_json["error"], "invalid_governance_key");
        Ok(())
    }

    #[tokio::test]
    async fn authorized_governance_writes_reach_l1_and_do_not_look_unauthenticated(
    ) -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
        let _gov_key = EnvRestore::set(
            crate::governance_api::GOVERNANCE_KEY_ENV,
            TEST_GOVERNANCE_KEY,
        );
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        {
            let mut s = state.write().await;
            s.config.eth_rpc_url = "http://127.0.0.1:1".into();
            s.config.governance_addr = "0x1111111111111111111111111111111111111111".into();
        }
        let app = governance_write_app(state, p2p_handle, tx_sender).await;

        let submit = app
            .clone()
            .oneshot(
                Request::post("/v1/operator/governance/proposals")
                    .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                    .header("content-type", "application/json")
                    .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
            )
            .await?;
        assert_eq!(submit.status(), StatusCode::SERVICE_UNAVAILABLE);
        let submit_json: Value =
            serde_json::from_slice(&to_bytes(submit.into_body(), usize::MAX).await?)?;
        assert_eq!(submit_json["error"], "governance_l1_unavailable");

        let vote = app
            .clone()
            .oneshot(
                Request::post("/v1/operator/governance/proposals/0/vote")
                    .header(header::AUTHORIZATION, "Bearer gov-write-secret")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"approve":true}"#))?,
            )
            .await?;
        assert_eq!(vote.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_ne!(vote.status(), StatusCode::UNAUTHORIZED);

        let execute = app
            .oneshot(
                Request::post("/v1/operator/governance/proposals/0/execute")
                    .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(execute.status(), StatusCode::SERVICE_UNAVAILABLE);
        let execute_json: Value =
            serde_json::from_slice(&to_bytes(execute.into_body(), usize::MAX).await?)?;
        assert_eq!(execute_json["error"], "governance_l1_unavailable");
        Ok(())
    }

    #[tokio::test]
    async fn governance_submit_rejects_invalid_payload_after_auth() -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
        let _gov_key = EnvRestore::set(
            crate::governance_api::GOVERNANCE_KEY_ENV,
            TEST_GOVERNANCE_KEY,
        );
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let app = governance_write_app(state, p2p_handle, tx_sender).await;

        let zero_target = app
            .oneshot(
                Request::post("/v1/operator/governance/proposals")
                    .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"target":"0x0000000000000000000000000000000000000000","description":"x"}"#,
                    ))?,
            )
            .await?;
        assert_eq!(zero_target.status(), StatusCode::BAD_REQUEST);
        let body_json: Value =
            serde_json::from_slice(&to_bytes(zero_target.into_body(), usize::MAX).await?)?;
        assert_eq!(body_json["error"], "invalid_governance_proposal");
        Ok(())
    }

    #[tokio::test]
    async fn unauthenticated_delete_registration_is_rejected_and_preserves_validator_set(
    ) -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "reg-admin-secret");
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        let evm = "0x1111111111111111111111111111111111111111";
        {
            let mut s = state.write().await;
            s.validator_set.validators.push(common::Validator {
                id: "val-1".into(),
                pubkey: "aa".repeat(32),
                eth_address: evm.into(),
                status: "online".into(),
                ..Default::default()
            });
            s.validator_registrations.insert(
                evm.into(),
                ValidatorRegistrationStatus {
                    alias: "val-1".into(),
                    identity: ValidatorIdentity {
                        evm_address: evm.into(),
                        node_id: "val-1".into(),
                        ed25519_pubkey: "aa".repeat(32),
                    },
                    registered_with_node: true,
                    applied_on_chain: true,
                    governance_approved: true,
                    admitted_to_consensus: true,
                    active: true,
                    staking_state: "active".into(),
                    status: "active".into(),
                    stake: 100,
                    reputation: 100,
                    ..Default::default()
                },
            );
        }

        let app = router(
            Arc::clone(&state),
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        for path in [
            format!("/v1/validator/registrations/{evm}"),
            format!("/v1/validators/registrations/{evm}"),
        ] {
            let unauth = app
                .clone()
                .oneshot(Request::delete(&path).body(Body::empty())?)
                .await?;
            assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        }
        assert_eq!(state.read().await.validator_set.validators.len(), 1);
        assert_eq!(state.read().await.validator_registrations.len(), 1);

        let authed = app
            .oneshot(
                Request::delete(format!("/v1/validator/registrations/{evm}"))
                    .header(OPERATOR_KEY_HEADER, "reg-admin-secret")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(authed.status(), StatusCode::OK);
        assert!(state.read().await.validator_registrations.is_empty());
        assert_eq!(
            state.read().await.validator_set.validators.len(),
            1,
            "registration deletion must not directly mutate consensus validator_set"
        );
        Ok(())
    }

    #[tokio::test]
    async fn public_validator_protects_metrics_docs_and_caps_rpc_body() -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "metrics-secret");
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        state.write().await.config.expose_public_metrics_docs = false;

        let app = router(
            state,
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        );

        let unauth_metrics = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty())?)
            .await?;
        assert_eq!(unauth_metrics.status(), StatusCode::UNAUTHORIZED);

        let authed_metrics = app
            .clone()
            .oneshot(
                Request::get("/metrics")
                    .header(OPERATOR_KEY_HEADER, "metrics-secret")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(authed_metrics.status(), StatusCode::OK);

        let unauth_docs = app
            .clone()
            .oneshot(Request::get("/v1/openapi.json").body(Body::empty())?)
            .await?;
        assert_eq!(unauth_docs.status(), StatusCode::UNAUTHORIZED);

        let oversized_rpc = app
            .oneshot(
                Request::post("/rpc")
                    .header("content-type", "application/json")
                    .body(Body::from(vec![b' '; SMALL_MUTATING_BODY_BYTES + 1]))?,
            )
            .await?;
        assert_eq!(oversized_rpc.status(), StatusCode::PAYLOAD_TOO_LARGE);

        assert!(constant_time_eq("secret-1", "secret-1"));
        assert!(!constant_time_eq("secret-1", "secret-2"));
        assert!(!constant_time_eq("short", "longer-secret"));
        Ok(())
    }

    /// ECA-39: a contended state lock while the router is built must not
    /// expose `/metrics` and the API docs publicly.
    #[tokio::test]
    async fn contended_state_lock_keeps_metrics_docs_private() -> anyhow::Result<()> {
        let _env_lock = api_env_lock().lock().await;
        let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "metrics-secret");
        let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
        state.write().await.config.expose_public_metrics_docs = true;

        let app = {
            let _held = state.write().await;
            router(
                Arc::clone(&state),
                new_event_bus(),
                RateLimiter::new(RateLimitConfig::default()),
                AttestationStore::new(),
                crate::config::CorsConfig::default(),
                tx_sender,
                p2p_handle,
            )
        };

        let unauth_metrics = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty())?)
            .await?;
        assert_eq!(unauth_metrics.status(), StatusCode::UNAUTHORIZED);
        let unauth_docs = app
            .oneshot(Request::get("/v1/openapi.json").body(Body::empty())?)
            .await?;
        assert_eq!(unauth_docs.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }
}
