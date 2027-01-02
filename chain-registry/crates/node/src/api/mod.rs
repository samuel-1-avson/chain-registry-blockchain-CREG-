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
    ValidatorIdentity, ValidatorVote,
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
pub(crate) struct ListPackagesParams {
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
        .route("/v1/operator/witness-replay", post(replay_witness))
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
        .route(
            crate::transition_readiness::ROUTE,
            get(transition_readiness_status),
        )
}

#[derive(Deserialize)]
struct TransitionReadinessQuery {
    nonce: uuid::Uuid,
}

async fn transition_readiness_status(
    State(state): State<SharedState>,
    Extension(p2p): Extension<crate::p2p::P2PHandle>,
    Query(query): Query<TransitionReadinessQuery>,
    headers: axum::http::HeaderMap,
) -> Response {
    use crate::transition_readiness as readiness;

    let Ok(token) = readiness::local_token().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|value| constant_time_eq(value, token.expose_secret()));
    if !authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match readiness::sample(&state, &p2p, query.nonce).await {
        Ok(sample) => ([(header::CACHE_CONTROL, "no-store")], Json(sample)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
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
        let (publisher_allowlist_enabled, publisher_allowlist_size) = {
            let s = state.read().await;
            (
                s.config.publisher_allowlist.is_some(),
                s.config
                    .publisher_allowlist
                    .as_ref()
                    .map_or(0, |keys| keys.len()),
            )
        };
        let (validator_set_sync, sandbox) =
            redact_health_detail(snap.validator_set_sync, snap.sandbox);
        return Json(serde_json::json!({
            "status":  "ok",
            "node_id": snap.node_id,
            "is_validator": snap.is_validator,
            "version": snap.version,
            "build": build_provenance(),
            "publisher_allowlist_enabled": publisher_allowlist_enabled,
            "publisher_allowlist_size": publisher_allowlist_size,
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
    let (
        node_id,
        is_validator,
        peers,
        validator_set_sync,
        sync_lag_blocks,
        sync_max_peer_tip,
        publisher_allowlist_enabled,
        publisher_allowlist_size,
    ) = {
        let s = state.read().await;
        (
            s.config.node_id.clone(),
            s.config.is_validator,
            s.config.peers.clone(),
            s.validator_set_sync.clone(),
            s.sync_lag_blocks,
            s.sync_max_peer_tip,
            s.config.publisher_allowlist.is_some(),
            s.config
                .publisher_allowlist
                .as_ref()
                .map_or(0, |keys| keys.len()),
        )
    };
    let mut sandbox = validator::sandbox_backend::active_engine_status().await;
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
        "publisher_allowlist_enabled": publisher_allowlist_enabled,
        "publisher_allowlist_size": publisher_allowlist_size,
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

// GET /v1/nodes

// GET /v1/p2p/status
//
// Returns full peer topology when the `X-Operator-Key` header matches the
// node's configured operator pubkey (set via CREG_OPERATOR_PUBKEY env var).
// Public callers receive only aggregate counts to prevent network topology
// disclosure, which could aid targeted DDoS attacks on specific validators.

// GET /v1/bridge/status

// GET /v1/bridge/anchors
//
// Returns the persisted anchor commit journal (newest first) with real L1
// transaction hashes. Missing historical records cannot be reconstructed from
// current bridge status or the current time.

// GET /v1/governance/proposals and GET /v1/public/governance/proposals
//
// Mirrors Governance.sol via eth_call. Unconfigured L1 returns HTTP 200 with
// an empty list. RPC failures return HTTP 503 — never HTTP 501.

// GET /v1/public/metrics/history?range=1h
// Read durable samples from the local Prometheus collector. The query is
// constrained to this node's signed network identity and the configured
// primary observer scrape target.

// GET /v1/packages?offset=0&limit=50&ecosystem=npm&status=verified

// GET /v1/packages/:canonical

// GET /v1/packages/:canonical/intelligence  (Lane C — non-binding deep analysis)
//
// ADR-019 §11 #7 (`ECA-03`): public surfaces carry only the quantized
// `IntelligenceSummaryV1` (status, score, closed risk tier, degraded flag,
// digest). LLM-authored text stays on the operator route.

// GET /v1/packages/:canonical/committee - Explorer/API surface for committee membership

// POST /v1/operator/packages/:canonical/intelligence/generate

// POST /v1/packages

// POST /v1/packages/:canonical/revoke
//
// Security: the caller MUST be either a registered validator or the original
// publisher of the package.  They prove their identity by signing the message
// `"{canonical}:revoke:{reason}"` with their Ed25519 key.

// GET /v1/packages/:canonical/proof  (light-client SPV proof)

// Transparency-log endpoints deliberately expose unsigned data only. Clients
// must require a configured, independently witnessed SignedTreeHead before
// treating a returned proof as install-eligible.

// Subject lookup returns an unsigned head plus inclusion. Clients must still
// require independently distributed witnessed SignedTreeHeads before install.

// GET /v1/blocks/:height

// GET /v1/blocks/hash/:hash

// GET /v1/blocks?offset=0&limit=20
//     /v1/blocks?before_height=H&limit=20  — cursor: heights < H
//     /v1/blocks?after_height=H&limit=20   — cursor: heights > H
//
// Returns blocks in descending height order (newest first).
// limit is capped at 100 to prevent large response payloads.
// Response includes X-Total-Height for UI pagination.

// GET /v1/transactions/:canonical
//
// Searches on-chain blocks for a transaction matching the given canonical ID
// (e.g., "npm/express@4.18.0").  Returns the transaction plus the block height
// and hash it was included in.  Scans the most recent 200 blocks.

// POST /v1/blocks/announce
//
// The proposer proves identity by signing `"{block_hash}:{height}"` with their
// Ed25519 key.  The key must belong to a registered validator.  This prevents
// anonymous nodes from injecting fake block announcements.

// GET /v1/publishers/:pubkey

// ─── Address endpoints ────────────────────────────────────────────────────────
//
// EVM addresses surface in multiple places: as validator evm_address, as block
// proposer_id, and as revoker_by in Revoke txs.  These handlers aggregate
// across those for per-address profile and transaction-history views.

// GET /v1/addresses/:address

// GET /v1/addresses/:address/transactions

// GET /v1/validators/:address

// GET /v1/pending

// ─── Search endpoint ──────────────────────────────────────────────────────────

// POST /v1/publishers/rotate-key

// POST /v1/publisher/namespaces/lifecycle
//
// Delegate and transfer are authorized by both controllers over a
// domain-separated event. Recovery requires a v2 event carrying an
// independently verified, prior-set-quorum namespace-authority certificate.

// GET /v1/consensus/state
//
// Returns a lightweight snapshot of the current PBFT consensus activity
// derived from the accumulated vote map and active validator set.  The TUI
// and web explorer use this to draw the PBFT gauge / consensus panel.

// GET /v1/consensus/pbft
//
// Snapshot of PBFT *block* consensus rounds (distinct from evidence vote rounds
// exposed by `/v1/consensus/state`).

// POST /v1/consensus/vote

// ─── Appeals & AAA ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[allow(dead_code)]
pub struct AuditSubmission {
    pub approved: bool,
    pub proof: String,
    pub rationales: Vec<validator::report::Rationale>,
}

// GET /metrics  (Prometheus text format)

// ─── Sprint 5: Scale & Observability ──────────────────────────────────────────

#[cfg(test)]
mod tests;

mod metrics;
mod operator;
mod public;
mod publisher;
mod validator_api;

pub(crate) use metrics::*;
pub(crate) use operator::*;
pub(crate) use public::*;
pub(crate) use publisher::*;
pub(crate) use validator_api::*;

// Called from the node's incentive refresh loop (`crate::api::refresh_incentives_status`).
pub use self::operator::refresh_incentives_status;
