//! Source-aware R7 admission telemetry (audit findings 2 and 9).
//!
//! Each source (the validator's own loopback API and the public R7 observer)
//! produces one [`AdmissionObservation`] that keeps its endpoint, observation
//! time, chain snapshot and outcome together. [`reconcile`] then picks one
//! coherent applicant snapshot instead of merging fields from both sources.
//!
//! Selection rule: the snapshot taken at the higher finalized height (then tip
//! height) wins, because it describes a later chain state. On a tie the local
//! node wins, because it is the validator being inspected. A Sepolia
//! transaction is never assembled from two sources: its hash, status and
//! confirmation block always come from the same applicant record. Signer setup
//! is only ever reported from the local node, since the observer's signer is a
//! different machine.

use serde::{Deserialize, Serialize};

pub const PUBLIC_R7_OBSERVER: &str = "https://api.testnet.cregnet.dev";
const ADMISSION_PATH: &str = "/v1/public/validator/admission-status";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionSource {
    LocalNode,
    PublicObserver,
}

impl AdmissionSource {
    fn label(self) -> &'static str {
        match self {
            Self::LocalNode => "local node",
            Self::PublicObserver => "public observer",
        }
    }
}

/// The validator whose admission is being inspected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdmissionTarget {
    pub chain_id: String,
    pub node_id: String,
    /// Ed25519 key from the container label or the node's certified identity.
    pub ed25519_pubkey: Option<String>,
    /// EVM wallet from the node's certified identity.
    pub wallet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicantKey {
    pub chain_id: Option<String>,
    pub node_id: String,
    pub ed25519_pubkey: String,
    pub wallet: String,
}

impl ApplicantKey {
    fn same_identity(&self, other: &Self) -> bool {
        self.node_id == other.node_id
            && self
                .ed25519_pubkey
                .eq_ignore_ascii_case(&other.ed25519_pubkey)
            && self.wallet.eq_ignore_ascii_case(&other.wallet)
    }
}

/// One Sepolia admission transaction, exactly as a single source reported it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SepoliaTx {
    pub hash: String,
    pub status: String,
    pub confirmed_block: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicantSnapshot {
    pub key: ApplicantKey,
    pub stage: String,
    pub stage_reason: String,
    pub certified_member: bool,
    pub registration_conflict: bool,
    pub l1_approvals_collected: u64,
    pub l1_approvals_required: u64,
    pub transition_approvals_collected: u64,
    pub transition_approvals_required: u64,
    /// Sepolia state when the source holds no transaction record
    /// (`confirmed_on_chain`, `not_submitted`, ...).
    pub l1_state: String,
    pub sepolia_tx: Option<SepoliaTx>,
    pub voting_activation_height: Option<u64>,
    pub first_finalized_vote_height: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObservationOutcome {
    Applicant {
        applicant: ApplicantSnapshot,
        /// Other records under the same node ID that were not selected.
        other_matches: usize,
        /// The record matches the validator's key but not its known wallet.
        wallet_mismatch: Option<WalletMismatch>,
    },
    /// HTTP 200 with no applicant for this node ID.
    NoApplication,
    /// Records exist for this node ID, but none carries the expected key.
    IdentityMismatch {
        candidates: usize,
    },
    /// More than one record matches and none is uniquely certified.
    Ambiguous {
        candidates: usize,
    },
    /// The endpoint is not deployed on this node (HTTP 404).
    Unsupported {
        http_status: u16,
    },
    WrongNetwork {
        reported_chain_id: String,
    },
    Unavailable {
        reason: String,
    },
    NotQueried {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalletMismatch {
    /// Wallet the node reports for itself in the active set.
    pub expected: String,
    /// Wallet on the applicant record.
    pub registered: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdmissionObservation {
    pub source: AdmissionSource,
    pub endpoint: String,
    /// Workstation time when the response was received.
    pub observed_at_unix_ms: i64,
    pub chain_id: Option<String>,
    pub tip_height: Option<u64>,
    pub finalized_height: Option<u64>,
    pub outcome: ObservationOutcome,
}

/// Admission-signer readiness of the inspected validator itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignerSetup {
    pub is_validator: bool,
    pub configured: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourcedTx {
    pub source: AdmissionSource,
    pub observed_at_unix_ms: i64,
    pub tx: SepoliaTx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionState {
    Applicant,
    NoApplication,
    Unsupported,
    Unavailable,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct R7AdmissionView {
    pub target: AdmissionTarget,
    pub state: AdmissionState,
    pub selected_source: Option<AdmissionSource>,
    pub selected_observed_at_unix_ms: Option<i64>,
    pub selected: Option<ApplicantSnapshot>,
    /// A transaction the other source reported for the same applicant while
    /// the selected snapshot has none. Shown whole, labeled with its source.
    pub corroborating_tx: Option<SourcedTx>,
    /// Disagreements an operator must resolve before trusting the row.
    pub conflicts: Vec<String>,
    /// Non-blocking differences such as a lagging or unreachable source.
    pub notes: Vec<String>,
    pub signer_setup: Option<SignerSetup>,
    pub observations: Vec<AdmissionObservation>,
}

// ─── Wire format (node `AdmissionStatusReport`) ──────────────────────────────

#[derive(Deserialize)]
struct WireReport {
    #[serde(default)]
    local_node: Option<WireLocalNode>,
    #[serde(default)]
    network: Option<WireNetwork>,
    #[serde(default)]
    applicants: Vec<WireApplicant>,
}

#[derive(Deserialize, Default)]
struct WireLocalNode {
    #[serde(default)]
    is_validator: bool,
    #[serde(default)]
    admission_signer_configured: bool,
    #[serde(default)]
    admission_signer_issue: Option<String>,
}

#[derive(Deserialize)]
struct WireNetwork {
    #[serde(default)]
    chain_id: Option<String>,
    #[serde(default)]
    tip_height: Option<u64>,
    #[serde(default)]
    finalized_height: Option<u64>,
    /// Set when the node could not read its certified validator set. The
    /// applicant rows then say nothing about membership.
    #[serde(default)]
    authority_error: Option<String>,
}

#[derive(Deserialize, Default)]
struct WireApplicant {
    #[serde(default)]
    applicant: String,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    ed25519_pubkey: String,
    #[serde(default)]
    certified_member: Option<bool>,
    #[serde(default)]
    registration_conflict: bool,
    #[serde(default)]
    stage: String,
    #[serde(default)]
    stage_reason: String,
    #[serde(default)]
    l1_approvals_collected: u64,
    #[serde(default)]
    l1_approvals_required: u64,
    #[serde(default)]
    transition_approvals_collected: u64,
    #[serde(default)]
    transition_approvals_required: u64,
    #[serde(default)]
    missing_signer_setup: Vec<String>,
    #[serde(default)]
    l1_tx_hash: Option<String>,
    #[serde(default)]
    l1_tx_status: String,
    #[serde(default)]
    l1_confirmed_block: Option<u64>,
    #[serde(default)]
    voting_activation_height: Option<u64>,
    #[serde(default)]
    first_finalized_vote_height: Option<u64>,
}

impl WireApplicant {
    fn into_snapshot(self, chain_id: Option<String>) -> ApplicantSnapshot {
        let sepolia_tx = self
            .l1_tx_hash
            .filter(|hash| !hash.trim().is_empty())
            .map(|hash| SepoliaTx {
                hash,
                status: non_empty_or(&self.l1_tx_status, "unknown"),
                confirmed_block: self.l1_confirmed_block,
            });
        let l1_state = if sepolia_tx.is_some() {
            String::new()
        } else {
            non_empty_or(&self.l1_tx_status, "unknown")
        };
        ApplicantSnapshot {
            key: ApplicantKey {
                chain_id,
                node_id: self.node_id,
                ed25519_pubkey: self.ed25519_pubkey,
                wallet: self.applicant,
            },
            certified_member: self.certified_member.unwrap_or(matches!(
                self.stage.as_str(),
                "active_voting" | "activated_awaiting_first_vote"
            )),
            registration_conflict: self.registration_conflict,
            stage: self.stage,
            stage_reason: self.stage_reason,
            l1_approvals_collected: self.l1_approvals_collected,
            l1_approvals_required: self.l1_approvals_required,
            transition_approvals_collected: self.transition_approvals_collected,
            transition_approvals_required: self.transition_approvals_required,
            l1_state,
            sepolia_tx,
            voting_activation_height: self.voting_activation_height,
            first_finalized_vote_height: self.first_finalized_vote_height,
        }
    }
}

fn non_empty_or(value: &str, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_string()
    } else {
        value.to_string()
    }
}

/// Raw result of one HTTP request: `(status, body)` or a transport error.
pub type RawResponse = Result<(u16, Vec<u8>), String>;

/// Turn one source's raw response into an observation (pure; fixture-tested).
pub fn observe(
    source: AdmissionSource,
    endpoint: &str,
    observed_at_unix_ms: i64,
    target: &AdmissionTarget,
    response: RawResponse,
) -> (AdmissionObservation, Option<SignerSetup>) {
    let mut observation = AdmissionObservation {
        source,
        endpoint: endpoint.to_string(),
        observed_at_unix_ms,
        chain_id: None,
        tip_height: None,
        finalized_height: None,
        outcome: ObservationOutcome::NotQueried {
            reason: String::new(),
        },
    };
    let (status, body) = match response {
        Ok(ok) => ok,
        Err(reason) => {
            observation.outcome = ObservationOutcome::Unavailable { reason };
            return (observation, None);
        }
    };
    if status == 404 {
        observation.outcome = ObservationOutcome::Unsupported { http_status: 404 };
        return (observation, None);
    }
    if !(200..300).contains(&status) {
        observation.outcome = ObservationOutcome::Unavailable {
            reason: format!("HTTP {status}"),
        };
        return (observation, None);
    }
    let report: WireReport = match serde_json::from_slice(&body) {
        Ok(report) => report,
        Err(err) => {
            observation.outcome = ObservationOutcome::Unavailable {
                reason: format!("invalid admission-status JSON: {err}"),
            };
            return (observation, None);
        }
    };
    let mut authority_error = None;
    if let Some(network) = report.network {
        authority_error = network.authority_error;
        observation.chain_id = network.chain_id.filter(|id| !id.is_empty());
        observation.tip_height = network.tip_height;
        observation.finalized_height = network.finalized_height;
    }
    if let Some(reported) = &observation.chain_id {
        if reported != &target.chain_id {
            observation.outcome = ObservationOutcome::WrongNetwork {
                reported_chain_id: reported.clone(),
            };
            return (observation, None);
        }
    }
    if let Some(error) = authority_error {
        observation.outcome = ObservationOutcome::Unavailable {
            reason: format!("it cannot read its certified validator set ({error})"),
        };
        return (observation, None);
    }

    let chain_id = observation.chain_id.clone();
    let by_node: Vec<WireApplicant> = report
        .applicants
        .into_iter()
        .filter(|app| app.node_id == target.node_id)
        .collect();
    let by_node_count = by_node.len();

    // The applicant record's signer list describes the queried node's own
    // signer, so it is only meaningful from the local source.
    let mut signer_setup = None;
    if source == AdmissionSource::LocalNode {
        let local = report.local_node.unwrap_or_default();
        let mut issues = Vec::new();
        if local.is_validator && !local.admission_signer_configured {
            if let Some(issue) = local.admission_signer_issue.filter(|i| !i.is_empty()) {
                issues.push(issue);
            }
        }
        for app in &by_node {
            for issue in &app.missing_signer_setup {
                if !issues.contains(issue) {
                    issues.push(issue.clone());
                }
            }
        }
        signer_setup = Some(SignerSetup {
            is_validator: local.is_validator,
            configured: local.admission_signer_configured,
            issues,
        });
    }

    if by_node.is_empty() {
        observation.outcome = ObservationOutcome::NoApplication;
        return (observation, signer_setup);
    }

    // The Ed25519 key is the validator's identity; a record under this node ID
    // with another key is someone else's. The wallet narrows further when it
    // matches, and a key match under a different wallet is kept but reported.
    let by_key: Vec<WireApplicant> = by_node
        .into_iter()
        .filter(|app| {
            target
                .ed25519_pubkey
                .as_deref()
                .is_none_or(|key| app.ed25519_pubkey.eq_ignore_ascii_case(key))
        })
        .collect();
    let wallet_matches = |app: &WireApplicant| {
        target
            .wallet
            .as_deref()
            .is_none_or(|wallet| app.applicant.eq_ignore_ascii_case(wallet))
    };
    let (mut narrowed, wallet_fallback) = if by_key.iter().any(wallet_matches) {
        (
            by_key
                .into_iter()
                .filter(wallet_matches)
                .collect::<Vec<_>>(),
            false,
        )
    } else {
        (by_key, true)
    };
    let mismatch_of = |app: &WireApplicant| {
        wallet_fallback
            .then(|| target.wallet.clone())
            .flatten()
            .map(|expected| WalletMismatch {
                expected,
                registered: app.applicant.clone(),
            })
    };
    observation.outcome = match narrowed.len() {
        0 => ObservationOutcome::IdentityMismatch {
            candidates: by_node_count,
        },
        1 => {
            let app = narrowed.remove(0);
            ObservationOutcome::Applicant {
                wallet_mismatch: mismatch_of(&app),
                applicant: app.into_snapshot(chain_id),
                other_matches: by_node_count - 1,
            }
        }
        candidates => {
            let certified: Vec<usize> = narrowed
                .iter()
                .enumerate()
                .filter(|(_, app)| app.certified_member == Some(true))
                .map(|(index, _)| index)
                .collect();
            if let [index] = certified.as_slice() {
                let app = narrowed.swap_remove(*index);
                ObservationOutcome::Applicant {
                    wallet_mismatch: mismatch_of(&app),
                    applicant: app.into_snapshot(chain_id),
                    other_matches: by_node_count - 1,
                }
            } else {
                ObservationOutcome::Ambiguous { candidates }
            }
        }
    };
    (observation, signer_setup)
}

fn chain_position(observation: &AdmissionObservation) -> (u64, u64) {
    (
        observation.finalized_height.unwrap_or(0),
        observation.tip_height.unwrap_or(0),
    )
}

fn describe_outcome(observation: &AdmissionObservation) -> String {
    let who = observation.source.label();
    match &observation.outcome {
        ObservationOutcome::Applicant { .. } => format!("{who} reports an application"),
        ObservationOutcome::NoApplication => format!("{who} reports no application for this node"),
        ObservationOutcome::IdentityMismatch { candidates } => format!(
            "{who} lists {candidates} record(s) for this node ID under a different Ed25519 key"
        ),
        ObservationOutcome::Ambiguous { candidates } => {
            format!("{who} lists {candidates} matching records and none is uniquely certified")
        }
        ObservationOutcome::Unsupported { http_status } => {
            format!("{who} does not expose admission status (HTTP {http_status})")
        }
        ObservationOutcome::WrongNetwork { reported_chain_id } => {
            format!("{who} reports chain {reported_chain_id}, not the selected R7 network")
        }
        ObservationOutcome::Unavailable { reason } => format!("{who} unavailable: {reason}"),
        ObservationOutcome::NotQueried { reason } => format!("{who} not queried: {reason}"),
    }
}

fn applicant_of(observation: &AdmissionObservation) -> Option<&ApplicantSnapshot> {
    match &observation.outcome {
        ObservationOutcome::Applicant { applicant, .. } => Some(applicant),
        _ => None,
    }
}

/// Choose one coherent admission snapshot and describe every disagreement.
pub fn reconcile(
    target: AdmissionTarget,
    local: AdmissionObservation,
    public: AdmissionObservation,
    signer_setup: Option<SignerSetup>,
    identity_conflicts: Vec<String>,
) -> R7AdmissionView {
    let mut conflicts = identity_conflicts;
    let mut notes = Vec::new();

    for observation in [&local, &public] {
        match &observation.outcome {
            ObservationOutcome::IdentityMismatch { .. }
            | ObservationOutcome::Ambiguous { .. }
            | ObservationOutcome::WrongNetwork { .. } => {
                conflicts.push(describe_outcome(observation))
            }
            ObservationOutcome::Applicant {
                other_matches,
                wallet_mismatch,
                ..
            } => {
                if let Some(m) = wallet_mismatch {
                    let message = format!(
                        "the application uses wallet {}, but the node reports wallet {} for itself",
                        short(&m.registered),
                        short(&m.expected)
                    );
                    // Both sources usually report the same pair; list it once.
                    if !conflicts.contains(&message) {
                        conflicts.push(message);
                    }
                }
                if *other_matches > 0 {
                    notes.push(format!(
                        "{} lists {other_matches} other record(s) under this node ID",
                        observation.source.label()
                    ));
                }
            }
            _ => {}
        }
    }

    let mut selected_source = None;
    let mut selected_observed_at = None;
    let mut selected = None;
    let mut corroborating_tx = None;

    match (applicant_of(&local), applicant_of(&public)) {
        (Some(loc), Some(pub_)) => {
            let public_newer = chain_position(&public) > chain_position(&local);
            let (chosen, chosen_obs, other, other_obs) = if public_newer {
                (pub_, &public, loc, &local)
            } else {
                (loc, &local, pub_, &public)
            };
            if !loc.key.same_identity(&pub_.key) {
                conflicts.push(format!(
                    "local node and public observer report different identities for {}: key {} / wallet {} versus key {} / wallet {}",
                    target.node_id,
                    short(&loc.key.ed25519_pubkey),
                    short(&loc.key.wallet),
                    short(&pub_.key.ed25519_pubkey),
                    short(&pub_.key.wallet),
                ));
            } else {
                match (&chosen.sepolia_tx, &other.sepolia_tx) {
                    (Some(a), Some(b)) if !a.hash.eq_ignore_ascii_case(&b.hash) => {
                        conflicts.push(format!(
                            "sources report different Sepolia transactions: {} ({}) and {} ({})",
                            short(&a.hash),
                            chosen_obs.source.label(),
                            short(&b.hash),
                            other_obs.source.label()
                        ));
                    }
                    (None, Some(tx)) => {
                        corroborating_tx = Some(SourcedTx {
                            source: other_obs.source,
                            observed_at_unix_ms: other_obs.observed_at_unix_ms,
                            tx: tx.clone(),
                        });
                    }
                    _ => {}
                }
                let same_position = chain_position(&local) == chain_position(&public);
                if loc.stage != pub_.stage || loc.certified_member != pub_.certified_member {
                    let message = format!(
                        "local node reports {} at finalized #{}; public observer reports {} at finalized #{}",
                        loc.stage.replace('_', " "),
                        local.finalized_height.unwrap_or(0),
                        pub_.stage.replace('_', " "),
                        public.finalized_height.unwrap_or(0),
                    );
                    if same_position && loc.certified_member != pub_.certified_member {
                        conflicts.push(message);
                    } else {
                        notes.push(message);
                    }
                }
            }
            selected_source = Some(chosen_obs.source);
            selected_observed_at = Some(chosen_obs.observed_at_unix_ms);
            selected = Some(chosen.clone());
        }
        (Some(only), None) | (None, Some(only)) => {
            let (chosen_obs, other_obs) = if applicant_of(&local).is_some() {
                (&local, &public)
            } else {
                (&public, &local)
            };
            notes.push(describe_outcome(other_obs));
            selected_source = Some(chosen_obs.source);
            selected_observed_at = Some(chosen_obs.observed_at_unix_ms);
            selected = Some(only.clone());
        }
        (None, None) => {
            for observation in [&local, &public] {
                if matches!(
                    observation.outcome,
                    ObservationOutcome::Unavailable { .. }
                        | ObservationOutcome::Unsupported { .. }
                        | ObservationOutcome::NotQueried { .. }
                ) {
                    notes.push(describe_outcome(observation));
                }
            }
        }
    }

    let any = |pred: fn(&ObservationOutcome) -> bool| pred(&local.outcome) || pred(&public.outcome);
    let state = if !conflicts.is_empty() {
        AdmissionState::Conflict
    } else if selected.is_some() {
        AdmissionState::Applicant
    } else if any(|o| matches!(o, ObservationOutcome::NoApplication)) {
        AdmissionState::NoApplication
    } else if any(|o| matches!(o, ObservationOutcome::Unsupported { .. })) {
        AdmissionState::Unsupported
    } else {
        AdmissionState::Unavailable
    };

    R7AdmissionView {
        target,
        state,
        selected_source,
        selected_observed_at_unix_ms: selected_observed_at,
        selected,
        corroborating_tx,
        conflicts,
        notes,
        signer_setup,
        observations: vec![local, public],
    }
}

fn short(value: &str) -> String {
    if value.is_empty() {
        return "(none)".to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 14 {
        return value.to_string();
    }
    let head: String = chars[..8].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// Build the admission-status URL for one node ID with a structured query.
pub fn admission_url(base: &str, node_id: &str) -> Result<String, String> {
    let mut url = reqwest::Url::parse(base).map_err(|err| format!("invalid base URL: {err}"))?;
    url.set_path(ADMISSION_PATH);
    url.set_fragment(None);
    url.query_pairs_mut()
        .clear()
        .append_pair("node_id", node_id);
    Ok(url.to_string())
}

async fn fetch_raw(client: &reqwest::Client, url: &str) -> RawResponse {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|err| format!("request failed: {}", crate::http::describe_error(&err)))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Ok((status, Vec::new()));
    }
    crate::http::read_body_capped(resp, crate::http::MAX_JSON_BODY_BYTES)
        .await
        .map(|body| (status, body))
        .map_err(|err| format!("{err:#}"))
}

/// Query both sources concurrently and reconcile their snapshots.
pub async fn fetch_admission_view(
    target: AdmissionTarget,
    local_base: Option<&str>,
    identity_conflicts: Vec<String>,
) -> R7AdmissionView {
    let now = crate::http::now_unix_ms;
    let local_fut = async {
        match local_base {
            Some(base) => match admission_url(base, &target.node_id) {
                Ok(url) => {
                    let raw = fetch_raw(crate::http::loopback_client(), &url).await;
                    observe(AdmissionSource::LocalNode, base, now(), &target, raw)
                }
                Err(reason) => (
                    not_queried(AdmissionSource::LocalNode, base, now(), reason),
                    None,
                ),
            },
            None => (
                not_queried(
                    AdmissionSource::LocalNode,
                    "",
                    now(),
                    "no verified local HTTP port".to_string(),
                ),
                None,
            ),
        }
    };
    let public_fut = async {
        match admission_url(PUBLIC_R7_OBSERVER, &target.node_id) {
            Ok(url) => {
                let raw = fetch_raw(crate::http::public_client(), &url).await;
                observe(
                    AdmissionSource::PublicObserver,
                    PUBLIC_R7_OBSERVER,
                    now(),
                    &target,
                    raw,
                )
                .0
            }
            Err(reason) => not_queried(
                AdmissionSource::PublicObserver,
                PUBLIC_R7_OBSERVER,
                now(),
                reason,
            ),
        }
    };
    let ((local, signer_setup), public) = tokio::join!(local_fut, public_fut);
    reconcile(target, local, public, signer_setup, identity_conflicts)
}

fn not_queried(
    source: AdmissionSource,
    endpoint: &str,
    observed_at_unix_ms: i64,
    reason: String,
) -> AdmissionObservation {
    AdmissionObservation {
        source,
        endpoint: endpoint.to_string(),
        observed_at_unix_ms,
        chain_id: None,
        tip_height: None,
        finalized_height: None,
        outcome: ObservationOutcome::NotQueried { reason },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: &str = "creg-phase-c-testnet-2026-09-26-r7";
    const KEY: &str = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11";
    const WALLET: &str = "0x1111111111111111111111111111111111111111";
    const TX: &str = "0xb0e823c0829dd0076cb86a2a2828d1d968b4d23c9f21aa090e71c6987c192225";

    fn target() -> AdmissionTarget {
        AdmissionTarget {
            chain_id: CHAIN.into(),
            node_id: "ext-val-cli-2".into(),
            ed25519_pubkey: Some(KEY.into()),
            wallet: None,
        }
    }

    fn applicant(stage: &str, key: &str, wallet: &str) -> serde_json::Value {
        serde_json::json!({
            "applicant": wallet,
            "node_id": "ext-val-cli-2",
            "ed25519_pubkey": key,
            "certified_member": stage == "active_voting",
            "registration_conflict": false,
            "stage": stage,
            "stage_reason": format!("{stage} reason"),
            "l1_approvals_collected": 4,
            "l1_approvals_required": 4,
            "transition_approvals_collected": 4,
            "transition_approvals_required": 4,
            "missing_signer_setup": ["Local admission signer is not configured"],
            "l1_tx_hash": null,
            "l1_tx_status": "confirmed_on_chain",
            "l1_confirmed_block": null,
            "voting_activation_height": 22,
            "first_finalized_vote_height": 22
        })
    }

    fn report(finalized: u64, applicants: Vec<serde_json::Value>) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "local_node": {
                "node_id": "ext-val-cli-2",
                "is_validator": true,
                "admission_signer_configured": false,
                "admission_signer_issue": "CREG_VALIDATOR_ADMISSION_KEY is unset"
            },
            "network": {"chain_id": CHAIN, "tip_height": finalized + 1, "finalized_height": finalized},
            "applicants": applicants
        }))
        .unwrap()
    }

    fn obs(source: AdmissionSource, at: i64, raw: RawResponse) -> AdmissionObservation {
        observe(source, "http://127.0.0.1:1", at, &target(), raw).0
    }

    #[test]
    fn empty_applicant_list_is_reported_as_no_application() {
        let (local, signer) = observe(
            AdmissionSource::LocalNode,
            "http://127.0.0.1:1",
            10,
            &target(),
            Ok((200, report(23, vec![]))),
        );
        assert_eq!(local.outcome, ObservationOutcome::NoApplication);
        assert_eq!(local.finalized_height, Some(23));
        // Signer readiness is still reported for the inspected validator.
        let signer = signer.expect("local signer setup");
        assert_eq!(signer.issues, vec!["CREG_VALIDATOR_ADMISSION_KEY is unset"]);

        let public = obs(
            AdmissionSource::PublicObserver,
            11,
            Ok((200, report(23, vec![]))),
        );
        let view = reconcile(target(), local, public, None, Vec::new());
        assert_eq!(view.state, AdmissionState::NoApplication);
        assert!(view.selected.is_none());
    }

    #[test]
    fn unreadable_certified_set_is_unavailable_not_a_missing_membership() {
        // The node answers 200, but it could not load its certified set, so its
        // "not a member" rows only mean that membership is unknown.
        let mut body: serde_json::Value =
            serde_json::from_slice(&report(23, vec![applicant("awaiting_l1", KEY, WALLET)]))
                .unwrap();
        body["network"]["authority_error"] = "cannot parse validator-set-history.json".into();
        let body = serde_json::to_vec(&body).unwrap();

        let local = obs(AdmissionSource::LocalNode, 1, Ok((200, body.clone())));
        let ObservationOutcome::Unavailable { reason } = &local.outcome else {
            panic!("expected an unavailable source, got {:?}", local.outcome);
        };
        assert!(reason.contains("validator-set-history.json"), "{reason}");

        // A healthy source is still used, even when it is at a lower height.
        let public = obs(
            AdmissionSource::PublicObserver,
            2,
            Ok((
                200,
                report(22, vec![applicant("active_voting", KEY, WALLET)]),
            )),
        );
        let view = reconcile(target(), local.clone(), public, None, Vec::new());
        assert_eq!(view.selected_source, Some(AdmissionSource::PublicObserver));
        assert!(view.selected.unwrap().certified_member);

        // With no healthy source the state is unknown, not "no application".
        let public = obs(AdmissionSource::PublicObserver, 2, Ok((200, body)));
        let view = reconcile(target(), local, public, None, Vec::new());
        assert_eq!(view.state, AdmissionState::Unavailable);
        assert!(view.selected.is_none());
    }

    #[test]
    fn not_found_is_unsupported_and_never_invents_a_stage() {
        let local = obs(AdmissionSource::LocalNode, 1, Ok((404, Vec::new())));
        let public = obs(
            AdmissionSource::PublicObserver,
            1,
            Err("connection failed".into()),
        );
        let view = reconcile(target(), local, public, None, Vec::new());
        assert_eq!(view.state, AdmissionState::Unsupported);
        assert!(view.selected.is_none());
        assert_eq!(view.notes.len(), 2);
    }

    #[test]
    fn sepolia_tx_stays_whole_and_keeps_its_source() {
        let local = obs(
            AdmissionSource::LocalNode,
            100,
            Ok((
                200,
                report(23, vec![applicant("active_voting", KEY, WALLET)]),
            )),
        );
        let mut public_app = applicant("active_voting", KEY, WALLET);
        public_app["l1_tx_hash"] = TX.into();
        public_app["l1_tx_status"] = "confirmed".into();
        public_app["l1_confirmed_block"] = 12_219_746.into();
        let public = obs(
            AdmissionSource::PublicObserver,
            200,
            Ok((200, report(23, vec![public_app]))),
        );
        let view = reconcile(target(), local, public, None, Vec::new());
        assert_eq!(view.state, AdmissionState::Applicant);
        // Equal chain position: the local node's own snapshot wins.
        assert_eq!(view.selected_source, Some(AdmissionSource::LocalNode));
        let selected = view.selected.expect("selected");
        assert!(selected.sepolia_tx.is_none());
        assert_eq!(selected.l1_state, "confirmed_on_chain");
        // The public transaction is surfaced whole, labeled with its source.
        let tx = view.corroborating_tx.expect("corroborating tx");
        assert_eq!(tx.source, AdmissionSource::PublicObserver);
        assert_eq!(tx.observed_at_unix_ms, 200);
        assert_eq!(
            tx.tx,
            SepoliaTx {
                hash: TX.into(),
                status: "confirmed".into(),
                confirmed_block: Some(12_219_746)
            }
        );
    }

    #[test]
    fn newer_snapshot_wins_and_lag_is_a_note_not_a_merge() {
        let local = obs(
            AdmissionSource::LocalNode,
            1,
            Ok((
                200,
                report(20, vec![applicant("waiting_l1_finality", KEY, WALLET)]),
            )),
        );
        let public = obs(
            AdmissionSource::PublicObserver,
            1,
            Ok((
                200,
                report(23, vec![applicant("active_voting", KEY, WALLET)]),
            )),
        );
        let view = reconcile(target(), local, public, None, Vec::new());
        assert_eq!(view.state, AdmissionState::Applicant);
        assert_eq!(view.selected_source, Some(AdmissionSource::PublicObserver));
        assert_eq!(view.selected.as_ref().unwrap().stage, "active_voting");
        assert!(view.conflicts.is_empty());
        assert_eq!(view.notes.len(), 1, "{:?}", view.notes);
    }

    #[test]
    fn divergent_identities_are_a_conflict() {
        let other_key = "bb".repeat(32);
        let local = obs(
            AdmissionSource::LocalNode,
            1,
            Ok((
                200,
                report(23, vec![applicant("active_voting", KEY, WALLET)]),
            )),
        );
        // The observer only knows a registration under another key.
        let public = obs(
            AdmissionSource::PublicObserver,
            1,
            Ok((
                200,
                report(23, vec![applicant("awaiting_stake", &other_key, WALLET)]),
            )),
        );
        assert_eq!(
            public.outcome,
            ObservationOutcome::IdentityMismatch { candidates: 1 }
        );
        let view = reconcile(target(), local, public, None, Vec::new());
        assert_eq!(view.state, AdmissionState::Conflict);
        assert_eq!(view.selected_source, Some(AdmissionSource::LocalNode));
    }

    #[test]
    fn conflicting_transactions_and_certification_at_same_height_conflict() {
        let mut a = applicant("active_voting", KEY, WALLET);
        a["l1_tx_hash"] = TX.into();
        a["l1_tx_status"] = "confirmed".into();
        let mut b = applicant("collecting_transition_quorum", KEY, WALLET);
        b["certified_member"] = false.into();
        b["l1_tx_hash"] = format!("0x{}", "cd".repeat(32)).into();
        b["l1_tx_status"] = "submitted".into();
        let local = obs(
            AdmissionSource::LocalNode,
            1,
            Ok((200, report(23, vec![a]))),
        );
        let public = obs(
            AdmissionSource::PublicObserver,
            1,
            Ok((200, report(23, vec![b]))),
        );
        let view = reconcile(target(), local, public, None, Vec::new());
        assert_eq!(view.state, AdmissionState::Conflict);
        assert_eq!(view.conflicts.len(), 2, "{:?}", view.conflicts);
    }

    #[test]
    fn key_match_under_another_wallet_keeps_the_stage_and_flags_the_wallet() {
        // Shape seen live: the record carries the node's key but a different
        // wallet from the one the node reports for itself.
        let node_wallet = "0x5f424b4ec88073fd461eb194833681a31adfa311";
        let target = AdmissionTarget {
            wallet: Some(node_wallet.into()),
            ..target()
        };
        let body = report(23, vec![applicant("waiting_l1_finality", KEY, WALLET)]);
        let observe_as = |source| {
            observe(
                source,
                "http://127.0.0.1:1",
                1,
                &target,
                Ok((200, body.clone())),
            )
            .0
        };
        let local = observe_as(AdmissionSource::LocalNode);
        match &local.outcome {
            ObservationOutcome::Applicant {
                wallet_mismatch: Some(m),
                ..
            } => {
                assert_eq!(m.registered, WALLET);
                assert_eq!(m.expected, node_wallet);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        let view = reconcile(
            target.clone(),
            local,
            observe_as(AdmissionSource::PublicObserver),
            None,
            Vec::new(),
        );
        assert_eq!(view.state, AdmissionState::Conflict);
        assert_eq!(
            view.conflicts.len(),
            1,
            "same pair from both sources is listed once"
        );
        assert_eq!(view.selected.unwrap().stage, "waiting_l1_finality");
    }

    #[test]
    fn several_records_prefer_the_unique_certified_one() {
        let target = AdmissionTarget {
            ed25519_pubkey: None,
            ..target()
        };
        let other_wallet = "0x2222222222222222222222222222222222222222";
        let body = report(
            23,
            vec![
                applicant("awaiting_stake", KEY, other_wallet),
                applicant("active_voting", KEY, WALLET),
            ],
        );
        let (observation, _) = observe(
            AdmissionSource::LocalNode,
            "http://127.0.0.1:1",
            1,
            &target,
            Ok((200, body.clone())),
        );
        match observation.outcome {
            ObservationOutcome::Applicant {
                applicant,
                other_matches,
                wallet_mismatch,
            } => {
                assert_eq!(applicant.key.wallet, WALLET);
                assert_eq!(other_matches, 1);
                assert!(wallet_mismatch.is_none());
            }
            other => panic!("unexpected outcome {other:?}"),
        }

        let both_uncertified = report(
            23,
            vec![
                applicant("awaiting_stake", KEY, other_wallet),
                applicant("collecting_approvals", KEY, WALLET),
            ],
        );
        let (observation, _) = observe(
            AdmissionSource::LocalNode,
            "http://127.0.0.1:1",
            1,
            &target,
            Ok((200, both_uncertified)),
        );
        assert_eq!(
            observation.outcome,
            ObservationOutcome::Ambiguous { candidates: 2 }
        );
    }

    #[test]
    fn wrong_network_and_public_signer_setup_are_not_trusted() {
        let mut body: serde_json::Value =
            serde_json::from_slice(&report(23, vec![applicant("active_voting", KEY, WALLET)]))
                .unwrap();
        body["network"]["chain_id"] = "creg-other-chain".into();
        let (wrong, _) = observe(
            AdmissionSource::PublicObserver,
            PUBLIC_R7_OBSERVER,
            1,
            &target(),
            Ok((200, serde_json::to_vec(&body).unwrap())),
        );
        assert!(matches!(
            wrong.outcome,
            ObservationOutcome::WrongNetwork { .. }
        ));

        let (_, public_signer) = observe(
            AdmissionSource::PublicObserver,
            PUBLIC_R7_OBSERVER,
            1,
            &target(),
            Ok((
                200,
                report(23, vec![applicant("active_voting", KEY, WALLET)]),
            )),
        );
        assert!(public_signer.is_none());
    }

    #[test]
    fn admission_url_uses_structured_query_encoding() {
        assert_eq!(
            admission_url("https://api.testnet.cregnet.dev/ignored?x=1#frag", "a b&c").unwrap(),
            "https://api.testnet.cregnet.dev/v1/public/validator/admission-status?node_id=a+b%26c"
        );
    }

    #[test]
    fn a_node_without_membership_authority_is_never_read_as_no_application() {
        // The node answers 503 while it cannot read its certified validator set.
        let unavailable = || Ok((503, Vec::new()));
        let local = obs(AdmissionSource::LocalNode, 1, unavailable());
        assert!(matches!(
            local.outcome,
            ObservationOutcome::Unavailable { .. }
        ));
        let public = obs(AdmissionSource::PublicObserver, 2, unavailable());
        let view = reconcile(target(), local.clone(), public, None, Vec::new());
        assert_eq!(view.state, AdmissionState::Unavailable);
        assert!(view.selected.is_none());

        // The other source still decides when it can.
        let public = obs(
            AdmissionSource::PublicObserver,
            2,
            Ok((
                200,
                report(23, vec![applicant("active_voting", KEY, WALLET)]),
            )),
        );
        let view = reconcile(target(), local, public, None, Vec::new());
        assert_eq!(view.selected_source, Some(AdmissionSource::PublicObserver));
        assert_eq!(view.state, AdmissionState::Applicant);
    }
}
