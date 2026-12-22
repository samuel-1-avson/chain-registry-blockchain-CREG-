// model (moved verbatim from explorer_tui.rs, WP-5.2).

use super::*;

pub(crate) const TICK_RATE_MS: u64 = 100;

pub(crate) const REFRESH_INTERVAL_SECS: u64 = 3;

pub(crate) const MAX_EVENTS: usize = 200;

pub(crate) const MAX_BLOCKS: usize = 100;

pub(crate) const TOAST_SECS: u64 = 4;

pub(crate) const QUIT_ARM_SECS: u64 = 3;

pub(crate) const HEADER_HEIGHT: u16 = 3;

pub(crate) const TAB_HEIGHT: u16 = 3;

pub(crate) const FOOTER_HEIGHT: u16 = 3;

pub(crate) static IS_LIGHT_THEME: AtomicBool = AtomicBool::new(false);

pub(crate) static FORCE_REFRESH: AtomicBool = AtomicBool::new(false);

/// CREG console palette. Dark is the default operator surface.
pub(crate) struct Theme;

impl Theme {
    pub(crate) fn primary() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(13, 148, 136)
        } else {
            Color::Rgb(45, 212, 191)
        }
    }
    pub(crate) fn secondary() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(3, 105, 161)
        } else {
            Color::Rgb(56, 189, 248)
        }
    }
    pub(crate) fn success() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(21, 128, 61)
        } else {
            Color::Rgb(74, 222, 128)
        }
    }
    pub(crate) fn warning() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(180, 83, 9)
        } else {
            Color::Rgb(251, 191, 36)
        }
    }
    pub(crate) fn error() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(185, 28, 28)
        } else {
            Color::Rgb(248, 113, 113)
        }
    }
    pub(crate) fn accent() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(217, 119, 6)
        } else {
            Color::Rgb(251, 191, 36)
        }
    }
    pub(crate) fn text() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(15, 23, 42)
        } else {
            Color::Rgb(226, 232, 240)
        }
    }
    pub(crate) fn text_dim() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(71, 85, 105)
        } else {
            Color::Rgb(148, 163, 184)
        }
    }
    pub(crate) fn border() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(148, 163, 184)
        } else {
            Color::Rgb(51, 65, 85)
        }
    }
    pub(crate) fn highlight() -> Color {
        if IS_LIGHT_THEME.load(Ordering::Relaxed) {
            Color::Rgb(204, 251, 241)
        } else {
            Color::Rgb(19, 78, 74)
        }
    }
    pub(crate) fn tab_active_fg() -> Color {
        let _ = IS_LIGHT_THEME.load(Ordering::Relaxed);
        Color::Rgb(15, 23, 42)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct BlockInfo {
    pub(crate) height: u64,
    pub(crate) hash: String,
    pub(crate) timestamp: String,
    pub(crate) proposer: String,
    pub(crate) tx_count: usize,
    pub(crate) transactions: Vec<TransactionInfo>,
    pub(crate) merkle_root: String,
}

#[derive(Debug, Clone)]
pub(crate) struct TransactionInfo {
    pub(crate) _id: String,
    pub(crate) tx_type: String,
    pub(crate) package_name: Option<String>,
    pub(crate) package_version: Option<String>,
    pub(crate) publisher: Option<String>,
    pub(crate) status: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ValidatorInfo {
    pub(crate) id: String,
    pub(crate) alias: String,
    pub(crate) stake: u64,
    pub(crate) reputation: u8,
    pub(crate) status: String,
    pub(crate) is_active: bool,
    pub(crate) pub_key: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PackageInfo {
    pub(crate) name: String,
    pub(crate) ecosystem: String,
    pub(crate) version: String,
    pub(crate) status: String,
    pub(crate) publisher: String,
    pub(crate) verified_at: Option<String>,
    pub(crate) content_hash: String,
}

#[derive(Debug, Clone)]
pub(crate) struct NetworkStats {
    pub(crate) chain_id: String,
    pub(crate) genesis_hash: Option<String>,
    pub(crate) spec_signature_verified: bool,
    pub(crate) l1_rpc_configured: bool,
    pub(crate) tip_height: u64,
    pub(crate) package_count: u64,
    pub(crate) _block_count: u64,
    pub(crate) validator_count: usize,
    pub(crate) total_stake: u64,
    pub(crate) peer_count: usize,
    pub(crate) bridge_status: String,
    pub(crate) l1_block: u64,
    pub(crate) finalized_height: Option<u64>,
    pub(crate) finalization_lag: Option<u64>,
    pub(crate) validator_set_source: String,
    pub(crate) validator_set_sync_state: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreflightStatus {
    Pass,
    Warn,
    Fail,
    Pending,
}

impl PreflightStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::Pending => "PENDING",
        }
    }

    pub(crate) fn color(self) -> Color {
        match self {
            Self::Pass => Theme::success(),
            Self::Warn => Theme::warning(),
            Self::Fail => Theme::error(),
            Self::Pending => Theme::text_dim(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PreflightCheck {
    pub(crate) name: String,
    pub(crate) status: PreflightStatus,
    pub(crate) detail: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PreflightState {
    pub(crate) checks: Vec<PreflightCheck>,
    pub(crate) updated_at: Instant,
}

impl Default for PreflightState {
    fn default() -> Self {
        Self {
            checks: Vec::new(),
            updated_at: Instant::now(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct MempoolTx {
    pub(crate) id: String,
    pub(crate) tx_type: String,
    pub(crate) _size: usize,
    pub(crate) timestamp: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum View {
    Overview,
    Preflight,
    Blocks,
    BlockDetail,
    Validators,
    ValidatorDetail,
    Packages,
    PackageDetail,
    Network,
    Mempool,
    Events,
    Operator,
    Consensus,
    Faucet,
    Help,
    Bridge,
    Quarantine,
    Evidence,
    Diversity,
    Metrics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToastKind {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub(crate) struct Toast {
    pub(crate) message: String,
    pub(crate) kind: ToastKind,
    pub(crate) shown_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PaletteState {
    pub(crate) open: bool,
    pub(crate) query: String,
    pub(crate) selected: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PaletteCommand {
    pub(crate) id: &'static str,
    pub(crate) label: &'static str,
    pub(crate) hint: &'static str,
}

/// State of the Faucet pane's drip flow.
#[derive(Debug, Clone)]
pub(crate) enum FaucetStatus {
    /// No active request.
    Idle,
    /// PoW being solved and drip request in-flight.
    Working {
        started_at: Instant,
        message: String,
    },
    /// Drip completed; show success for a few seconds.
    Success {
        tx_hash: String,
        amount: String,
        at: Instant,
    },
    /// Drip failed.
    Failed { error: String, at: Instant },
}

#[derive(Debug, Clone)]
pub(crate) struct FaucetView {
    /// Base URL of the faucet service (e.g. http://localhost:8082).
    pub(crate) base: String,
    /// Address being edited or submitted.
    pub(crate) address_input: String,
    /// Whether the address input field has focus (insert mode).
    pub(crate) editing: bool,
    /// Current drip status.
    pub(crate) status: FaucetStatus,
    /// Last fetched token balance (raw wei-style string from the faucet).
    pub(crate) last_balance: Option<String>,
    /// Last fetched native (ETH) balance (raw wei).
    pub(crate) last_native_balance: Option<String>,
    /// Pre-formatted decimal tCREG balance from the faucet (e.g. "1000.00").
    pub(crate) last_balance_fmt: Option<String>,
    /// Pre-formatted decimal ETH balance from the faucet (e.g. "10000.0000").
    pub(crate) last_native_balance_fmt: Option<String>,
    /// Faucet /health: "online" | "offline" | "unknown"
    pub(crate) health: String,
    /// Faucet's own tCREG reserve (so operators know if it can still drip).
    pub(crate) faucet_token_reserve: Option<String>,
    /// Chain info from /api/network.
    pub(crate) network: Option<crate::faucet_client::NetworkInfo>,
}

impl FaucetView {
    pub(crate) fn new(base: String) -> Self {
        Self {
            base,
            address_input: String::new(),
            editing: false,
            status: FaucetStatus::Idle,
            last_balance: None,
            last_native_balance: None,
            last_balance_fmt: None,
            last_native_balance_fmt: None,
            health: "unknown".into(),
            faucet_token_reserve: None,
            network: None,
        }
    }
}

/// Live PBFT round snapshot fetched from the node or derived from stats.
#[derive(Debug, Clone)]
pub(crate) struct ConsensusState {
    /// Current round number (typically tip_height + 1)
    pub(crate) round: u64,
    /// Current PBFT phase: "PRE-PREPARE", "PREPARE", "COMMIT", "FINALIZED"
    pub(crate) phase: String,
    /// Proposer pubkey (truncated) for this round
    pub(crate) proposer: String,
    /// Number of PREPARE votes collected so far
    pub(crate) prepare_votes: usize,
    /// Number of COMMIT votes collected so far
    pub(crate) commit_votes: usize,
    /// Quorum threshold (2f+1)
    pub(crate) quorum: usize,
    /// Total validator set size
    pub(crate) total_validators: usize,
    /// When this snapshot was fetched
    pub(crate) fetched_at: Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct RuntimeIdentity {
    pub(crate) node_id: String,
    pub(crate) validator_pubkey: Option<String>,
    pub(crate) chain_id: String,
    pub(crate) network: String,
    pub(crate) genesis_hash: Option<String>,
    pub(crate) spec_signature_verified: bool,
    pub(crate) l1_rpc_configured: bool,
    pub(crate) is_validator: bool,
    pub(crate) validator_set_source: String,
    pub(crate) validator_set_sync_state: String,
}

#[derive(Debug)]
pub(crate) struct App {
    // Navigation
    pub(crate) current_view: View,
    pub(crate) previous_view: Option<View>,

    // Selection indices
    pub(crate) selected_block: usize,
    pub(crate) selected_validator: usize,
    pub(crate) selected_package: usize,
    pub(crate) selected_event: usize,
    pub(crate) _selected_tab: usize,

    // Data
    pub(crate) stats: NetworkStats,
    pub(crate) blocks: VecDeque<BlockInfo>,
    pub(crate) validators: Vec<ValidatorInfo>,
    pub(crate) packages: Vec<PackageInfo>,
    pub(crate) events: VecDeque<(Instant, String, String)>, // (timestamp, type, message)
    pub(crate) mempool: Vec<MempoolTx>,
    pub(crate) peer_ids: Vec<String>,
    pub(crate) runtime_identity: Option<RuntimeIdentity>,
    pub(crate) preflight: PreflightState,

    // UI State
    pub(crate) _show_help: bool,
    pub(crate) search_query: String,
    pub(crate) is_searching: bool,
    pub(crate) _scroll_offset: usize,

    // Async
    pub(crate) _api_base: String,
    pub(crate) data_tx: mpsc::Sender<DataUpdate>,
    pub(crate) _last_refresh: Instant,
    pub(crate) tick_count: u64,

    // Consensus
    /// Latest PBFT round snapshot.
    pub(crate) consensus_state: Option<ConsensusState>,

    // Connection health
    /// True while the SSE stream is connected and delivering events.
    pub(crate) node_connected: bool,
    /// Wall-clock time the last SSE event was received.
    pub(crate) last_event_at: Instant,
    /// Seconds until the next reconnect attempt (shown in disconnect banner).
    pub(crate) reconnect_in: u64,
    /// Last successful REST API response, separate from the SSE stream state.
    pub(crate) last_api_success_at: Option<Instant>,
    /// Redacted, non-sensitive API failure summary.
    pub(crate) last_api_error: Option<String>,
    /// Most recent diagnostics export result.
    pub(crate) diagnostics_message: Option<String>,
    pub(crate) toast: Option<Toast>,
    pub(crate) palette: PaletteState,
    pub(crate) quit_armed_at: Option<Instant>,
    pub(crate) last_width: u16,
    /// Validator/operator monitoring is read-only by default. The TUI never
    /// accepts or stores private keys.
    pub(crate) read_only: bool,
    pub(crate) authenticated_wallet: Option<String>,
    pub(crate) authenticated_pubkey: Option<String>,

    // Sparkline data for TPS visualization
    pub(crate) tps_history: VecDeque<u64>,

    // Faucet pane state
    pub(crate) faucet: FaucetView,
    pub(crate) bridge_anchors: Vec<serde_json::Value>,
    pub(crate) metrics_history: Vec<serde_json::Value>,
    pub(crate) metrics_history_status: String,

    // v4 Evidence & Operator Diagnostics state (ECA-21)
    pub(crate) quarantine_queue: Vec<registry_view::PackageViewV4>,
    pub(crate) selected_quarantine: usize,
    pub(crate) evidence_view: Option<registry_view::PackageViewV4>,
    pub(crate) evidence_witnesses: Vec<registry_view::WitnessViewV1>,
    pub(crate) operator_doctor: Option<crate::validator_ops::ValidatorDoctorReportV1>,
}

#[derive(Debug)]
pub(crate) enum DataUpdate {
    ValidatorPreflight(Result<String, String>),
    Stats(NetworkStats),
    Block(BlockInfo),
    Validators(Vec<ValidatorInfo>),
    Packages(Vec<PackageInfo>),
    Event(String, String), // (type, message)
    MempoolSnapshot(Vec<MempoolTx>),
    Peers(Vec<String>),
    RuntimeIdentity(RuntimeIdentity),
    /// REST API responded successfully.
    ApiHealthy,
    /// REST API could not be reached; the message is intentionally redacted.
    ApiError(String),
    /// SSE stream (re-)connected successfully.
    NodeConnected,
    /// SSE stream dropped; UI should show disconnect banner.
    NodeDisconnected {
        retry_in_secs: u64,
    },
    /// Live PBFT round snapshot.
    Consensus(ConsensusState),
    /// Server-retained Prometheus samples for the selected chain.
    MetricsHistory {
        samples: Vec<serde_json::Value>,
        status: String,
    },
    /// Faucet health/reserve snapshot.
    FaucetHealth {
        healthy: bool,
        token_reserve: Option<String>,
    },
    /// Faucet network info (chain id, RPC URL, etc.).
    FaucetNetwork(crate::faucet_client::NetworkInfo),
    /// Faucet balance lookup result for the current input address.
    /// `token`/`native` are raw wei; `token_fmt`/`native_fmt` are pre-formatted
    /// decimals from the faucet (preferred for display).
    FaucetBalance {
        token: Option<String>,
        native: Option<String>,
        token_fmt: Option<String>,
        native_fmt: Option<String>,
    },
    /// Drip operation ended.
    FaucetDripResult(Result<(String, String), String>),
    /// Drip operation progress message (e.g. "solving PoW", "submitting…").
    FaucetDripProgress(String),
    /// A generic faucet-pane error (balance fetch, etc.). Renders as FaucetStatus::Failed.
    FaucetError(String),
    /// v4 Class C quarantine queue snapshot.
    QuarantineQueue(Vec<registry_view::PackageViewV4>),
    /// v4 status & witness snapshot for the highlighted package/quarantine item.
    EvidenceSnapshot {
        view: Option<registry_view::PackageViewV4>,
        witnesses: Vec<registry_view::WitnessViewV1>,
    },
    /// Live four-zone operator diagnostic capabilities over ZoneId::Operator IPC.
    OperatorDoctor(crate::validator_ops::ValidatorDoctorReportV1),
}

impl App {
    pub(crate) fn new(api_base: String, data_tx: mpsc::Sender<DataUpdate>) -> Self {
        Self {
            current_view: View::Overview,
            previous_view: None,
            selected_block: 0,
            selected_validator: 0,
            selected_package: 0,
            selected_event: 0,
            _selected_tab: 0,
            stats: NetworkStats {
                chain_id: "unknown".into(),
                genesis_hash: None,
                spec_signature_verified: false,
                l1_rpc_configured: false,
                tip_height: 0,
                package_count: 0,
                _block_count: 0,
                validator_count: 0,
                total_stake: 0,
                peer_count: 0,
                bridge_status: "Unknown".to_string(),
                l1_block: 0,
                finalized_height: None,
                finalization_lag: None,
                validator_set_source: "unknown".into(),
                validator_set_sync_state: "unknown".into(),
            },
            blocks: VecDeque::with_capacity(MAX_BLOCKS),
            validators: Vec::new(),
            packages: Vec::new(),
            events: VecDeque::with_capacity(MAX_EVENTS),
            mempool: Vec::new(),
            peer_ids: Vec::new(),
            runtime_identity: None,
            preflight: PreflightState::default(),
            _show_help: false,
            search_query: String::new(),
            is_searching: false,
            _scroll_offset: 0,
            _api_base: api_base,
            data_tx,
            _last_refresh: Instant::now(),
            tick_count: 0,
            consensus_state: None,
            node_connected: false,
            last_event_at: Instant::now(),
            reconnect_in: 0,
            last_api_success_at: None,
            last_api_error: None,
            diagnostics_message: None,
            toast: None,
            palette: PaletteState::default(),
            quit_armed_at: None,
            last_width: 120,
            read_only: true,
            authenticated_wallet: {
                crate::profile::load_active_profile()
                    .ok()
                    .flatten()
                    .map(|p| p.wallet_address)
            },
            authenticated_pubkey: {
                crate::profile::load_active_profile()
                    .ok()
                    .flatten()
                    .map(|p| p.ed25519_pubkey)
            },
            tps_history: VecDeque::with_capacity(60),
            faucet: {
                let mut f = FaucetView::new(
                    std::env::var("CREG_FAUCET_URL")
                        // Use internal service name "faucet" for container-to-container comms.
                        .unwrap_or_else(|_| "http://faucet:8082".into())
                        .trim_end_matches('/')
                        .to_string(),
                );
                if let Ok(Some(prof)) = crate::profile::load_active_profile() {
                    f.address_input = prof.wallet_address;
                }
                f
            },
            bridge_anchors: Vec::new(),
            metrics_history: Vec::new(),
            metrics_history_status: "waiting for the metrics collector".into(),
            quarantine_queue: Vec::new(),
            selected_quarantine: 0,
            evidence_view: None,
            evidence_witnesses: Vec::new(),
            operator_doctor: None,
        }
    }

    pub(crate) fn selected_block(&self) -> Option<&BlockInfo> {
        self.blocks.get(self.selected_block)
    }

    pub(crate) fn selected_validator(&self) -> Option<&ValidatorInfo> {
        self.validators.get(self.selected_validator)
    }

    pub(crate) fn selected_package(&self) -> Option<&PackageInfo> {
        self.packages.get(self.selected_package)
    }

    pub(crate) fn displayed_validator_count(&self) -> usize {
        if self.validators.is_empty() {
            self.stats.validator_count
        } else {
            self.validators.len()
        }
    }

    pub(crate) fn displayed_total_stake(&self) -> u64 {
        if self.stats.total_stake > 0 || self.validators.is_empty() {
            self.stats.total_stake
        } else {
            self.validators
                .iter()
                .map(|validator| validator.stake)
                .sum()
        }
    }

    pub(crate) fn push_event(&mut self, event_type: String, message: String) {
        self.events
            .push_front((Instant::now(), event_type, message));
        while self.events.len() > MAX_EVENTS {
            self.events.pop_back();
        }
    }

    pub(crate) fn push_toast(&mut self, kind: ToastKind, message: impl Into<String>) {
        let message = message.into();
        self.diagnostics_message = Some(message.clone());
        self.toast = Some(Toast {
            message,
            kind,
            shown_at: Instant::now(),
        });
    }

    pub(crate) fn expire_overlays(&mut self) {
        if let Some(toast) = &self.toast {
            if toast.shown_at.elapsed() >= Duration::from_secs(TOAST_SECS) {
                self.toast = None;
            }
        }
        if let Some(armed) = self.quit_armed_at {
            if armed.elapsed() >= Duration::from_secs(QUIT_ARM_SECS) {
                self.quit_armed_at = None;
            }
        }
    }

    pub(crate) fn matching_packages(&self) -> Vec<usize> {
        let query = self.search_query.to_ascii_lowercase();
        self.packages
            .iter()
            .enumerate()
            .filter(|(_, pkg)| {
                query.is_empty()
                    || pkg.name.to_ascii_lowercase().contains(&query)
                    || pkg.ecosystem.to_ascii_lowercase().contains(&query)
                    || pkg.version.to_ascii_lowercase().contains(&query)
                    || pkg.publisher.to_ascii_lowercase().contains(&query)
                    || pkg.status.to_ascii_lowercase().contains(&query)
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub(crate) fn matching_blocks(&self) -> Vec<usize> {
        let query = self.search_query.to_ascii_lowercase();
        self.blocks
            .iter()
            .enumerate()
            .filter(|(_, block)| {
                query.is_empty()
                    || block.hash.to_ascii_lowercase().contains(&query)
                    || block.proposer.to_ascii_lowercase().contains(&query)
                    || block.height.to_string().contains(&query)
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub(crate) fn matching_validators(&self) -> Vec<usize> {
        let query = self.search_query.to_ascii_lowercase();
        self.validators
            .iter()
            .enumerate()
            .filter(|(_, validator)| {
                query.is_empty()
                    || validator.id.to_ascii_lowercase().contains(&query)
                    || validator.alias.to_ascii_lowercase().contains(&query)
                    || validator.pub_key.to_ascii_lowercase().contains(&query)
                    || validator.status.to_ascii_lowercase().contains(&query)
            })
            .map(|(i, _)| i)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct CommitteeDiversitySummary {
    pub(crate) packages_observed: usize,
    pub(crate) total_approvals: u32,
    pub(crate) total_quarantine_reviews: u32,
    pub(crate) total_rejections: u32,
    pub(crate) total_abstentions: u32,
    pub(crate) hybrid_signers: u32,
    pub(crate) classical_signers: u32,
    pub(crate) model_families: std::collections::BTreeMap<String, u32>,
    pub(crate) agent_runner_families: Option<usize>,
    pub(crate) diversity_warning: Option<String>,
}
