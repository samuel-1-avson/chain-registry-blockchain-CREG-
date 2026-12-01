// crates/cli/src/explorer_tui.rs
// Chain Registry Console — the single supported terminal operator surface.
//
// Features:
// - Real-time blockchain data from node API
// - Multiple views: Overview, Blocks, Validators, Packages, Network, Mempool, Operator
// - Live SSE event streaming
// - Interactive navigation with vim-style keybindings
// - Beautiful UI with gradients, borders, and animations
// - Detailed drill-down views for all data types

use anyhow::Result;
use crossterm::{
    event::{
        self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
        KeyModifiers, MouseEventKind,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use futures::StreamExt;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Sparkline,
        Table, Wrap,
    },
    Frame, Terminal,
};
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs, io,
    io::Write,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, RwLock};

// ============================================================================
// CONSTANTS & STYLING
// ============================================================================

use std::sync::atomic::{AtomicBool, Ordering};

// ============================================================================
// DATA MODELS
// ============================================================================

// ============================================================================
// APPLICATION STATE
// ============================================================================

// ============================================================================
// MAIN ENTRY POINT
// ============================================================================

pub async fn run(node_url: Option<&str>) -> Result<()> {
    let api_base = crate::config_file::effective_node_url(node_url)
        .trim_end_matches('/')
        .to_string();

    // Setup terminal
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Setup async channels
    let (data_tx, mut data_rx) = mpsc::channel::<DataUpdate>(1000);
    let app = Arc::new(RwLock::new(App::new(api_base.clone(), data_tx.clone())));

    // Spawn background tasks
    let app_clone = app.clone();
    let api_base_clone = api_base.clone();
    tokio::spawn(async move {
        data_fetcher_loop(app_clone, api_base_clone, data_tx.clone()).await;
    });

    // Spawn SSE event listener
    {
        let app_sse = app.clone();
        let api_sse = api_base.clone();
        let tx_sse = app.read().await.data_tx.clone();
        tokio::spawn(async move {
            sse_event_listener(app_sse, api_sse, tx_sse).await;
        });
    };

    // Main loop
    let tick_rate = Duration::from_millis(TICK_RATE_MS);
    let mut last_tick = Instant::now();

    loop {
        // Draw UI
        let app_read = app.read().await;
        terminal.draw(|f| draw_ui(f, &app_read))?;
        let frame_width = terminal.size().map(|size| size.width).unwrap_or(120);
        drop(app_read);
        {
            let mut app_write = app.write().await;
            app_write.last_width = frame_width;
        }

        // Handle events
        let timeout = tick_rate
            .checked_sub(last_tick.elapsed())
            .unwrap_or_else(|| Duration::from_secs(0));

        if crossterm::event::poll(timeout)? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    let mut app_write = app.write().await;
                    if handle_key(&mut app_write, key).await {
                        break;
                    }
                }
                Event::Mouse(mouse) => {
                    let mut app_write = app.write().await;
                    handle_mouse(&mut app_write, mouse);
                }
                _ => {}
            }
        }

        // Process data updates
        while let Ok(update) = data_rx.try_recv() {
            let mut app_write = app.write().await;
            apply_data_update(&mut app_write, update);
        }

        if last_tick.elapsed() >= tick_rate {
            let mut app_write = app.write().await;
            app_write.tick_count += 1;
            app_write.expire_overlays();
            last_tick = Instant::now();
            drop(app_write);
        }
    }

    // Cleanup
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    Ok(())
}

// ============================================================================
// DATA FETCHING
// ============================================================================

async fn data_fetcher_loop(app: Arc<RwLock<App>>, api_base: String, tx: mpsc::Sender<DataUpdate>) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .expect("HTTP client");
    let mut last_stats_refresh = Instant::now();
    let mut last_metrics_refresh: Option<Instant> = None;
    let mut last_block_height: Option<u64> = None;
    let mut last_genesis_hash: Option<String> = None;
    let faucet_base = app.read().await.faucet.base.clone();
    let mut faucet_network_fetched = false;
    let mut runtime_config_fetched = false;

    loop {
        // Fetch runtime config once at startup
        if !runtime_config_fetched {
            if let Ok(identity) = fetch_runtime_config(&client, &api_base).await {
                let _ = tx.send(DataUpdate::RuntimeIdentity(identity)).await;
                runtime_config_fetched = true;
            }
        }

        // Fetch stats periodically
        if last_stats_refresh.elapsed() >= Duration::from_secs(REFRESH_INTERVAL_SECS)
            || FORCE_REFRESH.swap(false, Ordering::Relaxed)
        {
            if let Ok(stats) = fetch_stats(&client, &api_base).await {
                if stats.genesis_hash != last_genesis_hash {
                    last_block_height = None;
                    last_genesis_hash = stats.genesis_hash.clone();
                }
                let _ = tx.send(DataUpdate::Stats(stats.clone())).await;
                let _ = tx.send(DataUpdate::ApiHealthy).await;

                // Fetch new blocks if height changed
                if last_block_height != Some(stats.tip_height) {
                    let start = stats.tip_height.saturating_sub(49);
                    let mut complete = true;
                    for h in start..=stats.tip_height {
                        if let Ok(block) = fetch_block(&client, &api_base, h).await {
                            let _ = tx.send(DataUpdate::Block(block)).await;
                        } else {
                            complete = false;
                        }
                    }
                    if complete {
                        last_block_height = Some(stats.tip_height);
                    }
                }
            } else {
                // Keep the UI explicit about REST availability without
                // forwarding reqwest URLs or credentials into the report.
                let _ = tx
                    .send(DataUpdate::ApiError("node REST API unavailable".into()))
                    .await;
            }

            // Fetch validators
            if let Ok(validators) = fetch_validators(&client, &api_base).await {
                let _ = tx.send(DataUpdate::Validators(validators)).await;
            }

            // Fetch peers
            if let Ok(peers) = fetch_peers(&client, &api_base).await {
                let _ = tx.send(DataUpdate::Peers(peers)).await;
            }

            // Fetch pending packages
            if let Ok(packages) = fetch_pending_packages(&client, &api_base).await {
                let _ = tx.send(DataUpdate::Packages(packages)).await;
            }

            // Fetch mempool (pending pool entries for the Mempool view)
            if let Ok(mempool) = fetch_mempool(&client, &api_base).await {
                let _ = tx.send(DataUpdate::MempoolSnapshot(mempool)).await;
            }

            // Fetch consensus state (best-effort — node may not expose this endpoint)
            if let Ok(cs) = fetch_consensus_state(&client, &api_base).await {
                let _ = tx.send(DataUpdate::Consensus(cs)).await;
            }

            // Fetch v4 quarantine queue & highlighted evidence snapshot (ECA-21)
            let q_url = format!(
                "{}/v1/public/v4/quarantine?limit=100",
                api_base.trim_end_matches('/')
            );
            let mut target_canon = {
                let guard = app.read().await;
                guard
                    .quarantine_queue
                    .get(guard.selected_quarantine)
                    .map(|p| p.canonical.to_string())
                    .or_else(|| {
                        guard
                            .selected_package()
                            .map(|p| format!("{}:{}@{}", p.ecosystem, p.name, p.version))
                    })
            };
            if let Ok(resp) = client
                .get(&q_url)
                .timeout(Duration::from_secs(5))
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(list) = resp.json::<registry_view::QuarantineListV1>().await {
                        if target_canon.is_none() {
                            target_canon = list.packages.first().map(|p| p.canonical.to_string());
                        }
                        let _ = tx.send(DataUpdate::QuarantineQueue(list.packages)).await;
                    }
                }
            }
            if let Some(ref canon) = target_canon {
                let (view, witnesses) =
                    crate::evidence_panel::fetch_v4_evidence(&client, &api_base, canon).await;
                if view.is_some() || !witnesses.is_empty() {
                    let _ = tx
                        .send(DataUpdate::EvidenceSnapshot { view, witnesses })
                        .await;
                }
            }

            // Poll four-zone operator capabilities when the owner-only operator bundle exists.
            let op_key_file = crate::ai_ops::default_operator_key_file();
            if op_key_file.exists() {
                let doc =
                    crate::validator_ops::collect_validator_doctor_report(&op_key_file, None).await;
                let _ = tx.send(DataUpdate::OperatorDoctor(doc)).await;
            }

            // Poll faucet health (best-effort; faucet may be offline).
            if let Some((healthy, reserve)) = fetch_faucet_health(&client, &faucet_base).await {
                let _ = tx
                    .send(DataUpdate::FaucetHealth {
                        healthy,
                        token_reserve: reserve,
                    })
                    .await;
            }

            // Fetch the network info once; it's static per session.
            if !faucet_network_fetched {
                if let Ok(info) = crate::faucet_client::get_network(&client, &faucet_base).await {
                    let _ = tx.send(DataUpdate::FaucetNetwork(info)).await;
                    faucet_network_fetched = true;
                }
            }

            last_stats_refresh = Instant::now();
        }

        if last_metrics_refresh
            .map(|last| last.elapsed() >= Duration::from_secs(30))
            .unwrap_or(true)
        {
            let update = match get_json_with_fallback(
                &client,
                format!("{}/v1/public/metrics/history?range=1h", api_base),
                None,
                ApiRouteScope::Public,
            )
            .await
            {
                Ok(json) => DataUpdate::MetricsHistory {
                    samples: json["samples"].as_array().cloned().unwrap_or_default(),
                    status: json["status"]
                        .as_str()
                        .unwrap_or("collector unavailable")
                        .to_string(),
                },
                Err(_) => DataUpdate::MetricsHistory {
                    samples: Vec::new(),
                    status: "collector unavailable".into(),
                },
            };
            let _ = tx.send(update).await;
            last_metrics_refresh = Some(Instant::now());
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

// ============================================================================
// INPUT HANDLING
// ============================================================================

// ============================================================================
// UI RENDERING
// ============================================================================

// ============================================================================
// VIEW: OVERVIEW
// ============================================================================

// ============================================================================
// VIEW: BLOCKS
// ============================================================================

// ============================================================================
// VIEW: VALIDATORS
// ============================================================================

// ============================================================================
// VIEW: PACKAGES
// ============================================================================

// ============================================================================
// VIEW: NETWORK
// ============================================================================

// ============================================================================
// VIEW: MEMPOOL
// ============================================================================

// ============================================================================
// VIEW: EVENTS
// ============================================================================

// ============================================================================
// VIEW: OPERATOR
// ============================================================================

// ============================================================================
// VIEW: HELP
// ============================================================================

// ============================================================================
// UTILITIES
// ============================================================================

// ============================================================================
// FAUCET PANE
// ============================================================================

// ============================================================================
// VIEW: QUARANTINE QUEUE / EVIDENCE / COMMITTEE DIVERSITY (ADR-019 §4.2, ECA-21)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn test_identity() -> RuntimeIdentity {
        RuntimeIdentity {
            node_id: "validator-test-1".into(),
            validator_pubkey: Some("ab".repeat(32)),
            chain_id: "creg-testnet-1".into(),
            network: "testnet".into(),
            genesis_hash: Some("0x".to_string() + &"12".repeat(32)),
            spec_signature_verified: true,
            l1_rpc_configured: true,
            is_validator: true,
            validator_set_source: "chain-authoritative".into(),
            validator_set_sync_state: "ready".into(),
        }
    }

    #[test]
    fn preflight_reports_signed_validator_readiness() {
        let (sender, _receiver) = mpsc::channel(1);
        let mut app = App::new("http://127.0.0.1:8080".into(), sender);
        app.runtime_identity = Some(test_identity());
        app.last_api_success_at = Some(Instant::now());
        app.node_connected = true;
        app.peer_ids.push("peer-1".into());
        app.consensus_state = Some(ConsensusState {
            round: 4,
            phase: "COMMIT".into(),
            proposer: "validator-test-1".into(),
            prepare_votes: 2,
            commit_votes: 2,
            quorum: 2,
            total_validators: 2,
            fetched_at: Instant::now(),
        });
        app.validators.push(ValidatorInfo {
            id: "validator-test-1".into(),
            alias: "test".into(),
            stake: 100,
            reputation: 100,
            status: "online".into(),
            is_active: true,
            pub_key: "ab".repeat(32),
        });
        refresh_preflight(&mut app);

        assert!(app
            .preflight
            .checks
            .iter()
            .all(|check| check.status == PreflightStatus::Pass));
    }

    #[test]
    fn diagnostics_export_contains_no_private_key_material() {
        let (sender, _receiver) = mpsc::channel(1);
        let mut app = App::new("http://127.0.0.1:8080".into(), sender);
        app.runtime_identity = Some(test_identity());
        refresh_preflight(&mut app);
        let directory = tempfile::tempdir().expect("temporary diagnostics directory");
        std::env::set_var("CREG_DIAGNOSTICS_DIR", directory.path());
        let path = export_diagnostics(&app).expect("diagnostics should export");
        let report = fs::read_to_string(path).expect("diagnostics should be readable");
        std::env::remove_var("CREG_DIAGNOSTICS_DIR");

        assert!(report.contains("creg-console-diagnostics-v1"));
        assert!(report.contains("validator_pubkey"));
        assert!(!report.contains("validator_privkey"));
        assert!(!report.contains("deadbeef"));
    }

    #[test]
    fn cycle_tab_wraps_around_primary_views() {
        assert_eq!(cycle_tab(View::Overview, -1), View::Metrics);
        assert_eq!(cycle_tab(View::Metrics, 1), View::Overview);
        assert_eq!(cycle_tab(View::Blocks, 1), View::Validators);
    }

    #[test]
    fn tab_hit_testing_uses_equal_columns() {
        let width = console_tabs().len() as u16 * 10;
        assert_eq!(tab_at_column(0, width), Some(View::Overview));
        assert_eq!(tab_at_column(width - 1, width), Some(View::Metrics));
        assert_eq!(tab_at_column(0, 0), None);
    }

    #[test]
    fn palette_filter_matches_label_and_hint() {
        let yank = filtered_palette_indices("copy");
        assert!(yank.iter().any(|&idx| palette_commands()[idx].id == "yank"));
        let profile = filtered_palette_indices("profile");
        assert!(profile
            .iter()
            .any(|&idx| palette_commands()[idx].id == "profile"));
        let views = filtered_palette_indices("pbft");
        assert!(views
            .iter()
            .any(|&idx| palette_commands()[idx].id == "consensus"));
        assert!(filtered_palette_indices("no-such-command").is_empty());
    }

    #[test]
    fn filtered_package_navigation_skips_hidden_rows() {
        let (sender, _receiver) = mpsc::channel(1);
        let mut app = App::new("http://127.0.0.1:8080".into(), sender);
        app.packages = vec![
            PackageInfo {
                name: "alpha".into(),
                ecosystem: "npm".into(),
                version: "1.0.0".into(),
                status: "verified".into(),
                publisher: "a".into(),
                verified_at: None,
                content_hash: "aa".into(),
            },
            PackageInfo {
                name: "beta".into(),
                ecosystem: "npm".into(),
                version: "1.0.0".into(),
                status: "pending".into(),
                publisher: "b".into(),
                verified_at: None,
                content_hash: "bb".into(),
            },
            PackageInfo {
                name: "alpha-tools".into(),
                ecosystem: "npm".into(),
                version: "2.0.0".into(),
                status: "verified".into(),
                publisher: "c".into(),
                verified_at: None,
                content_hash: "cc".into(),
            },
        ];
        app.search_query = "alpha".into();
        app.current_view = View::Packages;
        let filtered = app.matching_packages();
        assert_eq!(filtered, vec![0, 2]);
        app.selected_package = 0;
        move_filtered(&mut app.selected_package, &filtered, true);
        assert_eq!(app.selected_package, 2);
        let (label, text) = selection_yank_text(&app).expect("package yank");
        assert_eq!(label, "alpha-tools");
        assert_eq!(text, "cc");
    }

    #[test]
    fn base64_encoder_round_trip_padding() {
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
    }

    #[test]
    fn quit_from_detail_goes_back_instead_of_exiting() {
        let (sender, _receiver) = mpsc::channel(1);
        let mut app = App::new("http://127.0.0.1:8080".into(), sender);
        app.current_view = View::PackageDetail;
        app.previous_view = Some(View::Packages);
        assert!(!request_quit(&mut app));
        assert_eq!(app.current_view, View::Packages);
        assert!(!request_quit(&mut app));
        assert!(app.quit_armed_at.is_some());
        assert!(request_quit(&mut app));
    }

    fn demo_app() -> App {
        let (sender, _receiver) = mpsc::channel(1);
        let mut app = App::new("http://127.0.0.1:8080".into(), sender);
        app.tick_count = 24;
        app.node_connected = true;
        app.last_api_success_at = Some(Instant::now());
        app.last_api_error = None;
        app.read_only = true;
        app.runtime_identity = Some(test_identity());
        app.stats = NetworkStats {
            chain_id: "creg-testnet-1".into(),
            genesis_hash: Some("0x".to_string() + &"12".repeat(32)),
            spec_signature_verified: true,
            l1_rpc_configured: true,
            tip_height: 1842,
            package_count: 128,
            _block_count: 1842,
            validator_count: 4,
            total_stake: 400_000,
            peer_count: 3,
            bridge_status: "paused".into(),
            l1_block: 9_102_441,
            finalized_height: Some(1840),
            finalization_lag: Some(2),
            validator_set_source: "chain-authoritative".into(),
            validator_set_sync_state: "ready".into(),
        };
        app.validators = vec![
            ValidatorInfo {
                id: "validator-alpha".into(),
                alias: "alpha".into(),
                stake: 100_000_000_000,
                reputation: 99,
                status: "online".into(),
                is_active: true,
                pub_key: "aa".repeat(32),
            },
            ValidatorInfo {
                id: "validator-bravo".into(),
                alias: "bravo".into(),
                stake: 100_000_000_000,
                reputation: 97,
                status: "online".into(),
                is_active: true,
                pub_key: "bb".repeat(32),
            },
            ValidatorInfo {
                id: "validator-charlie".into(),
                alias: "charlie".into(),
                stake: 100_000_000_000,
                reputation: 95,
                status: "online".into(),
                is_active: true,
                pub_key: "cc".repeat(32),
            },
            ValidatorInfo {
                id: "validator-delta".into(),
                alias: "delta".into(),
                stake: 100_000_000_000,
                reputation: 94,
                status: "online".into(),
                is_active: true,
                pub_key: "dd".repeat(32),
            },
        ];
        for height in (1836..=1842).rev() {
            app.blocks.push_back(BlockInfo {
                height,
                hash: format!("0x{:064x}", height * 17),
                timestamp: "12s ago".into(),
                proposer: "validator-alpha".into(),
                tx_count: 3,
                transactions: vec![TransactionInfo {
                    _id: format!("tx-{height}"),
                    tx_type: "PublishPackage".into(),
                    package_name: Some("creg-sdk".into()),
                    package_version: Some("0.4.3".into()),
                    publisher: Some("alpha".into()),
                    status: "finalized".into(),
                }],
                merkle_root: format!("0x{:064x}", height * 31),
            });
        }
        app.packages = vec![
            PackageInfo {
                name: "creg-sdk".into(),
                ecosystem: "npm".into(),
                version: "0.4.3".into(),
                status: "verified".into(),
                publisher: "alpha".into(),
                verified_at: Some("1h ago".into()),
                content_hash: "e3b0c44298fc1c149afbf4c8996fb924".into(),
            },
            PackageInfo {
                name: "creg-cli".into(),
                ecosystem: "cargo".into(),
                version: "0.1.0".into(),
                status: "verified".into(),
                publisher: "bravo".into(),
                verified_at: Some("3h ago".into()),
                content_hash: "2c26b46b68ffc68ff99b453c1d304134".into(),
            },
            PackageInfo {
                name: "witness-kit".into(),
                ecosystem: "npm".into(),
                version: "0.2.1".into(),
                status: "pending".into(),
                publisher: "charlie".into(),
                verified_at: None,
                content_hash: "fcde2b2edba56bf408601fb721fe9b5c".into(),
            },
            PackageInfo {
                name: "alpha-tools".into(),
                ecosystem: "npm".into(),
                version: "2.0.0".into(),
                status: "verified".into(),
                publisher: "delta".into(),
                verified_at: Some("1d ago".into()),
                content_hash: "da39a3ee5e6b4b0d3255bfef95601890".into(),
            },
        ];
        app.peer_ids = vec![
            "12D3KooWAlphaPeer".into(),
            "12D3KooWBravoPeer".into(),
            "12D3KooWCharlieP".into(),
        ];
        app.consensus_state = Some(ConsensusState {
            round: 1843,
            phase: "COMMIT".into(),
            proposer: "validator-alpha".into(),
            prepare_votes: 3,
            commit_votes: 3,
            quorum: 3,
            total_validators: 4,
            fetched_at: Instant::now(),
        });
        app.push_event("finalized".into(), "block 1842 committed".into());
        app.push_event("package".into(), "creg-sdk@0.4.3 verified".into());
        app.push_event("peer".into(), "validator-delta heartbeat".into());
        for i in 0..48 {
            let sample = 4 + ((i * 3) % 9) as u64;
            app.tps_history.push_back(sample);
        }
        refresh_preflight(&mut app);
        app
    }

    fn css_color(color: Color, fallback: &str) -> String {
        match color {
            Color::Reset => fallback.to_string(),
            Color::Black => "#020617".into(),
            Color::Red => "#ef4444".into(),
            Color::Green => "#22c55e".into(),
            Color::Yellow => "#eab308".into(),
            Color::Blue => "#3b82f6".into(),
            Color::Magenta => "#d946ef".into(),
            Color::Cyan => "#22d3ee".into(),
            Color::Gray => "#94a3b8".into(),
            Color::DarkGray => "#475569".into(),
            Color::LightRed => "#f87171".into(),
            Color::LightGreen => "#4ade80".into(),
            Color::LightYellow => "#facc15".into(),
            Color::LightBlue => "#38bdf8".into(),
            Color::LightMagenta => "#e879f9".into(),
            Color::LightCyan => "#67e8f9".into(),
            Color::White => "#f8fafc".into(),
            Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
            Color::Indexed(i) => format!("hsl({}, 12%, {}%)", u16::from(i), 20 + (i % 60)),
        }
    }

    fn html_escape(symbol: &str) -> String {
        if symbol.is_empty() || symbol == " " {
            return "&nbsp;".into();
        }
        symbol
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace(' ', "&nbsp;")
    }

    fn buffer_to_html(buffer: &ratatui::buffer::Buffer, title: &str, light: bool) -> String {
        let canvas = if light { "#e2e8f0" } else { "#020617" };
        let ink = if light { "#0f172a" } else { "#e2e8f0" };
        let area = buffer.area;
        let mut rows = String::new();
        for y in 0..area.height {
            rows.push_str("<div class=\"row\">");
            let mut skip = 0u16;
            for x in 0..area.width {
                if skip > 0 {
                    skip -= 1;
                    continue;
                }
                let cell = buffer.get(x, y);
                let mut fg = css_color(cell.fg, ink);
                let mut bg = css_color(cell.bg, canvas);
                if cell.modifier.contains(Modifier::REVERSED) {
                    std::mem::swap(&mut fg, &mut bg);
                }
                let mut style = format!("color:{fg};background:{bg}");
                if cell.modifier.contains(Modifier::BOLD) {
                    style.push_str(";font-weight:700");
                }
                if cell.modifier.contains(Modifier::UNDERLINED) {
                    style.push_str(";text-decoration:underline");
                }
                if cell.modifier.contains(Modifier::DIM) {
                    style.push_str(";opacity:0.7");
                }
                let symbol = cell.symbol();
                let wide = x + 1 < area.width
                    && !symbol.is_empty()
                    && buffer.get(x + 1, y).symbol().is_empty();
                if wide {
                    skip = 1;
                    style.push_str(";width:2ch");
                }
                rows.push_str(&format!(
                    "<span class=\"cell\" style=\"{style}\">{}</span>",
                    html_escape(symbol)
                ));
            }
            rows.push_str("</div>");
        }
        format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title>\
<style>\
html,body{{margin:0;background:{canvas};color:{ink};width:max-content;font-family:ui-sans-serif,system-ui,sans-serif}}\
.wrap{{padding:20px 24px 28px}}\
.caption{{margin:0 0 12px;font-size:12px;letter-spacing:.04em;text-transform:uppercase;color:#64748b}}\
.term{{display:inline-block;background:{canvas};border-radius:10px;padding:8px 10px;box-shadow:0 24px 80px rgba(0,0,0,.45);\
font-family:\"Cascadia Code\",\"JetBrains Mono\",Consolas,ui-monospace,monospace;font-size:10px;line-height:12px}}\
.row{{display:flex;white-space:nowrap}}\
.cell{{display:inline-block;width:1ch;height:12px;overflow:hidden}}\
</style></head><body><div class=\"wrap\"><p class=\"caption\">{title}</p><div class=\"term\">{rows}</div></div></body></html>"
        )
    }

    fn render_scene(app: &App, width: u16, height: u16, title: &str, light: bool) -> String {
        let backend = ratatui::backend::TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        terminal
            .draw(|frame| draw_ui(frame, app))
            .expect("draw console");
        buffer_to_html(terminal.backend().buffer(), title, light)
    }

    fn write_preview(dir: &std::path::Path, name: &str, html: &str) {
        fs::create_dir_all(dir).expect("preview dir");
        fs::write(dir.join(name), html).expect("write preview html");
    }

    #[test]
    #[ignore]
    fn render_console_preview_html() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/console-preview");
        fs::create_dir_all(&dir).expect("preview dir");
        let dir = dir.canonicalize().unwrap_or(dir);
        IS_LIGHT_THEME.store(false, Ordering::Relaxed);

        let mut app = demo_app();
        write_preview(
            &dir,
            "01-overview.html",
            &render_scene(&app, 169, 36, "CREG console — Overview", false),
        );

        app.palette.open = true;
        app.palette.query = String::new();
        app.palette.selected = 0;
        write_preview(
            &dir,
            "02-palette.html",
            &render_scene(
                &app,
                169,
                36,
                "CREG console — command palette (: / Ctrl+P)",
                false,
            ),
        );
        app.palette.open = false;

        app.previous_view = Some(View::Overview);
        app.current_view = View::Help;
        write_preview(
            &dir,
            "03-help.html",
            &render_scene(&app, 169, 36, "CREG console — help (?)", false),
        );

        app.current_view = View::Packages;
        app.previous_view = None;
        app.search_query = "alpha".into();
        app.selected_package = 3;
        app.push_toast(ToastKind::Success, "copied alpha-tools digest");
        write_preview(
            &dir,
            "04-packages-yank.html",
            &render_scene(
                &app,
                169,
                36,
                "CREG console — Packages filter + yank toast",
                false,
            ),
        );
        app.toast = None;
        app.search_query.clear();

        app.current_view = View::Metrics;
        write_preview(
            &dir,
            "05-metrics.html",
            &render_scene(&app, 169, 36, "CREG console — Metrics", false),
        );

        IS_LIGHT_THEME.store(true, Ordering::Relaxed);
        app.current_view = View::Overview;
        write_preview(
            &dir,
            "06-overview-light.html",
            &render_scene(&app, 169, 36, "CREG console — Overview (light theme)", true),
        );
        IS_LIGHT_THEME.store(false, Ordering::Relaxed);

        eprintln!("console previews written to {}", dir.display());
    }

    #[test]
    fn tui_sse_frame_strips_osc52_cr_and_bidi() {
        let frame = concat!(
            "event: new_tx\u{001b}[2J\n",
            "data: {\"message\":\"evil\\u001b]52;c;cHduZWQ=\\u0007\\r\\u202epub\"}\n\n"
        );
        let (event_type, summary) =
            parse_and_sanitize_tui_sse_frame(frame).expect("valid SSE frame");
        assert_eq!(event_type, "new_tx[2J");
        assert!(!summary.contains('\x1b'));
        assert!(!summary.contains('\x07'));
        assert!(!summary.contains('\r'));
        assert!(!summary.contains('\u{202e}'));
        assert_eq!(summary, "evil]52;c;cHduZWQ= pub");
    }

    #[test]
    fn v4_tabs_present_in_console_tabs_and_palette() {
        let tabs = console_tabs();
        assert_eq!(tabs.first().map(|t| t.0), Some(View::Overview));
        assert_eq!(tabs.last().map(|t| t.0), Some(View::Metrics));
        for expected in [View::Quarantine, View::Evidence, View::Diversity] {
            assert!(tabs.iter().any(|(v, _, _)| *v == expected), "{expected:?}");
        }
        for cmd_id in ["quarantine", "evidence", "diversity"] {
            assert!(
                palette_commands().iter().any(|c| c.id == cmd_id),
                "missing palette command {cmd_id}"
            );
        }
    }

    #[test]
    fn committee_diversity_aggregation_counts_families_and_signers() {
        use common::{CregFindingCategoryV1, DisplayText};
        use registry_view::{
            CommitteeSummaryV1, PackageStatusViewV1, PackageViewV4, QuorumLabelV1,
            PACKAGE_VIEW_SCHEMA,
        };
        use std::collections::BTreeMap;

        let mut fam1 = BTreeMap::new();
        fam1.insert("qwen".to_string(), 2);
        fam1.insert("gemini".to_string(), 1);
        let mut fam2 = BTreeMap::new();
        fam2.insert("claude".to_string(), 1);

        let v1 = PackageViewV4 {
            schema: PACKAGE_VIEW_SCHEMA.to_string(),
            canonical: DisplayText::for_terminal("npm:q1@1.0.0"),
            package: DisplayText::for_terminal("npm:q1"),
            version: DisplayText::for_terminal("1.0.0"),
            content_hash: "aa".repeat(32),
            status: PackageStatusViewV1::Quarantined {
                height: 100,
                expires_at_unix: 1_800_000_000,
                reason_code: CregFindingCategoryV1::Backdoor,
                committee: Some(CommitteeSummaryV1 {
                    effective_size: 4,
                    approvals: 1,
                    quarantine_reviews: 2,
                    rejections: 0,
                    abstentions: 1,
                    model_families: fam1,
                    hybrid_signers: 3,
                    classical_signers: 0,
                }),
            },
            quorum: QuorumLabelV1::V4Quorum,
            committee: None,
            witness_digests: Vec::new(),
        };

        let v2 = PackageViewV4 {
            schema: PACKAGE_VIEW_SCHEMA.to_string(),
            canonical: DisplayText::for_terminal("npm:q2@2.0.0"),
            package: DisplayText::for_terminal("npm:q2"),
            version: DisplayText::for_terminal("2.0.0"),
            content_hash: "bb".repeat(32),
            status: PackageStatusViewV1::Verified {
                height: 101,
                block_hash: "cc".repeat(32),
            },
            quorum: QuorumLabelV1::LegacyV3Quorum,
            committee: Some(CommitteeSummaryV1 {
                effective_size: 2,
                approvals: 2,
                quarantine_reviews: 0,
                rejections: 0,
                abstentions: 0,
                model_families: fam2,
                hybrid_signers: 0,
                classical_signers: 2,
            }),
            witness_digests: Vec::new(),
        };

        // Pass v1 in both quarantine and evidence_view to verify deduplication.
        let agg = aggregate_committee_diversity(&[v1.clone(), v2], Some(&v1), None);
        assert_eq!(agg.packages_observed, 2);
        assert_eq!(agg.total_approvals, 3);
        assert_eq!(agg.total_quarantine_reviews, 2);
        assert_eq!(agg.hybrid_signers, 3);
        assert_eq!(agg.classical_signers, 2);
        assert_eq!(agg.model_families.get("qwen").copied(), Some(2));
        assert_eq!(agg.model_families.get("gemini").copied(), Some(1));
        assert_eq!(agg.model_families.get("claude").copied(), Some(1));
    }

    #[test]
    fn operator_doctor_panel_formats_zone_statuses_cleanly() {
        let missing = format_operator_zone_lines(None);
        assert!(missing.iter().any(|l| l.contains("creg validator doctor")));

        let report = crate::validator_ops::ValidatorDoctorReportV1 {
            schema_version: 1,
            ok: true,
            operator_key_file: Some("/var/lib/creg/operator-ipc-keys.json".to_string()),
            zones: vec![crate::validator_ops::ValidatorZoneProbeV1 {
                zone: zone_ipc::ZoneId::Gateway,
                endpoint: "tcp://127.0.0.1:19001".to_string(),
                reachable: true,
                healthy: true,
                status: Some("ok".to_string()),
                capabilities: None,
                error: None,
            }],
            ai_config: None,
            errors: Vec::new(),
            warnings: Vec::new(),
        };
        let rendered = format_operator_zone_lines(Some(&report)).join("\n");
        assert!(rendered.contains("Operator link: PASS"));
        assert!(rendered.contains("gateway"));
        assert!(rendered.contains("[healthy] ok"));
    }
}

mod data;
mod input;
mod model;
mod ui_chrome;
mod ui_panels;

pub(crate) use data::*;
pub(crate) use input::*;
pub(crate) use model::*;
pub(crate) use ui_chrome::*;
pub(crate) use ui_panels::*;
