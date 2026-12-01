// input (moved verbatim from explorer_tui.rs, WP-5.2).

use super::*;

pub(crate) fn palette_commands() -> &'static [PaletteCommand] {
    &[
        PaletteCommand {
            id: "overview",
            label: "Go to Overview",
            hint: "1",
        },
        PaletteCommand {
            id: "blocks",
            label: "Go to Blocks",
            hint: "2",
        },
        PaletteCommand {
            id: "validators",
            label: "Go to Validators",
            hint: "3",
        },
        PaletteCommand {
            id: "packages",
            label: "Go to Packages",
            hint: "4",
        },
        PaletteCommand {
            id: "network",
            label: "Go to Network",
            hint: "5",
        },
        PaletteCommand {
            id: "mempool",
            label: "Go to Mempool",
            hint: "6",
        },
        PaletteCommand {
            id: "events",
            label: "Go to Events",
            hint: "7",
        },
        PaletteCommand {
            id: "operator",
            label: "Go to Operator",
            hint: "8",
        },
        PaletteCommand {
            id: "validator-onboarding",
            label: "Join R7 as a validator",
            hint: "",
        },
        PaletteCommand {
            id: "consensus",
            label: "Go to PBFT consensus",
            hint: "9",
        },
        PaletteCommand {
            id: "faucet",
            label: "Go to Faucet",
            hint: "0",
        },
        PaletteCommand {
            id: "preflight",
            label: "Go to Preflight",
            hint: "p",
        },
        PaletteCommand {
            id: "bridge",
            label: "Go to Bridge",
            hint: ":",
        },
        PaletteCommand {
            id: "quarantine",
            label: "Go to Quarantine queue",
            hint: "u",
        },
        PaletteCommand {
            id: "evidence",
            label: "Go to Evidence panel",
            hint: "e",
        },
        PaletteCommand {
            id: "diversity",
            label: "Go to Committee diversity",
            hint: "D",
        },
        PaletteCommand {
            id: "metrics",
            label: "Go to Metrics",
            hint: "m",
        },
        PaletteCommand {
            id: "search",
            label: "Search / filter lists",
            hint: "/",
        },
        PaletteCommand {
            id: "yank",
            label: "Copy selection to clipboard",
            hint: "y",
        },
        PaletteCommand {
            id: "export",
            label: "Export redacted diagnostics",
            hint: "x",
        },
        PaletteCommand {
            id: "refresh",
            label: "Refresh node data now",
            hint: "r",
        },
        PaletteCommand {
            id: "profile",
            label: "Show authenticated profile identity",
            hint: "i",
        },
        PaletteCommand {
            id: "theme",
            label: "Toggle light / dark theme",
            hint: "t",
        },
        PaletteCommand {
            id: "help",
            label: "Open help",
            hint: "?",
        },
        PaletteCommand {
            id: "quit",
            label: "Quit console",
            hint: "q",
        },
    ]
}

pub(crate) fn filtered_palette_indices(query: &str) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    palette_commands()
        .iter()
        .enumerate()
        .filter(|(_, cmd)| {
            q.is_empty()
                || cmd.label.to_ascii_lowercase().contains(&q)
                || cmd.id.contains(&q)
                || cmd.hint.to_ascii_lowercase().contains(&q)
        })
        .map(|(i, _)| i)
        .collect()
}

pub(crate) fn console_tabs() -> &'static [(View, &'static str, &'static str)] {
    &[
        (View::Overview, "Overview", "1"),
        (View::Blocks, "Blocks", "2"),
        (View::Validators, "Validators", "3"),
        (View::Packages, "Packages", "4"),
        (View::Network, "Network", "5"),
        (View::Mempool, "Pool", "6"),
        (View::Events, "Events", "7"),
        (View::Operator, "Ops", "8"),
        (View::Consensus, "PBFT", "9"),
        (View::Faucet, "Faucet", "0"),
        (View::Preflight, "Ready", "p"),
        (View::Bridge, "Bridge", "-"),
        (View::Quarantine, "Quar", "u"),
        (View::Evidence, "Evid", "e"),
        (View::Diversity, "Div", "d"),
        (View::Metrics, "Metrics", "m"),
    ]
}

pub(crate) fn cycle_tab(current: View, delta: i32) -> View {
    let tabs = console_tabs();
    let idx = tabs
        .iter()
        .position(|(view, _, _)| *view == current)
        .unwrap_or(0);
    let len = tabs.len() as i32;
    let next = (idx as i32 + delta).rem_euclid(len) as usize;
    tabs[next].0
}

pub(crate) fn tab_at_column(column: u16, width: u16) -> Option<View> {
    let tabs = console_tabs();
    if width == 0 || tabs.is_empty() {
        return None;
    }
    let cell = (width / tabs.len() as u16).max(1);
    let idx = (column / cell) as usize;
    tabs.get(idx).map(|(view, _, _)| *view)
}

pub(crate) fn is_detail_view(view: View) -> bool {
    matches!(
        view,
        View::BlockDetail | View::ValidatorDetail | View::PackageDetail
    )
}

pub(crate) fn move_filtered(selected: &mut usize, filtered: &[usize], down: bool) {
    if filtered.is_empty() {
        return;
    }
    let pos = filtered
        .iter()
        .position(|idx| *idx == *selected)
        .unwrap_or(0);
    let next = if down {
        (pos + 1).min(filtered.len() - 1)
    } else {
        pos.saturating_sub(1)
    };
    *selected = filtered[next];
}

pub(crate) fn page_filtered(selected: &mut usize, filtered: &[usize], down: bool) {
    if filtered.is_empty() {
        return;
    }
    let pos = filtered
        .iter()
        .position(|idx| *idx == *selected)
        .unwrap_or(0);
    let next = if down {
        (pos + 10).min(filtered.len() - 1)
    } else {
        pos.saturating_sub(10)
    };
    *selected = filtered[next];
}

pub(crate) fn snap_to_filter(selected: &mut usize, filtered: &[usize]) {
    if filtered.is_empty() {
        return;
    }
    if !filtered.contains(selected) {
        *selected = filtered[0];
    }
}

pub(crate) fn request_quit(app: &mut App) -> bool {
    if is_detail_view(app.current_view) {
        app.current_view = app.previous_view.unwrap_or(View::Overview);
        app.previous_view = None;
        return false;
    }
    if app.current_view == View::Help {
        app.current_view = app.previous_view.unwrap_or(View::Overview);
        app.previous_view = None;
        return false;
    }
    if let Some(armed) = app.quit_armed_at {
        if armed.elapsed() < Duration::from_secs(QUIT_ARM_SECS) {
            return true;
        }
    }
    app.quit_armed_at = Some(Instant::now());
    app.push_toast(ToastKind::Warn, "Press q again to quit");
    false
}

pub(crate) fn open_help(app: &mut App) {
    if app.current_view == View::Help {
        app.current_view = app.previous_view.unwrap_or(View::Overview);
        app.previous_view = None;
    } else {
        app.previous_view = Some(app.current_view);
        app.current_view = View::Help;
    }
}

pub(crate) fn refresh_now(app: &mut App) {
    FORCE_REFRESH.store(true, Ordering::Relaxed);
    app.push_toast(ToastKind::Info, "refreshing node data");
}

pub(crate) fn execute_palette_id(app: &mut App, id: &str) -> bool {
    app.palette.open = false;
    app.palette.query.clear();
    app.palette.selected = 0;
    match id {
        "overview" => app.current_view = View::Overview,
        "blocks" => app.current_view = View::Blocks,
        "validators" => app.current_view = View::Validators,
        "packages" => app.current_view = View::Packages,
        "network" => app.current_view = View::Network,
        "mempool" => app.current_view = View::Mempool,
        "events" => app.current_view = View::Events,
        "operator" => app.current_view = View::Operator,
        "validator-onboarding" => {
            let launched = std::env::current_exe().and_then(|binary| {
                std::process::Command::new(binary)
                    .args(["validator", "onboard"])
                    .env_remove("CREG_NODE_URL")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            });
            match launched {
                Ok(mut child) => {
                    std::thread::spawn(move || {
                        let _ = child.wait();
                    });
                    app.push_toast(
                        ToastKind::Info,
                        "Opening R7 validator onboarding in your browser",
                    );
                }
                Err(error) => app.push_toast(
                    ToastKind::Error,
                    format!("Could not open validator onboarding: {error}"),
                ),
            }
        }
        "consensus" => app.current_view = View::Consensus,
        "faucet" => app.current_view = View::Faucet,
        "preflight" => app.current_view = View::Preflight,
        "bridge" => app.current_view = View::Bridge,
        "quarantine" => app.current_view = View::Quarantine,
        "evidence" => app.current_view = View::Evidence,
        "diversity" => app.current_view = View::Diversity,
        "metrics" => app.current_view = View::Metrics,
        "search" => {
            app.is_searching = true;
            app.search_query.clear();
        }
        "yank" => yank_selection(app),
        "export" => export_and_toast(app),
        "refresh" => refresh_now(app),
        "profile" => {
            let msg = match (&app.authenticated_wallet, &app.authenticated_pubkey) {
                (Some(w), Some(k)) => {
                    let short_k = if k.len() > 12 { &k[..12] } else { k.as_str() };
                    format!("Profile: {} | Ed25519: {}…", w, short_k)
                }
                _ => "Guest session. Run 'creg login' in terminal to link Web3 wallet.".to_string(),
            };
            app.push_toast(ToastKind::Info, msg);
        }
        "theme" => {
            let current = IS_LIGHT_THEME.load(Ordering::Relaxed);
            IS_LIGHT_THEME.store(!current, Ordering::Relaxed);
            app.push_toast(
                ToastKind::Info,
                if current { "dark theme" } else { "light theme" },
            );
        }
        "help" => open_help(app),
        "quit" => return request_quit(app),
        _ => {}
    }
    false
}

pub(crate) async fn handle_key(app: &mut App, key: KeyEvent) -> bool {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let code = key.code;

    if app.palette.open {
        match code {
            KeyCode::Esc => {
                app.palette.open = false;
                app.palette.query.clear();
            }
            KeyCode::Enter => {
                let filtered = filtered_palette_indices(&app.palette.query);
                if let Some(idx) = filtered.get(app.palette.selected).copied() {
                    if let Some(cmd) = palette_commands().get(idx) {
                        return execute_palette_id(app, cmd.id);
                    }
                }
            }
            KeyCode::Down => {
                let len = filtered_palette_indices(&app.palette.query).len();
                if len > 0 {
                    app.palette.selected = (app.palette.selected + 1) % len;
                }
            }
            KeyCode::Up => {
                let len = filtered_palette_indices(&app.palette.query).len();
                if len > 0 {
                    app.palette.selected = app.palette.selected.checked_sub(1).unwrap_or(len - 1);
                }
            }
            KeyCode::Backspace => {
                app.palette.query.pop();
                app.palette.selected = 0;
            }
            KeyCode::Char(c) if !ctrl => {
                app.palette.query.push(c);
                app.palette.selected = 0;
            }
            _ => {}
        }
        return false;
    }

    if app.is_searching {
        match code {
            KeyCode::Esc => {
                app.is_searching = false;
                app.search_query.clear();
            }
            KeyCode::Enter => app.is_searching = false,
            KeyCode::Char(c) if !ctrl => app.search_query.push(c),
            KeyCode::Backspace => {
                app.search_query.pop();
            }
            _ => {}
        }
        return false;
    }

    if app.current_view == View::Faucet && app.faucet.editing {
        match code {
            KeyCode::Esc => app.faucet.editing = false,
            KeyCode::Enter => app.faucet.editing = false,
            KeyCode::Backspace => {
                app.faucet.address_input.pop();
            }
            KeyCode::Char(c) if !ctrl && app.faucet.address_input.len() < 64 => {
                app.faucet.address_input.push(c);
            }
            _ => {}
        }
        return false;
    }

    if app.current_view == View::Help {
        match code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') | KeyCode::Char('h') => {
                open_help(app);
            }
            _ => {}
        }
        return false;
    }

    if (ctrl && matches!(code, KeyCode::Char('p') | KeyCode::Char('k')))
        || code == KeyCode::Char(':')
    {
        app.palette.open = true;
        app.palette.query.clear();
        app.palette.selected = 0;
        return false;
    }

    if ctrl && matches!(code, KeyCode::Char('y') | KeyCode::Char('c')) {
        yank_selection(app);
        return false;
    }

    match code {
        KeyCode::Char('q') | KeyCode::Char('Q') => return request_quit(app),
        KeyCode::Esc if app.quit_armed_at.is_some() => {
            app.quit_armed_at = None;
            app.push_toast(ToastKind::Info, "quit cancelled");
            return false;
        }
        KeyCode::Char('?') => {
            open_help(app);
            return false;
        }
        KeyCode::Char('/') => {
            app.is_searching = true;
            app.search_query.clear();
            return false;
        }
        KeyCode::Char('p') => {
            app.current_view = View::Preflight;
            return false;
        }
        KeyCode::Char('x') | KeyCode::Char('X') => {
            export_and_toast(app);
            return false;
        }
        KeyCode::Char('y') => {
            yank_selection(app);
            return false;
        }
        KeyCode::Char('r') if app.current_view != View::Faucet => {
            refresh_now(app);
            return false;
        }
        KeyCode::Char('1') => app.current_view = View::Overview,
        KeyCode::Char('2') => app.current_view = View::Blocks,
        KeyCode::Char('3') => app.current_view = View::Validators,
        KeyCode::Char('4') => app.current_view = View::Packages,
        KeyCode::Char('5') => app.current_view = View::Network,
        KeyCode::Char('6') => app.current_view = View::Mempool,
        KeyCode::Char('7') => app.current_view = View::Events,
        KeyCode::Char('8') | KeyCode::Char('o') | KeyCode::Char('O') => {
            app.current_view = View::Operator
        }
        KeyCode::Char('9') | KeyCode::Char('c') | KeyCode::Char('C') => {
            app.current_view = View::Consensus
        }
        KeyCode::Char('0') | KeyCode::Char('F') => {
            app.current_view = View::Faucet;
        }
        KeyCode::Char('u') if app.current_view != View::Faucet => {
            app.current_view = View::Quarantine;
            return false;
        }
        KeyCode::Char('e') if app.current_view != View::Faucet => {
            app.current_view = View::Evidence;
            return false;
        }
        KeyCode::Char('D') if app.current_view != View::Faucet => {
            app.current_view = View::Diversity;
            return false;
        }
        KeyCode::Char('d')
            if !matches!(
                app.current_view,
                View::Faucet | View::Blocks | View::Overview | View::Validators | View::Packages
            ) =>
        {
            app.current_view = View::Diversity;
            return false;
        }
        KeyCode::Char('m') => app.current_view = View::Metrics,
        KeyCode::Tab | KeyCode::Char('l') | KeyCode::Char(']') => {
            app.current_view = cycle_tab(app.current_view, 1);
            return false;
        }
        KeyCode::BackTab | KeyCode::Char('h') | KeyCode::Char('[') => {
            app.current_view = cycle_tab(app.current_view, -1);
            return false;
        }
        KeyCode::Char('t') | KeyCode::Char('T') => {
            let current = IS_LIGHT_THEME.load(Ordering::Relaxed);
            IS_LIGHT_THEME.store(!current, Ordering::Relaxed);
            app.push_toast(
                ToastKind::Info,
                if current { "dark theme" } else { "light theme" },
            );
            return false;
        }
        _ => {}
    }

    match app.current_view {
        View::Blocks | View::Overview => match code {
            KeyCode::Down | KeyCode::Char('j') => {
                let filtered = app.matching_blocks();
                snap_to_filter(&mut app.selected_block, &filtered);
                move_filtered(&mut app.selected_block, &filtered, true);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let filtered = app.matching_blocks();
                snap_to_filter(&mut app.selected_block, &filtered);
                move_filtered(&mut app.selected_block, &filtered, false);
            }
            KeyCode::PageDown => {
                let filtered = app.matching_blocks();
                page_filtered(&mut app.selected_block, &filtered, true);
            }
            KeyCode::PageUp => {
                let filtered = app.matching_blocks();
                page_filtered(&mut app.selected_block, &filtered, false);
            }
            KeyCode::Home | KeyCode::Char('g') => {
                if let Some(first) = app.matching_blocks().first() {
                    app.selected_block = *first;
                }
            }
            KeyCode::End | KeyCode::Char('G') => {
                if let Some(last) = app.matching_blocks().last() {
                    app.selected_block = *last;
                }
            }
            KeyCode::Enter | KeyCode::Char('d') if !app.blocks.is_empty() => {
                app.previous_view = Some(app.current_view);
                app.current_view = View::BlockDetail;
            }
            _ => {}
        },
        View::Preflight => match code {
            KeyCode::Char('x') | KeyCode::Char('X') => export_and_toast(app),
            _ => {}
        },
        View::Validators => match code {
            KeyCode::Down | KeyCode::Char('j') => {
                let filtered = app.matching_validators();
                snap_to_filter(&mut app.selected_validator, &filtered);
                move_filtered(&mut app.selected_validator, &filtered, true);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let filtered = app.matching_validators();
                snap_to_filter(&mut app.selected_validator, &filtered);
                move_filtered(&mut app.selected_validator, &filtered, false);
            }
            KeyCode::PageDown => {
                let filtered = app.matching_validators();
                page_filtered(&mut app.selected_validator, &filtered, true);
            }
            KeyCode::PageUp => {
                let filtered = app.matching_validators();
                page_filtered(&mut app.selected_validator, &filtered, false);
            }
            KeyCode::Enter | KeyCode::Char('d') if !app.validators.is_empty() => {
                app.previous_view = Some(app.current_view);
                app.current_view = View::ValidatorDetail;
            }
            _ => {}
        },
        View::Packages => match code {
            KeyCode::Down | KeyCode::Char('j') => {
                let filtered = app.matching_packages();
                snap_to_filter(&mut app.selected_package, &filtered);
                move_filtered(&mut app.selected_package, &filtered, true);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let filtered = app.matching_packages();
                snap_to_filter(&mut app.selected_package, &filtered);
                move_filtered(&mut app.selected_package, &filtered, false);
            }
            KeyCode::PageDown => {
                let filtered = app.matching_packages();
                page_filtered(&mut app.selected_package, &filtered, true);
            }
            KeyCode::PageUp => {
                let filtered = app.matching_packages();
                page_filtered(&mut app.selected_package, &filtered, false);
            }
            KeyCode::Enter | KeyCode::Char('d') if !app.packages.is_empty() => {
                app.previous_view = Some(app.current_view);
                app.current_view = View::PackageDetail;
            }
            _ => {}
        },
        View::Events => match code {
            KeyCode::Down | KeyCode::Char('j') => {
                if app.selected_event < app.events.len().saturating_sub(1) {
                    app.selected_event += 1;
                }
            }
            KeyCode::Up | KeyCode::Char('k') if app.selected_event > 0 => {
                app.selected_event -= 1;
            }
            _ => {}
        },
        View::Quarantine => match code {
            KeyCode::Down | KeyCode::Char('j') => {
                if app.selected_quarantine < app.quarantine_queue.len().saturating_sub(1) {
                    app.selected_quarantine += 1;
                }
            }
            KeyCode::Up | KeyCode::Char('k') if app.selected_quarantine > 0 => {
                app.selected_quarantine -= 1;
            }
            KeyCode::Home | KeyCode::Char('g') => {
                app.selected_quarantine = 0;
            }
            KeyCode::End | KeyCode::Char('G') => {
                app.selected_quarantine = app.quarantine_queue.len().saturating_sub(1);
            }
            KeyCode::Enter => {
                if let Some(selected) = app.quarantine_queue.get(app.selected_quarantine).cloned() {
                    app.evidence_view = Some(selected);
                    app.previous_view = Some(app.current_view);
                    app.current_view = View::Evidence;
                }
            }
            _ => {}
        },
        View::BlockDetail | View::ValidatorDetail | View::PackageDetail => match code {
            KeyCode::Esc | KeyCode::Char('b') => {
                app.current_view = app.previous_view.unwrap_or(View::Overview);
                app.previous_view = None;
            }
            _ => {}
        },
        View::Faucet => match code {
            KeyCode::Char('e') | KeyCode::Char('E') | KeyCode::Char('i') => {
                app.faucet.editing = true;
            }
            KeyCode::Char('a') | KeyCode::Char('A') => {
                app.faucet.address_input.clear();
                app.faucet.editing = true;
            }
            KeyCode::Char('b') | KeyCode::Char('B') => {
                let addr = app.faucet.address_input.trim().to_string();
                if !crate::faucet_client::is_valid_evm_address(&addr) {
                    app.faucet.status = FaucetStatus::Failed {
                        error: "Enter a valid 0x… address first (press 'e' to edit).".into(),
                        at: Instant::now(),
                    };
                } else {
                    app.faucet.status = FaucetStatus::Working {
                        started_at: Instant::now(),
                        message: "Fetching balance…".into(),
                    };
                    let tx = app.data_tx.clone();
                    let base = app.faucet.base.clone();
                    tokio::spawn(async move {
                        let client = reqwest::Client::new();
                        match crate::faucet_client::get_balance(&client, &base, &addr).await {
                            Ok(bal) => {
                                let _ = tx
                                    .send(DataUpdate::FaucetBalance {
                                        token: bal.balance,
                                        native: bal.native_balance,
                                        token_fmt: bal.balance_formatted,
                                        native_fmt: bal.native_balance_formatted,
                                    })
                                    .await;
                            }
                            Err(e) => {
                                let _ = tx
                                    .send(DataUpdate::FaucetError(format!(
                                        "balance fetch failed: {}",
                                        e
                                    )))
                                    .await;
                            }
                        }
                    });
                }
            }
            KeyCode::Char('d') | KeyCode::Char('D') | KeyCode::Enter => {
                let addr = app.faucet.address_input.trim().to_string();
                if !crate::faucet_client::is_valid_evm_address(&addr) {
                    app.faucet.status = FaucetStatus::Failed {
                        error: "Enter a valid 0x… address first (press 'e' to edit).".into(),
                        at: Instant::now(),
                    };
                } else if matches!(app.faucet.status, FaucetStatus::Working { .. }) {
                    // Already running — ignore
                } else {
                    app.faucet.status = FaucetStatus::Working {
                        started_at: Instant::now(),
                        message: "Requesting PoW challenge…".into(),
                    };
                    let tx = app.data_tx.clone();
                    let base = app.faucet.base.clone();
                    tokio::spawn(async move {
                        run_faucet_drip(tx, base, addr).await;
                    });
                }
            }
            _ => {}
        },
        _ => {}
    }

    false
}

pub(crate) fn handle_mouse(app: &mut App, mouse: crossterm::event::MouseEvent) {
    match mouse.kind {
        MouseEventKind::Down(crossterm::event::MouseButton::Left) => {
            let row = mouse.row;
            if (HEADER_HEIGHT..HEADER_HEIGHT + TAB_HEIGHT).contains(&row) {
                if let Some(view) = tab_at_column(mouse.column, app.last_width.max(1)) {
                    app.current_view = view;
                }
            } else if row >= HEADER_HEIGHT + TAB_HEIGHT {
                let index = row.saturating_sub(HEADER_HEIGHT + TAB_HEIGHT + 1) as usize;
                match app.current_view {
                    View::Blocks | View::Overview => {
                        if index < app.blocks.len() {
                            app.selected_block = index;
                        }
                    }
                    View::Validators => {
                        if index < app.validators.len() {
                            app.selected_validator = index;
                        }
                    }
                    View::Packages => {
                        if index < app.packages.len() {
                            app.selected_package = index;
                        }
                    }
                    View::Events if index < app.events.len() => {
                        app.selected_event = index;
                    }
                    _ => {}
                }
            }
        }
        MouseEventKind::ScrollDown => match app.current_view {
            View::Blocks | View::Overview => {
                if app.selected_block < app.blocks.len().saturating_sub(1) {
                    app.selected_block += 1;
                }
            }
            View::Validators => {
                if app.selected_validator < app.validators.len().saturating_sub(1) {
                    app.selected_validator += 1;
                }
            }
            View::Packages => {
                let filtered = app.matching_packages();
                move_filtered(&mut app.selected_package, &filtered, true);
            }
            View::Events if app.selected_event < app.events.len().saturating_sub(1) => {
                app.selected_event += 1;
            }
            _ => {}
        },
        MouseEventKind::ScrollUp => match app.current_view {
            View::Blocks | View::Overview => {
                if app.selected_block > 0 {
                    app.selected_block -= 1;
                }
            }
            View::Validators => {
                if app.selected_validator > 0 {
                    app.selected_validator -= 1;
                }
            }
            View::Packages => {
                let filtered = app.matching_packages();
                move_filtered(&mut app.selected_package, &filtered, false);
            }
            View::Events if app.selected_event > 0 => {
                app.selected_event -= 1;
            }
            _ => {}
        },
        _ => {}
    }
}
