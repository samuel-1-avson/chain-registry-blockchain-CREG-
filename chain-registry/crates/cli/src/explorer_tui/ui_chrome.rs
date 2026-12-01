// ui_chrome (moved verbatim from explorer_tui.rs, WP-5.2).

use super::*;

pub(crate) fn rounded_block(title: impl Into<String>, focused: bool) -> Block<'static> {
    Block::default()
        .title(title.into())
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if focused {
            Theme::primary()
        } else {
            Theme::border()
        }))
}

pub(crate) fn draw_ui(f: &mut Frame, app: &App) {
    let main_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(HEADER_HEIGHT),
            Constraint::Length(TAB_HEIGHT),
            Constraint::Min(0),
            Constraint::Length(FOOTER_HEIGHT),
        ])
        .split(f.size());

    draw_header(f, app, main_chunks[0]);
    draw_tabs(f, app, main_chunks[1]);
    draw_main_content(f, app, main_chunks[2]);
    draw_footer(f, app, main_chunks[3]);

    if app.is_searching {
        draw_search_popup(f, app);
    }
    if app.palette.open {
        draw_palette(f, app);
    }
    if let Some(toast) = &app.toast {
        draw_toast(f, toast);
    }

    if !app.node_connected || app.last_api_error.is_some() {
        draw_disconnect_banner(f, app);
    }
}

pub(crate) fn draw_consensus(f: &mut Frame, app: &App, area: Rect) {
    let block = Block::default()
        .title(" ⚙  PBFT Consensus Round ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Theme::primary()));

    let inner = block.inner(area);
    f.render_widget(block, area);

    match &app.consensus_state {
        None => {
            let msg = Paragraph::new("Fetching consensus state…")
                .style(Style::default().fg(Theme::text_dim()))
                .alignment(Alignment::Center);
            f.render_widget(msg, inner);
        }
        Some(cs) => {
            // Phase colour
            let phase_color = match cs.phase.as_str() {
                "PRE-PREPARE" => Color::Cyan,
                "PREPARE" => Color::Yellow,
                "COMMIT" => Color::Green,
                "FINALIZED" => Color::LightGreen,
                _ => Color::Gray,
            };

            // Quorum gauge for PREPARE votes
            let prepare_pct = if cs.quorum > 0 {
                (cs.prepare_votes as f64 / cs.quorum as f64 * 100.0).min(100.0) as u16
            } else {
                0
            };
            let commit_pct = if cs.quorum > 0 {
                (cs.commit_votes as f64 / cs.quorum as f64 * 100.0).min(100.0) as u16
            } else {
                0
            };

            let age_secs = cs.fetched_at.elapsed().as_secs();

            // Pre-compute display strings so we don't reference temporaries.
            let round_str = format!("#{}", cs.round);
            let val_str = format!("{}", cs.total_validators);
            let quorum_str = format!("{}", cs.quorum);
            let prepare_str = format!("{}/{} ({}%)", cs.prepare_votes, cs.quorum, prepare_pct);
            let commit_str = format!("{}/{} ({}%)", cs.commit_votes, cs.quorum, commit_pct);
            let age_str = format!("{}s ago", age_secs);

            let rows = vec![
                Row::new(vec!["Round", round_str.as_str()])
                    .style(Style::default().fg(Theme::text())),
                Row::new(vec!["Phase", cs.phase.as_str()]).style(
                    Style::default()
                        .fg(phase_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Row::new(vec!["Proposer", cs.proposer.as_str()])
                    .style(Style::default().fg(Theme::accent())),
                Row::new(vec!["Validators", val_str.as_str()])
                    .style(Style::default().fg(Theme::text())),
                Row::new(vec!["Quorum (2f+1)", quorum_str.as_str()])
                    .style(Style::default().fg(Theme::text())),
                Row::new(vec!["PREPARE votes", prepare_str.as_str()]).style(Style::default().fg(
                    if prepare_pct >= 100 {
                        Color::Green
                    } else {
                        Color::Yellow
                    },
                )),
                Row::new(vec!["COMMIT votes", commit_str.as_str()]).style(Style::default().fg(
                    if commit_pct >= 100 {
                        Color::Green
                    } else {
                        Color::Yellow
                    },
                )),
                Row::new(vec!["Snapshot age", age_str.as_str()])
                    .style(Style::default().fg(Theme::text_dim())),
            ];

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(rows.len() as u16 + 2),
                    Constraint::Length(3),
                    Constraint::Length(3),
                    Constraint::Min(0),
                ])
                .split(inner);

            let table = Table::new(
                rows,
                [Constraint::Percentage(35), Constraint::Percentage(65)],
            )
            .block(Block::default().borders(Borders::NONE))
            .header(
                Row::new(vec!["Field", "Value"]).style(
                    Style::default()
                        .fg(Theme::text_dim())
                        .add_modifier(Modifier::BOLD),
                ),
            );
            f.render_widget(table, chunks[0]);

            // PREPARE progress bar
            let prepare_gauge = Gauge::default()
                .block(
                    Block::default()
                        .title(" PREPARE votes ")
                        .borders(Borders::ALL),
                )
                .gauge_style(Style::default().fg(Color::Yellow))
                .percent(prepare_pct);
            f.render_widget(prepare_gauge, chunks[1]);

            // COMMIT progress bar
            let commit_gauge = Gauge::default()
                .block(
                    Block::default()
                        .title(" COMMIT votes ")
                        .borders(Borders::ALL),
                )
                .gauge_style(Style::default().fg(Color::Green))
                .percent(commit_pct);
            f.render_widget(commit_gauge, chunks[2]);
        }
    }
}

pub(crate) fn draw_disconnect_banner(f: &mut Frame, app: &App) {
    let area = f.size();
    // Center a 3-row × 50-col banner at the top of the screen.
    let width: u16 = 54.min(area.width);
    let x = area.x + area.width.saturating_sub(width) / 2;
    let banner_area = Rect {
        x,
        y: area.y,
        width,
        height: 3,
    };

    let rest_ready = rest_api_ready(app);
    let msg = if rest_ready && !app.node_connected && app.reconnect_in > 0 {
        " ⚠ EVENT STREAM RETRYING — REST API ONLINE ".to_string()
    } else if app.reconnect_in > 0 {
        format!(
            " ⚠  NODE DISCONNECTED — reconnecting in {}s ",
            app.reconnect_in
        )
    } else if app.node_connected && !rest_ready {
        " ⚠  NODE REST API OFFLINE — retrying ".to_string()
    } else if rest_ready && !app.node_connected {
        " ⚠ EVENT STREAM CONNECTING — REST API ONLINE ".to_string()
    } else {
        " ⚠  NODE DISCONNECTED — reconnecting… ".to_string()
    };

    f.render_widget(Clear, banner_area);
    let banner = Paragraph::new(msg)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(if rest_ready {
                    Color::Yellow
                } else {
                    Color::Red
                })),
        )
        .style(
            Style::default()
                .fg(Color::White)
                .bg(if rest_ready {
                    Color::Yellow
                } else {
                    Color::Red
                })
                .add_modifier(Modifier::BOLD),
        )
        .alignment(Alignment::Center);
    f.render_widget(banner, banner_area);
}

pub(crate) fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);

    let pulse = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"][(app.tick_count / 4) as usize % 8];
    let rest_ready = rest_api_ready(app);
    let live = if rest_ready { pulse } else { "○" };
    let filter = if app.search_query.is_empty() {
        String::new()
    } else {
        format!("  ·  filter “{}”", app.search_query)
    };
    let title = format!(
        " CREG  {live}  {}   height {:>6}   pkgs {:>5}   peers {:>3}{filter} ",
        app.stats.chain_id,
        app.stats.tip_height,
        format_number(app.stats.package_count),
        app.stats.peer_count
    );

    let header = Paragraph::new(title).block(rounded_block("", true)).style(
        Style::default()
            .fg(Theme::primary())
            .add_modifier(Modifier::BOLD),
    );
    f.render_widget(header, chunks[0]);

    let validator_count = app.displayed_validator_count();
    let total_stake = app.displayed_total_stake();
    let rest = if rest_ready {
        "REST ok"
    } else if app.last_api_error.is_some() {
        "REST down"
    } else {
        "REST wait"
    };
    let sse = if app.node_connected {
        "SSE live"
    } else {
        "SSE off"
    };
    let mode = if app.read_only {
        "read-only"
    } else {
        "read-write"
    };
    let auth_badge = match &app.authenticated_wallet {
        Some(w) => {
            if w.len() > 10 {
                format!("{}…{}", &w[..6], &w[w.len() - 4..])
            } else {
                w.clone()
            }
        }
        None => "guest".to_string(),
    };
    let status_text = format!(
        " id: {auth_badge}  ·  {validator_count} vals  ·  {rest}  ·  {sse}  ·  stake {}  ·  {mode} ",
        format_number(total_stake)
    );
    let status_color = if rest_ready {
        Theme::success()
    } else {
        Theme::warning()
    };
    let status = Paragraph::new(status_text)
        .block(rounded_block("", false).border_style(Style::default().fg(status_color)))
        .style(Style::default().fg(Theme::text()))
        .alignment(Alignment::Right);
    f.render_widget(status, chunks[1]);
}

pub(crate) fn draw_tabs(f: &mut Frame, app: &App, area: Rect) {
    let tabs = console_tabs();
    let cell = (area.width / tabs.len().max(1) as u16).max(1);
    let mut spans: Vec<Span> = Vec::new();
    for (i, (view, label, hint)) in tabs.iter().enumerate() {
        let active = app.current_view == *view
            || (is_detail_view(app.current_view)
                && matches!(
                    (*view, app.current_view),
                    (View::Blocks, View::BlockDetail)
                        | (View::Validators, View::ValidatorDetail)
                        | (View::Packages, View::PackageDetail)
                ));
        let text = if cell >= 12 {
            format!(" {hint}:{label} ")
        } else {
            format!(" {hint} ")
        };
        let style = if active {
            Style::default()
                .fg(Theme::tab_active_fg())
                .bg(Theme::primary())
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Theme::text_dim())
        };
        spans.push(Span::styled(text, style));
        if i + 1 < tabs.len() {
            spans.push(Span::styled("│", Style::default().fg(Theme::border())));
        }
    }
    let tabs_line = Paragraph::new(Line::from(spans))
        .block(rounded_block(" views  ·  click or 1-0 / Tab ", false))
        .alignment(Alignment::Left);
    f.render_widget(tabs_line, area);
}

pub(crate) fn draw_main_content(f: &mut Frame, app: &App, area: Rect) {
    match app.current_view {
        View::Overview => draw_overview(f, app, area),
        View::Preflight => draw_preflight(f, app, area),
        View::Blocks => draw_blocks(f, app, area),
        View::BlockDetail => draw_block_detail(f, app, area),
        View::Validators => draw_validators(f, app, area),
        View::ValidatorDetail => draw_validator_detail(f, app, area),
        View::Packages => draw_packages(f, app, area),
        View::PackageDetail => draw_package_detail(f, app, area),
        View::Network => draw_network(f, app, area),
        View::Mempool => draw_mempool(f, app, area),
        View::Events => draw_events(f, app, area),
        View::Operator => draw_operator(f, app, area),
        View::Consensus => draw_consensus(f, app, area),
        View::Faucet => draw_faucet(f, app, area),
        View::Bridge => draw_bridge(f, app, area),
        View::Quarantine => draw_quarantine(f, app, area),
        View::Evidence => draw_evidence(f, app, area),
        View::Diversity => draw_diversity(f, app, area),
        View::Metrics => draw_metrics(f, app, area),
        View::Help => draw_help(f, app, area),
    }
}

pub(crate) fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let text = match app.current_view {
        View::Overview => {
            " j/k list  ·  Enter detail  ·  Tab views  ·  / filter  ·  : palette  ·  y copy  ·  ? help  ·  q quit "
        }
        View::Preflight => " x export  ·  : palette  ·  ? help  ·  q quit ",
        View::Blocks => " j/k blocks  ·  Enter detail  ·  y copy hash  ·  / filter  ·  ? help  ·  q quit ",
        View::Validators => " j/k  ·  Enter detail  ·  y copy key  ·  / filter  ·  ? help ",
        View::Packages => " j/k  ·  Enter detail  ·  y copy digest  ·  / filter  ·  ? help ",
        View::Events => " j/k scroll  ·  / filter  ·  : palette  ·  ? help ",
        View::Operator => " read-only operator zones  ·  u quar  ·  e evid  ·  D div  ·  x export  ·  ? help ",
        View::Quarantine => " j/k hold  ·  Enter inspect evidence  ·  e evid  ·  D div  ·  Tab views  ·  ? help ",
        View::Evidence => " u quarantine queue  ·  D committee diversity  ·  Tab views  ·  ? help ",
        View::Diversity => " committee model-family & hybrid signer mix  ·  u quar  ·  e evid  ·  ? help ",
        View::Consensus => " r refresh  ·  9 PBFT  ·  : palette  ·  ? help ",
        View::Faucet => " e edit  ·  d drip  ·  b balance  ·  a clear  ·  Esc stop editing  ·  q quit ",
        View::BlockDetail | View::ValidatorDetail | View::PackageDetail => {
            " Esc/b back  ·  y copy  ·  ? help  ·  q back (twice to quit) "
        }
        View::Help => " Esc or ? to close  ·  : command palette ",
        _ => " Tab next view  ·  : palette  ·  / filter  ·  y copy  ·  r refresh  ·  ? help  ·  q quit ",
    };

    let footer = Paragraph::new(text)
        .block(rounded_block("", false))
        .style(Style::default().fg(Theme::text_dim()))
        .alignment(Alignment::Center);
    f.render_widget(footer, area);
}

pub(crate) fn draw_preflight(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(area);

    let identity_line = app
        .runtime_identity
        .as_ref()
        .map(|identity| {
            format!(
                "chain={}  network={}  node={}  mode={}",
                identity.chain_id,
                identity.network,
                identity.node_id,
                if identity.is_validator {
                    "validator"
                } else {
                    "observer"
                }
            )
        })
        .unwrap_or_else(|| {
            format!(
                "chain={}  network=unknown  node=unknown  mode=unknown",
                app.stats.chain_id
            )
        });
    let status_line = format!(
        "{}  |  SSE: {}  |  REST: {}  |  updated {}s ago",
        identity_line,
        if app.node_connected {
            "connected"
        } else {
            "offline"
        },
        if app.last_api_success_at.is_some() {
            "healthy"
        } else {
            "waiting"
        },
        app.preflight.updated_at.elapsed().as_secs()
    );
    let summary = Paragraph::new(status_line)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" STARTUP PREFLIGHT ")
                .border_style(Style::default().fg(Theme::primary())),
        )
        .style(Style::default().fg(Theme::text()))
        .wrap(Wrap { trim: true });
    f.render_widget(summary, chunks[0]);

    let rows: Vec<Row> = app
        .preflight
        .checks
        .iter()
        .map(|check| {
            Row::new(vec![
                Cell::from(check.status.label()).style(
                    Style::default()
                        .fg(check.status.color())
                        .add_modifier(Modifier::BOLD),
                ),
                Cell::from(check.name.clone()),
                Cell::from(check.detail.clone()),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Length(24),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec!["Status", "Check", "Detail"]).style(
            Style::default()
                .fg(Theme::primary())
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Validator readiness checks ")
            .border_style(Style::default().fg(Theme::secondary())),
    );
    f.render_widget(table, chunks[1]);

    let message = app
        .diagnostics_message
        .as_deref()
        .unwrap_or("Read-only monitoring. Press x to export a redacted report; private keys are never collected.");
    let footer = Paragraph::new(message)
        .block(Block::default().borders(Borders::ALL))
        .style(Style::default().fg(Theme::text_dim()))
        .alignment(Alignment::Center);
    f.render_widget(footer, chunks[2]);
}

pub(crate) fn draw_stat_card(f: &mut Frame, label: &str, value: &str, color: Color, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(color));

    let inner = block.inner(area);
    f.render_widget(block, area);

    let text = vec![
        Line::from(Span::styled(label, Style::default().fg(Theme::text_dim()))),
        Line::from(""),
        Line::from(Span::styled(
            value,
            Style::default()
                .fg(color)
                .add_modifier(Modifier::BOLD)
                .add_modifier(Modifier::UNDERLINED),
        )),
    ];

    let paragraph = Paragraph::new(text).alignment(Alignment::Center);
    f.render_widget(paragraph, inner);
}

pub(crate) fn draw_tps_sparkline(f: &mut Frame, app: &App, area: Rect) {
    let data: Vec<u64> = app.tps_history.iter().copied().collect();
    let max = data.iter().max().copied().unwrap_or(1).max(1);

    let sparkline = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" TRANSACTIONS PER BLOCK ")
                .border_style(Style::default().fg(Theme::secondary())),
        )
        .data(&data)
        .max(max)
        .style(Style::default().fg(Theme::success()));

    f.render_widget(sparkline, area);
}

pub(crate) fn draw_event_feed(f: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .events
        .iter()
        .take(8)
        .map(|(time, event_type, msg)| {
            let elapsed = time.elapsed().as_secs();
            let time_str = if elapsed < 60 {
                format!("{}s", elapsed)
            } else if elapsed < 3600 {
                format!("{}m", elapsed / 60)
            } else {
                format!("{}h", elapsed / 3600)
            };

            let color = match event_type.as_str() {
                "Block" => Theme::success(),
                "Package" => Theme::primary(),
                "Validator" => Theme::accent(),
                "Slash" => Theme::error(),
                _ => Theme::text_dim(),
            };

            let content = format!("[{:>3}] {:<10} {}", time_str, event_type, msg);
            ListItem::new(content).style(Style::default().fg(color))
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" LIVE EVENTS ")
            .border_style(Style::default().fg(Theme::success())),
    );

    f.render_widget(list, area);
}

pub(crate) fn draw_help(f: &mut Frame, _app: &App, area: Rect) {
    let lines = vec![
        Line::from(Span::styled(
            "CREG console",
            Style::default()
                .fg(Theme::primary())
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled("Move", Style::default().fg(Theme::accent()).add_modifier(Modifier::BOLD))),
        Line::from("  j/k or arrows     list   ·   Tab / h/l   next/prev view   ·   Enter/d   detail"),
        Line::from("  Esc/b             back   ·   PgUp/PgDn   page   ·   g / G   top / bottom"),
        Line::from(""),
        Line::from(Span::styled("Actions", Style::default().fg(Theme::accent()).add_modifier(Modifier::BOLD))),
        Line::from("  : or Ctrl+P/K     command palette     ·   /   filter lists     ·   y   copy selection"),
        Line::from("  r                 refresh now         ·   x   export diagnostics ·   t   theme"),
        Line::from("  q                 back, or quit after confirm"),
        Line::from(""),
        Line::from(Span::styled("Views", Style::default().fg(Theme::accent()).add_modifier(Modifier::BOLD))),
        Line::from("  1 Overview  2 Blocks  3 Validators  4 Packages  5 Network  6 Mempool  7 Events"),
        Line::from("  8 Operator  9 PBFT  0 Faucet  p Preflight  m Metrics   ·   click the tab bar"),
        Line::from(""),
        Line::from("Read-only: this console never collects private keys. Unsigned /head is not install-eligible."),
        Line::from("Press Esc or ? to close."),
    ];
    let help = Paragraph::new(lines)
        .block(rounded_block(" help ", true))
        .style(Style::default().fg(Theme::text()))
        .wrap(Wrap { trim: false });
    f.render_widget(help, area);
}

pub(crate) fn draw_search_popup(f: &mut Frame, app: &App) {
    let area = centered_rect(64, 18, f.size());
    let cursor = if app.tick_count % 12 < 6 { "▌" } else { " " };
    let text = vec![
        Line::from(Span::styled(
            "Filter lists (name, hash, id, status)",
            Style::default().fg(Theme::text_dim()),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!("  {}{}", app.search_query, cursor),
            Style::default()
                .fg(Theme::primary())
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Enter apply  ·  Esc clear",
            Style::default().fg(Theme::text_dim()),
        )),
    ];
    f.render_widget(Clear, area);
    f.render_widget(
        Paragraph::new(text).block(rounded_block(" search ", true)),
        area,
    );
}

pub(crate) fn draw_palette(f: &mut Frame, app: &App) {
    let area = centered_rect(70, 55, f.size());
    let filtered = filtered_palette_indices(&app.palette.query);
    let commands = palette_commands();
    let mut lines = vec![Line::from(Span::styled(
        format!("> {}_", app.palette.query),
        Style::default()
            .fg(Theme::primary())
            .add_modifier(Modifier::BOLD),
    ))];
    for (visible_idx, cmd_idx) in filtered.iter().enumerate().take(12) {
        let cmd = &commands[*cmd_idx];
        let active = visible_idx == app.palette.selected;
        let marker = if active { "▸" } else { " " };
        let style = if active {
            Style::default()
                .fg(Theme::tab_active_fg())
                .bg(Theme::primary())
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Theme::text())
        };
        lines.push(Line::from(Span::styled(
            format!(" {marker} {:<28} {:>4}", cmd.label, cmd.hint),
            style,
        )));
    }
    if filtered.is_empty() {
        lines.push(Line::from(Span::styled(
            "  no matching commands",
            Style::default().fg(Theme::text_dim()),
        )));
    }
    f.render_widget(Clear, area);
    f.render_widget(
        Paragraph::new(lines).block(rounded_block(
            " command palette  ·  Enter run  ·  Esc close ",
            true,
        )),
        area,
    );
}

pub(crate) fn draw_toast(f: &mut Frame, toast: &Toast) {
    let area = f.size();
    let width = 56.min(area.width.saturating_sub(2)).max(20);
    let toast_area = Rect {
        x: area.x + area.width.saturating_sub(width + 1),
        y: area.y + HEADER_HEIGHT + TAB_HEIGHT,
        width,
        height: 3,
    };
    let color = match toast.kind {
        ToastKind::Info => Theme::secondary(),
        ToastKind::Success => Theme::success(),
        ToastKind::Warn => Theme::warning(),
        ToastKind::Error => Theme::error(),
    };
    f.render_widget(Clear, toast_area);
    f.render_widget(
        Paragraph::new(format!(" {} ", toast.message))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(color)),
            )
            .style(Style::default().fg(color).add_modifier(Modifier::BOLD)),
        toast_area,
    );
}

pub(crate) fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
