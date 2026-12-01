// ui_panels (moved verbatim from explorer_tui.rs, WP-5.2).

use super::*;

pub(crate) fn draw_overview(f: &mut Frame, app: &App, area: Rect) {
    let validator_count = app.displayed_validator_count();
    let total_stake = app.displayed_total_stake();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(12), // Stats cards
            Constraint::Min(10),    // Main split
            Constraint::Length(10), // Events feed
        ])
        .split(area);

    // Stats row
    let stats_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(chunks[0]);

    draw_stat_card(
        f,
        "BLOCK HEIGHT",
        &format!("#{}", app.stats.tip_height),
        Theme::primary(),
        stats_chunks[0],
    );
    draw_stat_card(
        f,
        "PACKAGES",
        &format_number(app.stats.package_count),
        Theme::success(),
        stats_chunks[1],
    );
    draw_stat_card(
        f,
        "VALIDATORS",
        &validator_count.to_string(),
        Theme::accent(),
        stats_chunks[2],
    );
    draw_stat_card(
        f,
        "TOTAL STAKE",
        &format!("{} CREG", format_number(total_stake)),
        Theme::warning(),
        stats_chunks[3],
    );

    // Main content split
    let main_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(chunks[1]);

    // Left: Recent blocks
    draw_blocks_list(f, app, main_chunks[0], true);

    // Right: Validator preview + TPS sparkline
    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(main_chunks[1]);

    draw_validators_preview(f, app, right_chunks[0]);
    draw_tps_sparkline(f, app, right_chunks[1]);

    // Bottom: Event feed
    draw_event_feed(f, app, chunks[2]);
}

pub(crate) fn draw_blocks(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    draw_blocks_list(f, app, chunks[0], false);
    draw_block_preview(f, app, chunks[1]);
}

pub(crate) fn draw_blocks_list(f: &mut Frame, app: &App, area: Rect, compact: bool) {
    let query = app.search_query.to_ascii_lowercase();
    let title = if compact {
        " RECENT BLOCKS "
    } else if query.is_empty() {
        " BLOCKS (j/k to navigate, Enter for details) "
    } else {
        " BLOCKS (filtered) "
    };

    let items: Vec<ListItem> = app
        .blocks
        .iter()
        .enumerate()
        .filter(|(_i, block)| {
            if query.is_empty() {
                return true;
            }
            let height_str = block.height.to_string();
            height_str.contains(&query)
                || block.hash.to_ascii_lowercase().contains(&query)
                || block.merkle_root.to_ascii_lowercase().contains(&query)
                || block.proposer.to_ascii_lowercase().contains(&query)
        })
        .map(|(i, block)| {
            let hash_short = if block.hash.chars().count() >= 16 {
                let prefix: String = block.hash.chars().take(16).collect();
                format!("{prefix}..")
            } else if block.hash.is_empty() {
                if block.merkle_root.chars().count() >= 16 {
                    let prefix: String = block.merkle_root.chars().take(16).collect();
                    format!("{prefix}..")
                } else {
                    block.merkle_root.clone()
                }
            } else {
                block.hash.clone()
            };

            let content = if compact {
                format!(
                    "#{:<6} {}  {} txs",
                    block.height, hash_short, block.tx_count
                )
            } else {
                let time_str = format_timestamp(&block.timestamp);
                format!(
                    "#{:<8} {:<20} {:<12} {:>6} txs  {}",
                    block.height,
                    hash_short,
                    block.proposer.chars().take(12).collect::<String>(),
                    block.tx_count,
                    time_str
                )
            };

            let style = if i == app.selected_block {
                Style::default()
                    .fg(Theme::highlight())
                    .add_modifier(Modifier::BOLD)
                    .add_modifier(Modifier::REVERSED)
            } else {
                Style::default().fg(Theme::text())
            };

            ListItem::new(content).style(style)
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(Style::default().fg(Theme::primary())),
    );

    f.render_widget(list, area);
}

pub(crate) fn draw_block_preview(f: &mut Frame, app: &App, area: Rect) {
    let block = match app.selected_block() {
        Some(b) => b,
        None => {
            let empty = Paragraph::new("No block selected").block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" BLOCK DETAILS "),
            );
            f.render_widget(empty, area);
            return;
        }
    };

    let text = vec![
        Line::from(vec![
            Span::styled("Height: ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                format!("#{}", block.height),
                Style::default()
                    .fg(Theme::primary())
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Block Hash:  ", Style::default().fg(Theme::text_dim())),
            Span::raw(&block.hash),
        ]),
        Line::from(vec![
            Span::styled("Merkle Root: ", Style::default().fg(Theme::text_dim())),
            Span::raw(&block.merkle_root),
        ]),
        Line::from(vec![
            Span::styled("Proposer: ", Style::default().fg(Theme::text_dim())),
            Span::raw(&block.proposer),
        ]),
        Line::from(vec![
            Span::styled("Transactions: ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                block.tx_count.to_string(),
                Style::default().fg(Theme::success()),
            ),
        ]),
        Line::from(vec![
            Span::styled("Timestamp: ", Style::default().fg(Theme::text_dim())),
            Span::raw(format_timestamp(&block.timestamp)),
        ]),
    ];

    let paragraph = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" BLOCK PREVIEW ")
            .border_style(Style::default().fg(Theme::primary())),
    );

    f.render_widget(paragraph, area);
}

pub(crate) fn draw_block_detail(f: &mut Frame, app: &App, area: Rect) {
    let block = match app.selected_block() {
        Some(b) => b,
        None => return,
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(10), Constraint::Min(0)])
        .split(area);

    // Block header info
    let header_text = vec![
        Line::from(vec![
            Span::styled("Block #", Style::default().fg(Theme::text_dim())),
            Span::styled(
                block.height.to_string(),
                Style::default()
                    .fg(Theme::primary())
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Block Hash:  ", Style::default().fg(Theme::text_dim())),
            Span::raw(&block.hash),
        ]),
        Line::from(vec![
            Span::styled("Merkle Root: ", Style::default().fg(Theme::text_dim())),
            Span::raw(&block.merkle_root),
        ]),
        Line::from(vec![
            Span::styled("Proposer:    ", Style::default().fg(Theme::text_dim())),
            Span::styled(&block.proposer, Style::default().fg(Theme::accent())),
        ]),
        Line::from(vec![
            Span::styled("Timestamp:   ", Style::default().fg(Theme::text_dim())),
            Span::raw(format_timestamp(&block.timestamp)),
        ]),
        Line::from(vec![
            Span::styled("Transactions:", Style::default().fg(Theme::text_dim())),
            Span::styled(
                block.tx_count.to_string(),
                Style::default().fg(Theme::success()),
            ),
        ]),
    ];

    let header = Paragraph::new(header_text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" BLOCK HEADER ")
            .border_style(Style::default().fg(Theme::primary())),
    );
    f.render_widget(header, chunks[0]);

    // Transactions table
    let rows: Vec<Row> = block
        .transactions
        .iter()
        .map(|tx| {
            Row::new(vec![
                Cell::from(tx.tx_type.clone()).style(Style::default().fg(Theme::primary())),
                Cell::from(tx.package_name.clone().unwrap_or_default()),
                Cell::from(tx.package_version.clone().unwrap_or_default()),
                Cell::from(tx.publisher.clone().unwrap_or_default()),
                Cell::from(tx.status.clone()).style(Style::default().fg(Theme::success())),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Percentage(30),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(12),
        ],
    )
    .header(
        Row::new(vec!["Type", "Package", "Version", "Publisher", "Status"]).style(
            Style::default()
                .fg(Theme::text_dim())
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" TRANSACTIONS ({}) ", block.tx_count))
            .border_style(Style::default().fg(Theme::secondary())),
    );

    f.render_widget(table, chunks[1]);
}

pub(crate) fn draw_validators(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
        .split(area);

    // Validators table
    let query = app.search_query.to_ascii_lowercase();
    let rows: Vec<Row> = app
        .validators
        .iter()
        .enumerate()
        .filter(|(_i, v)| {
            if query.is_empty() {
                return true;
            }
            v.id.to_ascii_lowercase().contains(&query)
                || v.alias.to_ascii_lowercase().contains(&query)
                || v.status.to_ascii_lowercase().contains(&query)
        })
        .map(|(i, v)| {
            let status_color = match v.status.as_str() {
                "online" | "self" => Theme::success(),
                "pending" => Theme::warning(),
                _ => Theme::error(),
            };

            let style = if i == app.selected_validator {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default()
            };

            let rep_bar = render_reputation_bar(v.reputation);

            Row::new(vec![
                Cell::from(if v.alias.is_empty() {
                    v.id.clone()
                } else {
                    format!("{} ({})", v.id, v.alias)
                }),
                Cell::from(format!("{} CREG", format_number(v.stake))),
                Cell::from(rep_bar),
                Cell::from(v.status.clone()).style(Style::default().fg(status_color)),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(30),
            Constraint::Percentage(25),
            Constraint::Percentage(30),
            Constraint::Percentage(15),
        ],
    )
    .header(
        Row::new(vec!["Validator", "Stake", "Reputation", "Status"]).style(
            Style::default()
                .fg(Theme::text_dim())
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" VALIDATORS (j/k to navigate, Enter for details) ")
            .border_style(Style::default().fg(Theme::accent())),
    );

    f.render_widget(table, chunks[0]);

    // Validator stats sidebar
    draw_validator_stats(f, app, chunks[1]);
}

pub(crate) fn draw_validators_preview(f: &mut Frame, app: &App, area: Rect) {
    let rows: Vec<Row> = app
        .validators
        .iter()
        .take(10)
        .map(|v| {
            let status_color = match v.status.as_str() {
                "online" | "self" => Theme::success(),
                _ => Theme::text_dim(),
            };

            Row::new(vec![
                Cell::from(v.id.chars().take(20).collect::<String>()),
                Cell::from(v.stake.to_string()),
                Cell::from(format!("{}", v.reputation)).style(Style::default().fg(status_color)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(60),
            Constraint::Percentage(20),
            Constraint::Percentage(20),
        ],
    )
    .header(
        Row::new(vec!["Validator", "Stake(k)", "Rep"])
            .style(Style::default().fg(Theme::text_dim())),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" TOP VALIDATORS ")
            .border_style(Style::default().fg(Theme::accent())),
    );

    f.render_widget(table, area);
}

pub(crate) fn draw_validator_stats(f: &mut Frame, app: &App, area: Rect) {
    let active_count = app.validators.iter().filter(|v| v.is_active).count();
    let avg_reputation = if !app.validators.is_empty() {
        app.validators
            .iter()
            .map(|v| v.reputation as u64)
            .sum::<u64>()
            / app.validators.len() as u64
    } else {
        0
    };

    let text = vec![
        Line::from(vec![
            Span::styled("Total: ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                app.validators.len().to_string(),
                Style::default().fg(Theme::text()),
            ),
        ]),
        Line::from(vec![
            Span::styled("Active: ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                active_count.to_string(),
                Style::default().fg(Theme::success()),
            ),
        ]),
        Line::from(vec![
            Span::styled("Avg Rep: ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                format!("{}/100", avg_reputation),
                Style::default().fg(Theme::warning()),
            ),
        ]),
    ];

    let stats = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" STATS ")
            .border_style(Style::default().fg(Theme::accent())),
    );

    f.render_widget(stats, area);
}

pub(crate) fn draw_validator_detail(f: &mut Frame, app: &App, area: Rect) {
    let validator = match app.selected_validator() {
        Some(v) => v,
        None => return,
    };

    let status_color = match validator.status.as_str() {
        "online" | "self" => Theme::success(),
        "pending" => Theme::warning(),
        _ => Theme::error(),
    };

    let text = vec![
        Line::from(vec![Span::styled(
            "VALIDATOR DETAILS\n",
            Style::default()
                .fg(Theme::accent())
                .add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from(vec![
            Span::styled("ID:          ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                &validator.id,
                Style::default()
                    .fg(Theme::text())
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Alias:       ", Style::default().fg(Theme::text_dim())),
            Span::raw(&validator.alias),
        ]),
        Line::from(vec![
            Span::styled("Public Key:  ", Style::default().fg(Theme::text_dim())),
            Span::raw(format!(
                "{}..",
                validator.pub_key.chars().take(40).collect::<String>()
            )),
        ]),
        Line::from(vec![
            Span::styled("Stake:       ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                format!("{} CREG", format_number(validator.stake)),
                Style::default().fg(Theme::success()),
            ),
        ]),
        Line::from(vec![
            Span::styled("Reputation:  ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                format!("{}/100", validator.reputation),
                Style::default().fg(Theme::warning()),
            ),
        ]),
        Line::from(vec![
            Span::styled("Status:      ", Style::default().fg(Theme::text_dim())),
            Span::styled(&validator.status, Style::default().fg(status_color)),
        ]),
        Line::from(vec![
            Span::styled("Active:      ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                if validator.is_active { "Yes" } else { "No" },
                Style::default().fg(if validator.is_active {
                    Theme::success()
                } else {
                    Theme::error()
                }),
            ),
        ]),
    ];

    let paragraph = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" VALIDATOR ")
            .border_style(Style::default().fg(Theme::accent())),
    );

    f.render_widget(paragraph, area);
}

pub(crate) fn render_reputation_bar(reputation: u8) -> String {
    let filled = (reputation / 10) as usize;
    let empty = 10 - filled;
    let bar = "█".repeat(filled) + &"░".repeat(empty);
    format!("{} {}%", bar, reputation)
}

pub(crate) fn draw_packages(f: &mut Frame, app: &App, area: Rect) {
    if app.packages.is_empty() {
        let text = Paragraph::new(
            "No packages found. Packages will appear here when published to the registry.",
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" PACKAGES ({} on-chain) ", app.stats.package_count))
                .border_style(Style::default().fg(Theme::primary())),
        )
        .style(Style::default().fg(Theme::text_dim()));
        f.render_widget(text, area);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    let query = app.search_query.to_ascii_lowercase();
    let matching = app.matching_packages();
    let items: Vec<ListItem> = matching
        .iter()
        .map(|&i| {
            let pkg = &app.packages[i];
            let icon = match pkg.status.as_str() {
                "verified" => "✓",
                "pending" => "⏳",
                "rejected" => "✗",
                _ => "?",
            };
            let content = format!(
                "{} {:<30} {:<12} {}",
                icon, pkg.name, pkg.version, pkg.status
            );
            let style = if i == app.selected_package {
                Style::default()
                    .fg(Theme::highlight())
                    .add_modifier(Modifier::BOLD)
                    .add_modifier(Modifier::REVERSED)
            } else {
                let color = match pkg.status.as_str() {
                    "verified" => Theme::success(),
                    "pending" => Theme::warning(),
                    "rejected" => Theme::error(),
                    _ => Theme::text(),
                };
                Style::default().fg(color)
            };
            ListItem::new(content).style(style)
        })
        .collect();

    let pkg_title = if query.is_empty() {
        format!(
            " PACKAGES ({}) — j/k to navigate, Enter for details ",
            app.packages.len()
        )
    } else {
        format!(
            " PACKAGES (filtered: {}/{}) ",
            items.len(),
            app.packages.len()
        )
    };
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(pkg_title)
            .border_style(Style::default().fg(Theme::primary())),
    );
    f.render_widget(list, chunks[0]);

    // Package detail preview
    match app.selected_package() {
        Some(pkg) => {
            let text = vec![
                Line::from(vec![
                    Span::styled("Name:       ", Style::default().fg(Theme::text_dim())),
                    Span::styled(
                        &pkg.name,
                        Style::default()
                            .fg(Theme::primary())
                            .add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Version:    ", Style::default().fg(Theme::text_dim())),
                    Span::raw(&pkg.version),
                ]),
                Line::from(vec![
                    Span::styled("Ecosystem:  ", Style::default().fg(Theme::text_dim())),
                    Span::raw(&pkg.ecosystem),
                ]),
                Line::from(vec![
                    Span::styled("Status:     ", Style::default().fg(Theme::text_dim())),
                    Span::styled(
                        &pkg.status,
                        Style::default().fg(match pkg.status.as_str() {
                            "verified" => Theme::success(),
                            "pending" => Theme::warning(),
                            _ => Theme::error(),
                        }),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Publisher:  ", Style::default().fg(Theme::text_dim())),
                    Span::raw(if pkg.publisher.chars().count() > 16 {
                        format!("{}...", pkg.publisher.chars().take(16).collect::<String>())
                    } else {
                        pkg.publisher.clone()
                    }),
                ]),
                Line::from(vec![
                    Span::styled("Hash:       ", Style::default().fg(Theme::text_dim())),
                    Span::raw(if pkg.content_hash.chars().count() > 20 {
                        format!(
                            "{}...",
                            pkg.content_hash.chars().take(20).collect::<String>()
                        )
                    } else {
                        pkg.content_hash.clone()
                    }),
                ]),
            ];
            let detail = Paragraph::new(text).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" PACKAGE PREVIEW ")
                    .border_style(Style::default().fg(Theme::primary())),
            );
            f.render_widget(detail, chunks[1]);
        }
        None => {
            let empty = Paragraph::new("Select a package to see details")
                .style(Style::default().fg(Theme::text_dim()))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" PACKAGE PREVIEW ")
                        .border_style(Style::default().fg(Theme::primary())),
                );
            f.render_widget(empty, chunks[1]);
        }
    }
}

pub(crate) fn draw_package_detail(f: &mut Frame, app: &App, area: Rect) {
    let pkg = match app.selected_package() {
        Some(p) => p,
        None => return,
    };

    let text = vec![
        Line::from(vec![Span::styled(
            "PACKAGE DETAILS\n",
            Style::default()
                .fg(Theme::primary())
                .add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Name:         ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                &pkg.name,
                Style::default()
                    .fg(Theme::text())
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Version:      ", Style::default().fg(Theme::text_dim())),
            Span::raw(&pkg.version),
        ]),
        Line::from(vec![
            Span::styled("Ecosystem:    ", Style::default().fg(Theme::text_dim())),
            Span::raw(&pkg.ecosystem),
        ]),
        Line::from(vec![
            Span::styled("Status:       ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                &pkg.status,
                Style::default().fg(match pkg.status.as_str() {
                    "verified" => Theme::success(),
                    "pending" => Theme::warning(),
                    _ => Theme::error(),
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Publisher:    ", Style::default().fg(Theme::text_dim())),
            Span::raw(&pkg.publisher),
        ]),
        Line::from(vec![
            Span::styled("Content Hash: ", Style::default().fg(Theme::text_dim())),
            Span::raw(&pkg.content_hash),
        ]),
        Line::from(vec![
            Span::styled("Verified At:  ", Style::default().fg(Theme::text_dim())),
            Span::raw(pkg.verified_at.as_deref().unwrap_or("Not yet")),
        ]),
    ];

    let paragraph = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" PACKAGE ")
            .border_style(Style::default().fg(Theme::primary())),
    );
    f.render_widget(paragraph, area);
}

pub(crate) fn draw_network(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(13), Constraint::Min(0)])
        .split(area);

    // Network stats
    let stats_text = vec![
        Line::from(vec![
            Span::styled("Connected Peers: ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                app.stats.peer_count.to_string(),
                Style::default().fg(Theme::success()),
            ),
        ]),
        Line::from(vec![
            Span::styled("Bridge Status:   ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                &app.stats.bridge_status,
                Style::default().fg(Theme::primary()),
            ),
        ]),
        Line::from(vec![
            Span::styled("L1 Block:        ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                format!("#{}", app.stats.l1_block),
                Style::default().fg(Theme::warning()),
            ),
        ]),
        Line::from(vec![
            Span::styled("Finalized Height: ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                format!(
                    "#{} (lag {})",
                    app.stats
                        .finalized_height
                        .map(|h| h.to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    app.stats
                        .finalization_lag
                        .map(|h| h.to_string())
                        .unwrap_or_else(|| "unknown".into())
                ),
                Style::default().fg(if app.stats.finalization_lag.is_some_and(|lag| lag <= 2) {
                    Theme::success()
                } else {
                    Theme::warning()
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Validator Set:    ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                format!(
                    "{} / {}",
                    app.stats.validator_set_source, app.stats.validator_set_sync_state
                ),
                Style::default().fg(Theme::primary()),
            ),
        ]),
    ];

    let stats = Paragraph::new(stats_text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" NETWORK STATUS ")
            .border_style(Style::default().fg(Theme::secondary())),
    );
    f.render_widget(stats, chunks[0]);

    // Peer list
    let peers: Vec<ListItem> = app
        .peer_ids
        .iter()
        .map(|p| ListItem::new(format!("● {}", p)).style(Style::default().fg(Theme::success())))
        .collect();

    let peer_list = List::new(peers).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" CONNECTED PEERS ")
            .border_style(Style::default().fg(Theme::secondary())),
    );

    f.render_widget(peer_list, chunks[1]);
}

pub(crate) fn draw_mempool(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(0)])
        .split(area);

    // Header with count
    let header_text = if operator_api_key().is_none() {
        " Pending details require operator credentials; count is available in public chain stats"
            .to_string()
    } else {
        format!(
            " {} pending transactions waiting for validator consensus",
            app.mempool.len()
        )
    };
    let header = Paragraph::new(header_text)
        .style(Style::default().fg(Theme::text()))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" MEMPOOL ")
                .border_style(Style::default().fg(Theme::warning())),
        );
    f.render_widget(header, chunks[0]);

    if app.mempool.is_empty() {
        let empty = Paragraph::new("  No pending transactions — mempool is empty")
            .style(Style::default().fg(Theme::text_dim()))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Theme::border())),
            );
        f.render_widget(empty, chunks[1]);
        return;
    }

    // Table of mempool entries
    let header_cells = ["#", "Canonical ID", "Type", "Age"].iter().map(|h| {
        Cell::from(*h).style(
            Style::default()
                .fg(Theme::primary())
                .add_modifier(Modifier::BOLD),
        )
    });
    let table_header = Row::new(header_cells).height(1);

    let rows: Vec<Row> = app
        .mempool
        .iter()
        .enumerate()
        .map(|(i, tx)| {
            let age_secs = tx.timestamp.elapsed().as_secs();
            let age_str = if age_secs < 60 {
                format!("{}s", age_secs)
            } else if age_secs < 3600 {
                format!("{}m {}s", age_secs / 60, age_secs % 60)
            } else {
                format!("{}h {}m", age_secs / 3600, (age_secs % 3600) / 60)
            };

            let style = if i % 2 == 0 {
                Style::default().fg(Theme::text())
            } else {
                Style::default().fg(Theme::text_dim())
            };

            Row::new(vec![
                Cell::from(format!("{}", i + 1)),
                Cell::from(tx.id.clone()),
                Cell::from(tx.tx_type.clone()),
                Cell::from(age_str),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Min(30),
            Constraint::Length(16),
            Constraint::Length(10),
        ],
    )
    .header(table_header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Pending Transactions ")
            .border_style(Style::default().fg(Theme::border())),
    );

    f.render_widget(table, chunks[1]);
}

pub(crate) fn draw_events(f: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .events
        .iter()
        .enumerate()
        .map(|(i, (time, event_type, msg))| {
            let elapsed = time.elapsed().as_secs();
            let time_str = if elapsed < 60 {
                format!("{}s ago", elapsed)
            } else if elapsed < 3600 {
                format!("{}m ago", elapsed / 60)
            } else {
                format!("{}h ago", elapsed / 3600)
            };

            let color = match event_type.as_str() {
                "Block" => Theme::success(),
                "Package" => Theme::primary(),
                "Validator" => Theme::accent(),
                "Slash" => Theme::error(),
                _ => Theme::text_dim(),
            };

            let style = if i == app.selected_event {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default().fg(color)
            };

            let content = format!("[{:>8}] {:<12} {}", time_str, event_type, msg);
            ListItem::new(content).style(style)
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" EVENT LOG ({}) ", app.events.len()))
            .border_style(Style::default().fg(Theme::success())),
    );

    f.render_widget(list, area);
}

pub(crate) fn draw_operator(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Length(6), // Identity block
            Constraint::Length(8),
            Constraint::Min(6),
        ])
        .split(area);

    let active_validators = app
        .validators
        .iter()
        .filter(|v| v.is_active || common::validator_status_is_active(&v.status))
        .count();

    let summary = Paragraph::new(vec![
        Line::from("Mode: validator console".to_string()),
        Line::from(format!(
            "Validators online: {}/{}",
            active_validators,
            app.validators.len()
        )),
        Line::from(format!("Connected peers: {}", app.peer_ids.len())),
        Line::from(format!("Bridge status: {}", app.stats.bridge_status)),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Operator Summary "),
    )
    .style(Style::default().fg(Theme::text()))
    .wrap(Wrap { trim: true });
    f.render_widget(summary, chunks[0]);

    // Identity block
    let mut identity_lines = Vec::new();
    if let Some(id) = &app.runtime_identity {
        identity_lines.push(Line::from(vec![
            Span::styled("Node ID:   ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                &id.node_id,
                Style::default()
                    .fg(Theme::primary())
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        identity_lines.push(Line::from(vec![
            Span::styled("Ed25519:   ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                id.validator_pubkey.as_deref().unwrap_or("not configured"),
                Style::default().fg(Theme::accent()),
            ),
        ]));
        identity_lines.push(Line::from(vec![
            Span::styled("Action:    ", Style::default().fg(Theme::text_dim())),
            Span::raw("Copy these values to the Web Explorer to register your identity."),
        ]));
    } else {
        identity_lines.push(Line::from(Span::styled(
            "Fetching local node identity...",
            Style::default().fg(Theme::text_dim()),
        )));
    }

    let identity = Paragraph::new(identity_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Detected Validator Identity ")
                .border_style(Style::default().fg(Theme::primary())),
        )
        .style(Style::default().fg(Theme::text()));
    f.render_widget(identity, chunks[1]);

    let commands = Paragraph::new(vec![
        Line::from("Browser explorer:  http://localhost:3007"),
        Line::from("Node health:        creg testnet status --node-url http://localhost:8080"),
        Line::from("Join R7:            press : and select Join R7 as a validator"),
        Line::from("CLI onboarding:     creg validator onboard"),
        Line::from("Diagnostics:        press p for preflight, x to export a redacted report"),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Operator Commands "),
    )
    .style(Style::default().fg(Theme::text()))
    .wrap(Wrap { trim: true });
    f.render_widget(commands, chunks[2]);

    let zone_lines: Vec<Line> = format_operator_zone_lines(app.operator_doctor.as_ref())
        .into_iter()
        .map(Line::from)
        .collect();
    let zones = Paragraph::new(zone_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Four-Zone Operator Link (ECA-04 / §4.3) "),
        )
        .style(Style::default().fg(Theme::text()))
        .wrap(Wrap { trim: true });
    f.render_widget(zones, chunks[3]);
}

pub(crate) fn format_operator_zone_lines(
    report: Option<&crate::validator_ops::ValidatorDoctorReportV1>,
) -> Vec<String> {
    let Some(doc) = report else {
        let default_key = crate::ai_ops::default_operator_key_file();
        return vec![
            "Zone IPC capabilities not loaded (read-only operator bundle not detected)."
                .to_string(),
            format!("Expected bundle: {}", default_key.display()),
            "Run `creg validator doctor --zones --json` on the validator host to inspect zones."
                .to_string(),
        ];
    };
    let mut lines = Vec::with_capacity(doc.zones.len() + 2);
    lines.push(format!(
        "Operator link: {} (bundle: {})",
        if doc.ok { "PASS" } else { "DEGRADED" },
        doc.operator_key_file.as_deref().unwrap_or("<default>")
    ));
    for z in &doc.zones {
        let state = if z.reachable && z.healthy {
            "healthy"
        } else if z.reachable {
            "unhealthy"
        } else {
            "unreachable"
        };
        let ep = if z.endpoint.is_empty() {
            "<unset>"
        } else {
            z.endpoint.as_str()
        };
        let err_note = z
            .error
            .as_deref()
            .map(|e| format!(" — {}", common::sanitize_for_terminal(e, 72)))
            .unwrap_or_default();
        lines.push(format!(
            "  {:<12} [{}] {} ({}){}",
            z.zone.as_str(),
            state,
            common::sanitize_for_terminal(z.status.as_deref().unwrap_or("-"), 24),
            common::sanitize_for_terminal(ep, 40),
            err_note
        ));
    }
    lines
}

pub(crate) fn draw_faucet(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // title
            Constraint::Length(5), // network / health
            Constraint::Length(3), // address input
            Constraint::Length(4), // balance
            Constraint::Min(5),    // status / help
        ])
        .split(area);

    // Title
    let title = Paragraph::new(Line::from(vec![
        Span::styled(
            "⛲ Testnet Faucet",
            Style::default()
                .fg(Theme::accent())
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("   "),
        Span::styled(
            format!("[{}]", app.faucet.health),
            Style::default().fg(if app.faucet.health == "online" {
                Theme::success()
            } else {
                Theme::warning()
            }),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Theme::border())),
    )
    .alignment(Alignment::Center);
    f.render_widget(title, chunks[0]);

    // Network
    let mut net_lines: Vec<Line> = Vec::new();
    net_lines.push(Line::from(vec![
        Span::styled("Endpoint:  ", Style::default().fg(Theme::text_dim())),
        Span::styled(
            app.faucet.base.clone(),
            Style::default().fg(Theme::highlight()),
        ),
    ]));
    if let Some(net) = &app.faucet.network {
        net_lines.push(Line::from(vec![
            Span::styled("Chain:     ", Style::default().fg(Theme::text_dim())),
            Span::styled(
                format!("{} (id {})", net.chain_name, net.chain_id),
                Style::default().fg(Theme::text()),
            ),
        ]));
        net_lines.push(Line::from(vec![
            Span::styled("RPC:       ", Style::default().fg(Theme::text_dim())),
            Span::styled(net.rpc_url.clone(), Style::default().fg(Theme::text())),
        ]));
    }
    if let Some(reserve) = &app.faucet.faucet_token_reserve {
        net_lines.push(Line::from(vec![
            Span::styled("Reserve:   ", Style::default().fg(Theme::text_dim())),
            Span::styled(format_wei(reserve), Style::default().fg(Theme::primary())),
            Span::styled(" tCREG", Style::default().fg(Theme::text_dim())),
        ]));
    }
    let net_widget = Paragraph::new(net_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Network ")
            .border_style(Style::default().fg(Theme::border())),
    );
    f.render_widget(net_widget, chunks[1]);

    // Address input
    let input_style = if app.faucet.editing {
        Style::default()
            .fg(Theme::highlight())
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Theme::text())
    };
    let display = if app.faucet.address_input.is_empty() {
        if app.faucet.editing {
            "▊".to_string()
        } else {
            "(press 'e' to edit)".to_string()
        }
    } else if app.faucet.editing {
        format!("{}▊", app.faucet.address_input)
    } else {
        app.faucet.address_input.clone()
    };
    let input_title = if app.faucet.editing {
        " Recipient address (INSERT — Esc to stop) "
    } else {
        " Recipient address "
    };
    let input_border = if app.faucet.editing {
        Theme::highlight()
    } else {
        Theme::border()
    };
    let input_widget = Paragraph::new(Line::from(Span::styled(display, input_style))).block(
        Block::default()
            .borders(Borders::ALL)
            .title(input_title)
            .border_style(Style::default().fg(input_border)),
    );
    f.render_widget(input_widget, chunks[2]);

    // Balance. Prefer the faucet's pre-formatted decimal strings so the TUI
    // matches the web explorer (e.g. "1000.00" instead of "1000000000000000000000").
    // Fall back to format_wei() on the raw value only if the formatted field is
    // missing from the response.
    let token_display = app
        .faucet
        .last_balance_fmt
        .clone()
        .or_else(|| app.faucet.last_balance.as_deref().map(format_wei));
    let native_display = app
        .faucet
        .last_native_balance_fmt
        .clone()
        .or_else(|| app.faucet.last_native_balance.as_deref().map(format_wei));
    let mut bal_lines: Vec<Line> = Vec::new();
    match (&token_display, &native_display) {
        (Some(t), Some(n)) => {
            bal_lines.push(Line::from(vec![
                Span::styled("tCREG:  ", Style::default().fg(Theme::text_dim())),
                Span::styled(t.clone(), Style::default().fg(Theme::success())),
            ]));
            bal_lines.push(Line::from(vec![
                Span::styled("ETH:    ", Style::default().fg(Theme::text_dim())),
                Span::styled(n.clone(), Style::default().fg(Theme::secondary())),
            ]));
        }
        _ => {
            bal_lines.push(Line::from(Span::styled(
                "Press 'b' to fetch balance for the entered address.",
                Style::default().fg(Theme::text_dim()),
            )));
        }
    }
    let bal_widget = Paragraph::new(bal_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Balance ")
            .border_style(Style::default().fg(Theme::border())),
    );
    f.render_widget(bal_widget, chunks[3]);

    // Status
    let (status_text, status_color) = match &app.faucet.status {
        FaucetStatus::Idle => (
            "Idle. Enter a recipient address and press [d] to drip.".to_string(),
            Theme::text_dim(),
        ),
        FaucetStatus::Working {
            started_at,
            message,
        } => (
            format!(
                "⏳ {} ({}s elapsed)",
                message,
                started_at.elapsed().as_secs()
            ),
            Theme::warning(),
        ),
        FaucetStatus::Success {
            tx_hash,
            amount,
            at,
        } => (
            format!(
                "✓ Drip succeeded ({}s ago)\n  amount: {}\n  tx:     {}",
                at.elapsed().as_secs(),
                amount,
                tx_hash
            ),
            Theme::success(),
        ),
        FaucetStatus::Failed { error, at } => (
            format!("✗ Failed ({}s ago): {}", at.elapsed().as_secs(), error),
            Theme::error(),
        ),
    };
    let status_widget = Paragraph::new(status_text)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Status ")
                .border_style(Style::default().fg(status_color)),
        )
        .style(Style::default().fg(status_color));
    f.render_widget(status_widget, chunks[4]);
}

pub(crate) fn draw_bridge(f: &mut Frame, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" L1 BRIDGE ANCHORS ")
        .border_style(Style::default().fg(Theme::primary()));
    let text = vec![
        Line::from(format!("Bridge Status: {}", app.stats.bridge_status)),
        Line::from(format!("Latest L1 Block: {}", app.stats.l1_block)),
        Line::from(format!(
            "Anchor count in memory: {}",
            app.bridge_anchors.len()
        )),
    ];
    let paragraph = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(Theme::text()));
    f.render_widget(paragraph, area);
}

pub(crate) fn draw_metrics(f: &mut Frame, app: &App, area: Rect) {
    let heights: Vec<u64> = app
        .metrics_history
        .iter()
        .filter_map(|sample| sample["height"].as_u64())
        .collect();
    let height_max = heights.iter().max().copied().unwrap_or(1).max(1);
    let tx_data: Vec<u64> = app.tps_history.iter().copied().collect();
    let tx_max = tx_data.iter().max().copied().unwrap_or(1).max(1);
    let height_sparkline = Sparkline::default()
        .block(rounded_block(" retained chain height ", true))
        .data(&heights)
        .max(height_max)
        .style(Style::default().fg(Theme::success()));
    let tx_sparkline = Sparkline::default()
        .block(rounded_block(
            " tx in recently fetched blocks (live only) ",
            true,
        ))
        .data(&tx_data)
        .max(tx_max)
        .style(Style::default().fg(Theme::text_dim()));
    let summary = Paragraph::new(vec![
        Line::from(format!(
            "Tip {}  ·  packages {}  ·  validators {}  ·  retained samples {}",
            app.stats.tip_height,
            app.stats.package_count,
            app.stats.validator_count,
            app.metrics_history.len()
        )),
        Line::from(Span::styled(
            format!("Prometheus history: {}", app.metrics_history_status),
            Style::default().fg(Theme::text_dim()),
        )),
    ])
    .block(rounded_block(" chain metrics ", false));
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(5),
            Constraint::Length(4),
        ])
        .split(area);
    f.render_widget(summary, chunks[0]);
    f.render_widget(height_sparkline, chunks[1]);
    f.render_widget(tx_sparkline, chunks[2]);
}

pub(crate) fn draw_quarantine(f: &mut Frame, app: &App, area: Rect) {
    let now_unix = chrono::Utc::now().timestamp();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(6)])
        .split(area);

    let header = Paragraph::new(vec![
        Line::from(format!(
            "Active Class C holds: {}  ·  rule: fails closed to REVOKED after 72h expiry (override: none / ECO-INV-02)",
            app.quarantine_queue.len()
        )),
        Line::from(Span::styled(
            "Use j/k to select a quarantined version and press Enter to open its Evidence panel.",
            Style::default().fg(Theme::text_dim()),
        )),
    ])
    .block(rounded_block(" quarantine queue (/v1/public/v4/quarantine) ", true))
    .style(Style::default().fg(Theme::text()));
    f.render_widget(header, chunks[0]);

    if app.quarantine_queue.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from("No versions are currently held in Class C quarantine."),
            Line::from(Span::styled(
                "When an analysis committee fails quorum diversity or issues quarantine_review, holds appear here earliest-deadline first.",
                Style::default().fg(Theme::text_dim()),
            )),
        ])
        .block(rounded_block(" held versions ", false))
        .style(Style::default().fg(Theme::text_dim()))
        .alignment(Alignment::Center);
        f.render_widget(empty, chunks[1]);
        return;
    }

    let rows: Vec<Row> = app
        .quarantine_queue
        .iter()
        .enumerate()
        .map(|(idx, view)| {
            let selected = idx == app.selected_quarantine;
            let (deadline, reason_code, committee_note) = match &view.status {
                registry_view::PackageStatusViewV1::Quarantined {
                    expires_at_unix,
                    reason_code,
                    committee,
                    ..
                } => {
                    let rem = expires_at_unix.saturating_sub(now_unix);
                    let dl = crate::evidence_panel::format_relative_duration(rem);
                    let c_str = committee
                        .as_ref()
                        .or(view.committee.as_ref())
                        .map(|c| {
                            format!(
                                "{}q/{}a/{}r",
                                c.quarantine_reviews, c.approvals, c.rejections
                            )
                        })
                        .unwrap_or_else(|| "-".to_string());
                    (
                        dl,
                        crate::evidence_panel::category_label(*reason_code).to_string(),
                        c_str,
                    )
                }
                _ => ("-".to_string(), "other".to_string(), "-".to_string()),
            };
            let style = if selected {
                Style::default()
                    .fg(Theme::primary())
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Theme::text())
            };
            Row::new(vec![
                Cell::from(if selected { ">" } else { " " }),
                Cell::from(common::sanitize_for_terminal(view.canonical.as_ref(), 42)),
                Cell::from(reason_code),
                Cell::from(deadline),
                Cell::from(committee_note),
                Cell::from(crate::evidence_panel::quorum_label_str(view.quorum)),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(2),
            Constraint::Min(26),
            Constraint::Length(24),
            Constraint::Length(14),
            Constraint::Length(12),
            Constraint::Length(18),
        ],
    )
    .header(
        Row::new([
            "",
            "Canonical",
            "Category",
            "Expires",
            "Committee",
            "Quorum",
        ])
        .style(
            Style::default()
                .fg(Theme::accent())
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(rounded_block(
        " held versions (earliest deadline first) ",
        false,
    ));
    f.render_widget(table, chunks[1]);
}

pub(crate) fn draw_evidence(f: &mut Frame, app: &App, area: Rect) {
    let now_unix = chrono::Utc::now().timestamp();
    let lines: Vec<Line> = match &app.evidence_view {
        Some(view) => crate::evidence_panel::render_evidence_panel_from_view(
            view,
            &app.evidence_witnesses,
            None,
            &[],
            &[],
            now_unix,
        )
        .into_iter()
        .map(Line::from)
        .collect(),
        None => vec![
            Line::from("No v4 evidence panel loaded yet."),
            Line::from(""),
            Line::from("Select a quarantined item in the Quar tab (`u`) and press Enter,"),
            Line::from(
                "or highlight a package in the Packages tab (`4`) and press `r` to refresh.",
            ),
        ],
    };

    let title = app
        .evidence_view
        .as_ref()
        .map(|v| {
            format!(
                " Evidence Panel: {} ",
                common::sanitize_for_terminal(v.canonical.as_ref(), 48)
            )
        })
        .unwrap_or_else(|| " Evidence Panel (Class A / B / C) ".to_string());

    let panel = Paragraph::new(lines)
        .block(rounded_block(&title, true))
        .style(Style::default().fg(Theme::text()))
        .wrap(Wrap { trim: false });
    f.render_widget(panel, area);
}

pub(crate) fn draw_diversity(f: &mut Frame, app: &App, area: Rect) {
    let summary = aggregate_committee_diversity(
        &app.quarantine_queue,
        app.evidence_view.as_ref(),
        app.operator_doctor.as_ref(),
    );
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(6)])
        .split(area);

    let total_signers = summary
        .hybrid_signers
        .saturating_add(summary.classical_signers);
    let mut overview_lines = vec![
        Line::from(format!(
            "Observed committee snapshots: {}  ·  distinct model families seen: {}",
            summary.packages_observed,
            summary.model_families.len()
        )),
        Line::from(format!(
            "Votes: {} approve · {} quarantine_review · {} reject · {} abstain",
            summary.total_approvals,
            summary.total_quarantine_reviews,
            summary.total_rejections,
            summary.total_abstentions
        )),
        Line::from(format!(
            "Signer schemes: {} hybrid / {} classical (total {} votes)",
            summary.hybrid_signers, summary.classical_signers, total_signers
        )),
    ];
    if let Some(runner_fams) = summary.agent_runner_families {
        overview_lines.push(Line::from(format!(
            "Local Zone 4 agent-runner distinct model families: {runner_fams}"
        )));
    }
    if let Some(ref warn) = summary.diversity_warning {
        overview_lines.push(Line::from(Span::styled(
            format!("Advisory: {}", common::sanitize_for_terminal(warn, 120)),
            Style::default().fg(Theme::warning()),
        )));
    }

    let summary_widget = Paragraph::new(overview_lines)
        .block(rounded_block(
            " committee diversity & hybrid signer posture ",
            true,
        ))
        .style(Style::default().fg(Theme::text()))
        .wrap(Wrap { trim: true });
    f.render_widget(summary_widget, chunks[0]);

    let fam_lines: Vec<Line> = if summary.model_families.is_empty() {
        vec![Line::from(Span::styled(
            "No semantic-vote model families recorded in currently sampled v4 records.",
            Style::default().fg(Theme::text_dim()),
        ))]
    } else {
        summary
            .model_families
            .iter()
            .map(|(fam, count)| Line::from(format!("  {:<28} ×{}", fam, count)))
            .collect()
    };
    let fam_widget = Paragraph::new(fam_lines)
        .block(rounded_block(" model family vote breakdown ", false))
        .style(Style::default().fg(Theme::text()))
        .wrap(Wrap { trim: false });
    f.render_widget(fam_widget, chunks[1]);
}
