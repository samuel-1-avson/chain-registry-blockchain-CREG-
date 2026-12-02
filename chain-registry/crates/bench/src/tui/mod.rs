//! Live terminal dashboard for a benchmark run.
//!
//! The harness stays authoritative: this module only consumes [`BenchEvent`]s
//! that were emitted after each metric or check was already recorded, and draws
//! them. It never touches a timing path, so a run watched here produces the
//! same JSON as a headless run.
//!
//! Layout:
//!
//! ```text
//!  CREG benchmark · quick · 8f9c3a1          elapsed 02:41   3/8 suites
//!  [=========================================-----------------------------]
//!  suites            | metrics
//!  ------------------|------------------------------------------------------
//!  checks            | PASS / FAIL lines
//!  q quit · space pause · ↑↓ scroll
//! ```

use crate::events::BenchEvent;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::tty::IsTty;
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Gauge, List, ListItem, Paragraph, Row, Table};
use ratatui::{Frame, Terminal};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

/// What the dashboard needs to know before the first event arrives.
pub struct Header {
    pub profile: String,
    pub label: Option<String>,
    pub commit: String,
    pub suites: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SuiteState {
    Pending,
    Running,
    Done,
}

struct SuiteRow {
    name: String,
    state: SuiteState,
    elapsed_ms: Option<f64>,
}

struct MetricRow {
    key: String,
    value: String,
    cv: f64,
    rate: String,
}

struct CheckRow {
    key: String,
    passed: bool,
}

struct App {
    header: Header,
    suites: Vec<SuiteRow>,
    metrics: Vec<MetricRow>,
    checks: Vec<CheckRow>,
    notes: Vec<String>,
    started: Instant,
    /// Rows scrolled back from the newest metric.
    scroll_back: usize,
    paused: bool,
    finished: Option<String>,
    failure: Option<String>,
}

impl App {
    fn new(header: Header) -> Self {
        let suites = header
            .suites
            .iter()
            .map(|name| SuiteRow {
                name: name.clone(),
                state: SuiteState::Pending,
                elapsed_ms: None,
            })
            .collect();
        Self {
            header,
            suites,
            metrics: Vec::new(),
            checks: Vec::new(),
            notes: Vec::new(),
            started: Instant::now(),
            scroll_back: 0,
            paused: false,
            finished: None,
            failure: None,
        }
    }

    fn apply(&mut self, event: BenchEvent) {
        match event {
            BenchEvent::RunStarted { .. } => {}
            BenchEvent::SuiteStarted { name, .. } => {
                if let Some(row) = self.suites.iter_mut().find(|row| row.name == name) {
                    row.state = SuiteState::Running;
                } else {
                    self.suites.push(SuiteRow {
                        name,
                        state: SuiteState::Running,
                        elapsed_ms: None,
                    });
                }
            }
            BenchEvent::Metric {
                suite,
                name,
                unit,
                value,
                per_sec,
                cv_pct,
                ..
            } => {
                self.metrics.push(MetricRow {
                    key: format!("{suite}.{name}"),
                    value: human_value(&unit, value),
                    cv: cv_pct,
                    rate: human_rate(per_sec),
                });
                if !self.paused {
                    self.scroll_back = 0;
                }
            }
            BenchEvent::Note { message } => {
                self.notes.push(message);
                if self.notes.len() > 200 {
                    self.notes.remove(0);
                }
            }
            BenchEvent::Check {
                suite,
                name,
                passed,
                ..
            } => self.checks.push(CheckRow {
                key: format!("{suite}.{name}"),
                passed,
            }),
            BenchEvent::SuiteFinished {
                name, elapsed_ms, ..
            } => {
                if let Some(row) = self.suites.iter_mut().find(|row| row.name == name) {
                    row.state = SuiteState::Done;
                    row.elapsed_ms = Some(elapsed_ms);
                }
            }
            BenchEvent::RunFinished {
                metrics,
                checks,
                failed,
                duration_ms,
                path,
            } => {
                // The full path does not fit on one line; the file name is what
                // a reader needs to find it next to `latest.json`.
                let name = std::path::Path::new(&path)
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or(path);
                self.finished = Some(format!(
                    "{metrics} metrics · {checks} checks ({failed} failed) · {:.1}s · {name}",
                    duration_ms as f64 / 1000.0
                ));
            }
            BenchEvent::Failed { message } => self.failure = Some(message),
        }
    }

    fn done_suites(&self) -> usize {
        self.suites
            .iter()
            .filter(|row| row.state == SuiteState::Done)
            .count()
    }

    fn running_suite(&self) -> Option<&str> {
        self.suites
            .iter()
            .find(|row| row.state == SuiteState::Running)
            .map(|row| row.name.as_str())
    }
}

/// Draw until the user quits. Returns once the terminal is restored.
pub fn run(receiver: Receiver<BenchEvent>, header: Header) -> anyhow::Result<()> {
    if !std::io::stdout().is_tty() {
        anyhow::bail!(
            "the dashboard needs an interactive terminal; stdout is not a TTY. \
             Use `creg-bench run` for line output."
        );
    }

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    // Restores the terminal on drop, including the error and panic paths.
    let guard = TerminalGuard;

    let backend = CrosstermBackend::new(std::io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.hide_cursor()?;

    let mut app = App::new(header);
    let mut last_draw = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);

    loop {
        let mut dirty = false;
        while let Ok(event) = receiver.try_recv() {
            app.apply(event);
            dirty = true;
        }

        // Ten frames a second is plenty for a benchmark and keeps the UI thread
        // from competing with the measurement thread.
        if dirty || last_draw.elapsed() >= Duration::from_millis(100) {
            terminal.draw(|frame| ui(frame, &app))?;
            last_draw = Instant::now();
        }

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => break,
                        KeyCode::Char(' ') => app.paused = !app.paused,
                        KeyCode::Up => app.scroll_back = app.scroll_back.saturating_add(1),
                        KeyCode::Down => app.scroll_back = app.scroll_back.saturating_sub(1),
                        _ => {}
                    }
                }
            }
        }
    }

    drop(terminal);
    drop(guard);
    Ok(())
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(std::io::stdout(), LeaveAlternateScreen);
        let _ = execute!(std::io::stdout(), crossterm::cursor::Show);
    }
}

/// Consume events until the run finishes (or the timeout) and render the final
/// state as plain text.
///
/// This is how the dashboard is verified without a terminal: no ANSI, no TTY,
/// exact layout. Also usable for docs and CI snapshots.
pub fn snapshot(
    receiver: Receiver<BenchEvent>,
    header: Header,
    timeout: Duration,
) -> anyhow::Result<String> {
    let mut app = App::new(header);
    let deadline = Instant::now() + timeout;

    loop {
        match receiver.recv_timeout(Duration::from_millis(200)) {
            Ok(event) => {
                let done = matches!(
                    event,
                    BenchEvent::RunFinished { .. } | BenchEvent::Failed { .. }
                );
                app.apply(event);
                if done {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    Ok(render_text(&app, 120, 40))
}

/// Draw the whole screen into a text buffer.
fn render_text(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test backend");
    terminal.draw(|frame| ui(frame, app)).expect("draw frame");

    let buffer = terminal.backend().buffer();
    let mut text = String::with_capacity((width as usize + 1) * height as usize);
    for y in 0..height {
        for x in 0..width {
            text.push_str(buffer.get(x, y).symbol());
        }
        text.push('\n');
    }
    text
}

fn ui(frame: &mut Frame, app: &App) {
    let area = frame.size();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(8),
            Constraint::Length(11),
            Constraint::Length(1),
        ])
        .split(area);

    header(frame, app, chunks[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(38), Constraint::Min(30)])
        .split(chunks[1]);
    suites_pane(frame, app, body[0]);
    metrics_pane(frame, app, body[1]);
    checks_pane(frame, app, chunks[2]);
    footer(frame, app, chunks[3]);
}

fn header(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::default().borders(Borders::ALL).title(Span::styled(
        " CREG benchmark ",
        Style::default().add_modifier(Modifier::BOLD),
    ));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(inner);

    let elapsed = app.started.elapsed().as_secs();
    let elapsed = format!("{:02}:{:02}", elapsed / 60, elapsed % 60);
    let running = app.running_suite().unwrap_or("-");
    let label = app
        .header
        .label
        .as_deref()
        .map(|label| format!(" · {label}"))
        .unwrap_or_default();
    let status = if let Some(failure) = &app.failure {
        Span::styled(
            format!("· FAILED: {failure}"),
            Style::default().fg(Color::Red),
        )
    } else if app.finished.is_some() {
        Span::styled("· complete", Style::default().fg(Color::Green))
    } else {
        Span::styled(
            format!("· running {running}"),
            Style::default().fg(Color::Yellow),
        )
    };

    let line = Line::from(vec![
        Span::styled(
            format!("{} · {}", app.header.profile, app.header.commit),
            Style::default().fg(Color::DarkGray),
        ),
        Span::raw(label),
        Span::styled(
            format!("   elapsed {elapsed}   "),
            Style::default().fg(Color::DarkGray),
        ),
        status,
    ]);
    frame.render_widget(Paragraph::new(line), rows[0]);

    let total = app.suites.len().max(1);
    let ratio = app.done_suites() as f64 / total as f64;
    let gauge = Gauge::default()
        .gauge_style(Style::default().fg(Color::Cyan))
        .ratio(ratio.clamp(0.0, 1.0))
        .label(format!("{}/{} suites", app.done_suites(), app.suites.len()));
    frame.render_widget(gauge, rows[1]);
}

fn suites_pane(frame: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .suites
        .iter()
        .map(|row| {
            let (mark, color) = match row.state {
                SuiteState::Pending => ("○", Color::DarkGray),
                SuiteState::Running => ("▶", Color::Yellow),
                SuiteState::Done => ("✓", Color::Green),
            };
            let elapsed = row
                .elapsed_ms
                .map(|ms| format!("{:>7.1}s", ms / 1000.0))
                .unwrap_or_else(|| "       -".to_string());
            let name_style = if row.state == SuiteState::Pending {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!("{mark} "), Style::default().fg(color)),
                Span::styled(format!("{:<10}", row.name), name_style),
                Span::styled(elapsed, Style::default().fg(Color::DarkGray)),
            ]))
        })
        .collect();

    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" suites · {} ", app.suites.len()));
    frame.render_widget(List::new(items).block(block), area);
}

fn metrics_pane(frame: &mut Frame, app: &App, area: Rect) {
    let visible = area.height.saturating_sub(3) as usize;
    let end = app.metrics.len().saturating_sub(app.scroll_back);
    let start = end.saturating_sub(visible);
    let rows: Vec<Row> = app.metrics[start..end]
        .iter()
        .map(|metric| {
            let cv_style = if metric.cv > 20.0 {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Row::new(vec![
                Cell::from(metric.key.clone()),
                Cell::from(metric.value.clone()).style(Style::default().fg(Color::Cyan)),
                Cell::from(format!("{:.1}%", metric.cv)).style(cv_style),
                Cell::from(metric.rate.clone()).style(Style::default().fg(Color::DarkGray)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Min(24),
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Length(11),
        ],
    )
    .column_spacing(1)
    .header(
        Row::new(vec!["metric", "value", "cv", "rate"]).style(
            Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " metrics · {}{} ",
        app.metrics.len(),
        if app.paused { " · paused" } else { "" }
    )));
    frame.render_widget(table, area);
}

fn checks_pane(frame: &mut Frame, app: &App, area: Rect) {
    let failed = app.checks.iter().filter(|check| !check.passed).count();
    let block = Block::default().borders(Borders::ALL).title(format!(
        " checks · {} pass · {} fail ",
        app.checks.len() - failed,
        failed
    ));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines: Vec<Line> = app
        .notes
        .iter()
        .rev()
        .take(2)
        .rev()
        .map(|note| {
            Line::from(Span::styled(
                note.clone(),
                Style::default().fg(Color::DarkGray),
            ))
        })
        .collect();

    for check in app
        .checks
        .iter()
        .rev()
        .take(inner.height.saturating_sub(3) as usize)
        .rev()
    {
        let (mark, color) = if check.passed {
            ("PASS", Color::Green)
        } else {
            ("FAIL", Color::Red)
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{mark} "), Style::default().fg(color)),
            Span::raw(check.key.clone()),
        ]));
    }

    if let Some(failure) = &app.failure {
        lines.push(Line::from(Span::styled(
            format!("run failed: {failure}"),
            Style::default().fg(Color::Red),
        )));
    } else if let Some(summary) = &app.finished {
        lines.push(Line::from(Span::styled(
            format!("complete · {summary}"),
            Style::default().fg(Color::Green),
        )));
    }

    let skip = lines.len().saturating_sub(inner.height as usize);
    let visible: Vec<Line> = lines.into_iter().skip(skip).collect();
    frame.render_widget(Paragraph::new(visible), inner);
}

fn footer(frame: &mut Frame, app: &App, area: Rect) {
    let hint = if app.finished.is_some() {
        " q quit "
    } else {
        " q quit · space pause · ↑↓ scroll "
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            hint,
            Style::default().fg(Color::DarkGray),
        ))),
        area,
    );
}

fn human_value(unit: &str, value: f64) -> String {
    match unit {
        "MiB/s" => format!("{value:.1} MiB/s"),
        "ns/op" => {
            if value >= 1e9 {
                format!("{:.2} s", value / 1e9)
            } else if value >= 1e6 {
                format!("{:.2} ms", value / 1e6)
            } else if value >= 1e3 {
                format!("{:.2} µs", value / 1e3)
            } else {
                format!("{value:.1} ns")
            }
        }
        other => format!("{value:.2} {other}"),
    }
}

fn human_rate(per_sec: Option<f64>) -> String {
    match per_sec {
        Some(rate) if rate >= 1e6 => format!("{:.2} M/s", rate / 1e6),
        Some(rate) if rate >= 1e3 => format!("{:.1} k/s", rate / 1e3),
        Some(rate) => format!("{rate:.0}/s"),
        None => "-".to_string(),
    }
}
