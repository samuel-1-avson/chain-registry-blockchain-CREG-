//! Live terminal dashboard for a benchmark run, and a viewer for recorded ones.
//!
//! The harness stays authoritative: this module only consumes [`BenchEvent`]s
//! that were emitted after each metric or check was already recorded, and draws
//! them. It never touches a timing path, so a run watched here produces the
//! same JSON as a headless run.
//!
//! Two modes share one layout:
//!
//! - **live**: `creg-bench tui` runs the suites and paints them as they land.
//! - **replay**: `creg-bench tui --replay run.json [--baseline base.json]`
//!   loads a recorded run and, with a baseline, the comparison verdicts.
//!
//! ```text
//!  CREG benchmark · quick · 8f9c3a1          elapsed 02:41   3/8 suites
//!  [=========================================-----------------------------]
//!  suites            | metrics
//!  ------------------|------------------------------------------------------
//!  checks / compare  | PASS lines, or baseline vs current with verdicts
//!  q quit · space pause · tab switch · ↑↓ scroll
//! ```

use crate::events::BenchEvent;
use crate::report;
use crate::Verdict;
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
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Sparkline, Table,
};
use ratatui::{Frame, Terminal};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

/// What the dashboard needs to know before the first event arrives.
pub struct Header {
    pub profile: String,
    pub label: Option<String>,
    pub commit: String,
    pub suites: Vec<String>,
    /// Set in replay mode: replaces "profile · commit" with the run identity.
    pub title: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SuiteState {
    Pending,
    Running,
    Done,
}

/// Which pane occupies the bottom region.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BottomView {
    Checks,
    Compare,
    Trend,
}

struct SuiteRow {
    name: String,
    state: SuiteState,
    elapsed_ms: Option<f64>,
    metrics: usize,
}

struct MetricRow {
    key: String,
    value: String,
    cv: f64,
    rate: String,
    detail: MetricDetail,
    /// Pretty-printed annotations, when the suite attached any.
    meta: Option<String>,
}

/// Everything the detail overlay shows for one metric.
#[derive(Clone)]
struct MetricDetail {
    unit: String,
    mean: f64,
    median: f64,
    p95: f64,
    min: f64,
    max: f64,
    stddev: f64,
    n: usize,
    per_sec: Option<f64>,
}

struct CheckRow {
    key: String,
    passed: bool,
}

/// One row of the baseline comparison, already formatted for display.
struct CompareView {
    key: String,
    baseline: String,
    current: String,
    change: String,
    verdict: Verdict,
}

struct App {
    header: Header,
    suites: Vec<SuiteRow>,
    metrics: Vec<MetricRow>,
    checks: Vec<CheckRow>,
    compare: Vec<CompareView>,
    /// Other recorded runs, oldest first, for the trend pane.
    history: Vec<crate::RunResult>,
    notes: Vec<String>,
    started: Instant,
    /// In replay the run's own duration replaces the wall clock.
    fixed_elapsed: Option<Duration>,
    /// Rows scrolled back from the newest metric.
    scroll_back: usize,
    scroll_compare: usize,
    /// Highlighted metric row.
    selected: usize,
    /// Whether the detail overlay for the selected metric is open.
    show_detail: bool,
    bottom: BottomView,
    paused: bool,
    /// Case-insensitive substring filter over metric keys; empty means all.
    filter: String,
    /// Whether `/` is capturing keystrokes into `filter`.
    filter_editing: bool,
    /// Filter text to restore when editing is cancelled with Esc.
    filter_before: String,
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
                metrics: 0,
            })
            .collect();
        Self {
            header,
            suites,
            metrics: Vec::new(),
            checks: Vec::new(),
            compare: Vec::new(),
            history: Vec::new(),
            notes: Vec::new(),
            started: Instant::now(),
            fixed_elapsed: None,
            scroll_back: 0,
            scroll_compare: 0,
            selected: 0,
            show_detail: false,
            bottom: BottomView::Checks,
            paused: false,
            filter: String::new(),
            filter_editing: false,
            filter_before: String::new(),
            finished: None,
            failure: None,
        }
    }

    /// Build the dashboard from a recorded run, optionally compared against a
    /// baseline. Nothing is measured here: the JSON is the source of truth.
    fn replay(
        run: &crate::RunResult,
        baseline: Option<&crate::RunResult>,
        history: Vec<crate::RunResult>,
        threshold_pct: f64,
    ) -> Self {
        let mut app = Self::new(Header {
            profile: run.run.profile.clone(),
            label: run.run.label.clone(),
            commit: run
                .run
                .git
                .commit
                .as_deref()
                .map(|commit| commit[..commit.len().min(7)].to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            suites: Vec::new(),
            title: Some(format!(
                "{} · {} · {}",
                run.run.id, run.run.profile, run.run.started_at
            )),
        });
        app.fixed_elapsed = Some(Duration::from_millis(run.run.duration_ms));
        app.finished = Some(format!(
            "{} metrics · {} checks ({} failed)",
            run.metrics.len(),
            run.checks.len(),
            run.checks.iter().filter(|check| !check.passed).count()
        ));

        for metric in &run.metrics {
            match app.suites.iter_mut().find(|row| row.name == metric.suite) {
                Some(row) => {
                    row.metrics += 1;
                    row.state = SuiteState::Done;
                }
                None => app.suites.push(SuiteRow {
                    name: metric.suite.clone(),
                    state: SuiteState::Done,
                    elapsed_ms: None,
                    metrics: 1,
                }),
            }

            app.metrics.push(MetricRow {
                key: format!("{}.{}", metric.suite, metric.name),
                value: human_value(&metric.unit, metric.value),
                cv: metric.stats.cv_pct,
                rate: human_rate(metric.ops_per_sec),
                detail: MetricDetail {
                    unit: metric.unit.clone(),
                    mean: metric.stats.mean,
                    median: metric.stats.median,
                    p95: metric.stats.p95,
                    min: metric.stats.min,
                    max: metric.stats.max,
                    stddev: metric.stats.stddev,
                    n: metric.stats.n,
                    per_sec: metric.ops_per_sec,
                },
                meta: if metric.meta.is_null() {
                    None
                } else {
                    serde_json::to_string_pretty(&metric.meta).ok()
                },
            });
        }

        for check in &run.checks {
            app.checks.push(CheckRow {
                key: format!("{}.{}", check.suite, check.name),
                passed: check.passed,
            });
        }

        if let Some(baseline) = baseline {
            app.compare = report::compare(baseline, run, threshold_pct)
                .into_iter()
                .map(|row| CompareView {
                    key: row.key,
                    baseline: report::format_value(&row.unit, row.baseline),
                    current: report::format_value(&row.unit, row.current),
                    change: if row.ratio.is_finite() {
                        format!("{:+.1}%", (row.ratio - 1.0) * 100.0)
                    } else {
                        "-".to_string()
                    },
                    verdict: row.verdict,
                })
                .collect();
            app.bottom = BottomView::Compare;
        }

        app.selected = app.metrics.len().saturating_sub(1);
        app.history = history;
        app
    }

    fn toggle_bottom(&mut self) {
        let has_compare = !self.compare.is_empty();
        let has_trend = !self.history.is_empty();
        self.bottom = match self.bottom {
            BottomView::Checks if has_compare => BottomView::Compare,
            BottomView::Checks if has_trend => BottomView::Trend,
            BottomView::Checks => BottomView::Checks,
            BottomView::Compare if has_trend => BottomView::Trend,
            BottomView::Compare => BottomView::Checks,
            BottomView::Trend => BottomView::Checks,
        };
    }

    /// Indices into `metrics` that match the current filter, in run order.
    fn visible_metrics(&self) -> Vec<usize> {
        if self.filter.is_empty() {
            return (0..self.metrics.len()).collect();
        }
        let needle = self.filter.to_ascii_lowercase();
        self.metrics
            .iter()
            .enumerate()
            .filter(|(_, row)| row.key.to_ascii_lowercase().contains(&needle))
            .map(|(index, _)| index)
            .collect()
    }

    /// Move the metric cursor through the filtered view; doing so stops
    /// auto-follow. Selection stays a metric index so detail and trend keep
    /// pointing at the same row.
    fn move_selection(&mut self, delta: isize) {
        let visible = self.visible_metrics();
        if visible.is_empty() {
            return;
        }
        let position = visible
            .iter()
            .position(|&index| index == self.selected)
            .unwrap_or(0);
        let next = (position as isize + delta).clamp(0, visible.len() as isize - 1) as usize;
        self.selected = visible[next];
        self.paused = true;
    }

    /// Jump to the first visible metric of the n-th suite (1-9 keys).
    fn jump_to_suite(&mut self, index: usize) {
        let Some(name) = self.suites.get(index).map(|row| row.name.clone()) else {
            return;
        };
        let prefix = format!("{name}.");
        if let Some(&metric) = self
            .visible_metrics()
            .iter()
            .find(|&&index| self.metrics[index].key.starts_with(&prefix))
        {
            self.selected = metric;
            self.paused = true;
        }
    }

    fn filter_push(&mut self, character: char) {
        self.filter.push(character);
        self.clamp_selection_to_visible();
    }

    fn filter_pop(&mut self) {
        self.filter.pop();
        self.clamp_selection_to_visible();
    }

    fn clamp_selection_to_visible(&mut self) {
        let visible = self.visible_metrics();
        if !visible.contains(&self.selected) {
            if let Some(&first) = visible.first() {
                self.selected = first;
            }
        }
    }

    fn toggle_detail(&mut self) {
        if !self.metrics.is_empty() {
            self.show_detail = !self.show_detail;
        }
    }

    /// Select a metric by key, e.g. for a snapshot of its detail or trend.
    fn select_metric(&mut self, key: &str) {
        if let Some(index) = self.metrics.iter().position(|row| row.key == key) {
            self.selected = index;
        }
    }

    /// Force a pane for snapshots, so every layout can be rendered without a
    /// terminal and without synthesising key presses.
    fn set_view(&mut self, view: &str) {
        match view {
            "checks" => {
                self.bottom = BottomView::Checks;
                self.show_detail = false;
            }
            "compare" => {
                self.bottom = BottomView::Compare;
                self.show_detail = false;
            }
            "trend" => {
                self.bottom = BottomView::Trend;
                self.show_detail = false;
            }
            "detail" => self.show_detail = true,
            _ => {}
        }
    }

    fn scroll_up(&mut self) {
        match self.bottom {
            BottomView::Checks => self.scroll_back = self.scroll_back.saturating_add(1),
            // Compare rows scroll from the top, so "up" means a smaller offset.
            BottomView::Compare => self.scroll_compare = self.scroll_compare.saturating_sub(1),
            BottomView::Trend => {}
        }
    }

    fn scroll_down(&mut self) {
        match self.bottom {
            BottomView::Checks => self.scroll_back = self.scroll_back.saturating_sub(1),
            BottomView::Compare => self.scroll_compare = self.scroll_compare.saturating_add(1),
            BottomView::Trend => {}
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
                        metrics: 0,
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
                n,
                median,
                p95,
                min,
                max,
                stddev,
            } => {
                if let Some(row) = self.suites.iter_mut().find(|row| row.name == suite) {
                    row.metrics += 1;
                }
                self.metrics.push(MetricRow {
                    key: format!("{suite}.{name}"),
                    value: human_value(&unit, value),
                    cv: cv_pct,
                    rate: human_rate(per_sec),
                    detail: MetricDetail {
                        unit: unit.clone(),
                        mean: value,
                        median,
                        p95,
                        min,
                        max,
                        stddev,
                        n,
                        per_sec,
                    },
                    meta: None,
                });
                if !self.paused {
                    self.selected = self.metrics.len() - 1;
                }
            }
            BenchEvent::MetricMeta { suite, name, meta } => {
                let key = format!("{suite}.{name}");
                if let Some(row) = self.metrics.iter_mut().rev().find(|row| row.key == key) {
                    row.meta = Some(meta);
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
                // A one-glance verdict for the run: a failed check is always a
                // D regardless of throughput, and regressions against the
                // baseline downgrade an otherwise clean run.
                let improved = self
                    .compare
                    .iter()
                    .filter(|row| row.verdict == Verdict::Improved)
                    .count();
                let regressed = self
                    .compare
                    .iter()
                    .filter(|row| row.verdict == Verdict::Regressed)
                    .count();
                let grade = if failed > 0 {
                    "D"
                } else if regressed == 0 {
                    "A"
                } else if regressed <= 2 {
                    "B"
                } else {
                    "C"
                };
                self.finished = Some(format!(
                    "grade {grade} · {metrics} metrics · {checks} checks ({failed} failed) · \
                     {improved} improved / {regressed} regressed · {:.1}s · {name}",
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
    event_loop(&mut terminal, &mut app, Some(&receiver))?;

    drop(terminal);
    drop(guard);
    Ok(())
}

/// Browse a recorded run, optionally compared against a baseline.
pub fn replay(
    run: &crate::RunResult,
    baseline: Option<&crate::RunResult>,
    history: Vec<crate::RunResult>,
    threshold_pct: f64,
) -> anyhow::Result<()> {
    if !std::io::stdout().is_tty() {
        anyhow::bail!(
            "the dashboard needs an interactive terminal; stdout is not a TTY. \
             Use `creg-bench compare` for line output."
        );
    }

    let mut app = App::replay(run, baseline, history, threshold_pct);

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let guard = TerminalGuard;

    let backend = CrosstermBackend::new(std::io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.hide_cursor()?;

    event_loop(&mut terminal, &mut app, None)?;

    drop(terminal);
    drop(guard);
    Ok(())
}

/// How a snapshot should be rendered.
pub struct SnapshotOptions<'a> {
    /// checks | compare | trend | detail | auto
    pub view: &'a str,
    /// Metric to highlight, e.g. `chain.block_decode_1000_tx`.
    pub metric: Option<&'a str>,
    pub width: u16,
    pub height: u16,
}

/// Render a replayed run to plain text: no TTY, no ANSI, exact layout.
pub fn replay_text(
    run: &crate::RunResult,
    baseline: Option<&crate::RunResult>,
    history: Vec<crate::RunResult>,
    threshold_pct: f64,
    snapshot: SnapshotOptions<'_>,
) -> String {
    let mut app = App::replay(run, baseline, history, threshold_pct);
    if let Some(key) = snapshot.metric {
        app.select_metric(key);
    }
    app.set_view(snapshot.view);
    render_text(&app, snapshot.width, snapshot.height)
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
    receiver: Option<&Receiver<BenchEvent>>,
) -> anyhow::Result<()> {
    let mut last_draw = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);

    loop {
        let mut dirty = false;
        if let Some(receiver) = receiver {
            while let Ok(event) = receiver.try_recv() {
                app.apply(event);
                dirty = true;
            }
        }

        // Ten frames a second is plenty for a benchmark and keeps the UI thread
        // from competing with the measurement thread.
        if dirty || last_draw.elapsed() >= Duration::from_millis(100) {
            terminal.draw(|frame| ui(frame, app))?;
            last_draw = Instant::now();
        }

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    if app.filter_editing {
                        match key.code {
                            KeyCode::Enter => app.filter_editing = false,
                            KeyCode::Esc => {
                                app.filter = app.filter_before.clone();
                                app.filter_editing = false;
                                app.clamp_selection_to_visible();
                            }
                            KeyCode::Backspace => app.filter_pop(),
                            KeyCode::Char(character) if !character.is_control() => {
                                app.filter_push(character)
                            }
                            _ => {}
                        }
                    } else {
                        match key.code {
                            KeyCode::Char('q') => break,
                            KeyCode::Esc => {
                                if app.show_detail {
                                    app.show_detail = false;
                                } else if !app.filter.is_empty() {
                                    app.filter.clear();
                                    app.clamp_selection_to_visible();
                                } else {
                                    break;
                                }
                            }
                            KeyCode::Char('/') => {
                                app.filter_before = app.filter.clone();
                                app.filter_editing = true;
                            }
                            KeyCode::Char(character) if character.is_ascii_digit() => {
                                if let Some(digit) = character.to_digit(10) {
                                    if digit >= 1 {
                                        app.jump_to_suite(digit as usize - 1);
                                    }
                                }
                            }
                            KeyCode::Char(' ') => app.paused = !app.paused,
                            KeyCode::Enter => app.toggle_detail(),
                            KeyCode::Tab => app.toggle_bottom(),
                            KeyCode::Up => app.move_selection(-1),
                            KeyCode::Down => app.move_selection(1),
                            KeyCode::Char('k') => app.scroll_up(),
                            KeyCode::Char('j') => app.scroll_down(),
                            _ => {}
                        }
                    }
                }
            }
        }
    }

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
    match app.bottom {
        BottomView::Checks => checks_pane(frame, app, chunks[2]),
        BottomView::Compare => compare_pane(frame, app, chunks[2]),
        BottomView::Trend => trend_pane(frame, app, chunks[2]),
    }
    footer(frame, app, chunks[3]);

    if app.show_detail {
        detail_overlay(frame, app, area);
    }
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

    let elapsed = app
        .fixed_elapsed
        .unwrap_or_else(|| app.started.elapsed())
        .as_secs();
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

    let identity = app
        .header
        .title
        .clone()
        .unwrap_or_else(|| format!("{} · {}", app.header.profile, app.header.commit));
    let line = Line::from(vec![
        Span::styled(identity, Style::default().fg(Color::DarkGray)),
        Span::raw(label),
        Span::styled(
            format!("   elapsed {elapsed}   "),
            Style::default().fg(Color::DarkGray),
        ),
        status,
    ]);
    frame.render_widget(Paragraph::new(line), rows[0]);

    let total = app.suites.len().max(1);
    let ratio = if app.fixed_elapsed.is_some() {
        1.0
    } else {
        app.done_suites() as f64 / total as f64
    };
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
            let elapsed = match row.elapsed_ms {
                Some(ms) => format!("{:>7.1}s", ms / 1000.0),
                None => format!("{:>5} m", row.metrics),
            };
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
    let indices = app.visible_metrics();
    let total = indices.len();
    let position = indices
        .iter()
        .position(|&index| index == app.selected)
        .unwrap_or(0);
    let end = (position + 1).max(visible).min(total);
    let start = end.saturating_sub(visible);
    let rows: Vec<Row> = indices[start..end]
        .iter()
        .enumerate()
        .map(|(offset, &index)| {
            let metric = &app.metrics[index];
            let selected = index == app.selected;
            let cv_style = if metric.cv > 20.0 {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            let verdict = app
                .compare
                .iter()
                .find(|row| row.key == metric.key)
                .map(|row| row.verdict);
            let key_style = match verdict {
                Some(verdict) => Style::default().fg(verdict_color(verdict)),
                None => Style::default(),
            };
            let key = metric.key.clone();
            let series: Vec<f64> = app
                .history
                .iter()
                .filter_map(|run| {
                    run.metrics
                        .iter()
                        .find(|candidate| format!("{}.{}", candidate.suite, candidate.name) == key)
                        .map(|candidate| candidate.value)
                })
                .collect();
            let row = Row::new(vec![
                Cell::from(metric.key.clone()).style(key_style),
                Cell::from(metric.value.clone()).style(Style::default().fg(Color::Cyan)),
                Cell::from(format!("{:.1}%", metric.cv)).style(cv_style),
                Cell::from(sparkline(&series)).style(Style::default().fg(Color::Blue)),
                Cell::from(metric.rate.clone()).style(Style::default().fg(Color::DarkGray)),
            ]);
            if selected {
                row.style(
                    Style::default()
                        .bg(Color::Rgb(40, 60, 80))
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                row
            }
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Min(24),
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(11),
        ],
    )
    .column_spacing(1)
    .header(
        Row::new(vec!["metric", "value", "cv", "trend", "rate"]).style(
            Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " metrics · {}{}{}{}{} ",
        total,
        if total == app.metrics.len() {
            String::new()
        } else {
            format!(" of {}", app.metrics.len())
        },
        if app.filter.is_empty() {
            String::new()
        } else if app.filter_editing {
            format!(" · filter: {}_", app.filter)
        } else {
            format!(" · filter: {}", app.filter)
        },
        if app.paused { " · paused" } else { "" },
        if app.compare.is_empty() {
            ""
        } else {
            " · green improved / red regressed / yellow unstable"
        }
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
        // The feed shows its tail, so details go first and the grade last:
        // a summary that scrolls itself off screen is not a summary.
        let mut timings: Vec<&MetricRow> = app
            .metrics
            .iter()
            .filter(|row| matches!(row.detail.unit.as_str(), "ns/op" | "us/op" | "ms/op"))
            .collect();
        timings.sort_by(|left, right| right.detail.median.total_cmp(&left.detail.median));
        if !timings.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "slowest timing metrics",
                Style::default().fg(Color::Cyan),
            )));
            for row in timings.iter().take(5) {
                lines.push(Line::from(format!("  {:<44} {}", row.key, row.value)));
            }
        }
        let not_passing: Vec<&CheckRow> =
            app.checks.iter().filter(|row| !row.passed).collect();
        if !not_passing.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "checks that did not pass",
                Style::default().fg(Color::Red),
            )));
            for row in not_passing {
                lines.push(Line::from(format!("  {}", row.key)));
            }
        }
        if app.compare.is_empty() {
            lines.push(Line::from(Span::styled(
                "note: no baseline loaded, regressions were not assessed",
                Style::default().fg(Color::Yellow),
            )));
        }
        lines.push(Line::from(Span::styled(
            format!("complete · {summary}"),
            Style::default().fg(Color::Green),
        )));
    }

    let skip = lines.len().saturating_sub(inner.height as usize);
    let visible: Vec<Line> = lines.into_iter().skip(skip).collect();
    frame.render_widget(Paragraph::new(visible), inner);
}

/// Baseline comparison pane: what changed, by how much, and whether the change
/// is larger than the two runs' own noise.
fn compare_pane(frame: &mut Frame, app: &App, area: Rect) {
    let count = |verdict: Verdict| {
        app.compare
            .iter()
            .filter(|row| row.verdict == verdict)
            .count()
    };
    let block = Block::default().borders(Borders::ALL).title(format!(
        " compare vs baseline · {} improved · {} regressed · {} unstable ",
        count(Verdict::Improved),
        count(Verdict::Regressed),
        count(Verdict::Unstable)
    ));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.compare.is_empty() {
        frame.render_widget(
            Paragraph::new("no baseline loaded: pass --baseline <run.json>"),
            inner,
        );
        return;
    }

    let visible = inner.height.saturating_sub(1) as usize;
    let max_offset = app.compare.len().saturating_sub(visible);
    let offset = app.scroll_compare.min(max_offset);

    let rows: Vec<Row> = app
        .compare
        .iter()
        .skip(offset)
        .take(visible)
        .map(|row| {
            Row::new(vec![
                Cell::from(row.key.clone()),
                Cell::from(row.baseline.clone()),
                Cell::from(row.current.clone()),
                Cell::from(row.change.clone()),
                Cell::from(row.verdict.as_str())
                    .style(Style::default().fg(verdict_color(row.verdict))),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Min(24),
            Constraint::Length(14),
            Constraint::Length(14),
            Constraint::Length(9),
            Constraint::Length(9),
        ],
    )
    .column_spacing(1)
    .header(
        Row::new(vec!["metric", "baseline", "current", "change", "verdict"]).style(
            Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
    );
    frame.render_widget(table, inner);
}

/// Values into block characters, normalised to the series' own range.
fn sparkline(series: &[f64]) -> String {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if series.len() < 2 {
        return String::new();
    }
    let min = series.iter().copied().fold(f64::INFINITY, f64::min);
    let max = series.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = max - min;
    series
        .iter()
        .map(|value| {
            let level = if span <= f64::MIN_POSITIVE {
                7
            } else {
                (((value - min) / span) * 7.0).round() as usize
            };
            BLOCKS[level.min(7)]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: &str) -> MetricRow {
        MetricRow {
            key: key.to_string(),
            value: "1.00 us".into(),
            cv: 0.0,
            rate: String::new(),
            detail: MetricDetail {
                unit: "us/op".into(),
                mean: 1.0,
                median: 1.0,
                p95: 1.0,
                min: 1.0,
                max: 1.0,
                stddev: 0.0,
                n: 1,
                per_sec: None,
            },
            meta: None,
        }
    }

    fn app() -> App {
        let mut app = App::new(Header {
            profile: "quick".into(),
            label: None,
            commit: "test".into(),
            suites: vec!["package".into(), "crypto".into()],
            title: None,
        });
        app.metrics = vec![row("package.a"), row("crypto.b"), row("package.c")];
        app
    }

    #[test]
    fn filter_is_case_insensitive_and_narrows_movement() {
        let mut app = app();
        assert_eq!(app.visible_metrics(), vec![0, 1, 2]);
        app.filter = "PACKAGE".into();
        assert_eq!(app.visible_metrics(), vec![0, 2]);

        app.selected = 0;
        app.move_selection(1);
        assert_eq!(app.selected, 2, "movement skips the filtered-out row");
        app.move_selection(1);
        assert_eq!(app.selected, 2, "movement clamps at the last match");
    }

    #[test]
    fn digit_jump_targets_the_first_visible_metric_of_a_suite() {
        let mut app = app();
        app.jump_to_suite(1);
        assert_eq!(app.selected, 1);

        app.filter = "package".into();
        app.jump_to_suite(1);
        assert_eq!(app.selected, 1, "a fully filtered-out suite changes nothing");

        app.jump_to_suite(0);
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn hiding_the_selected_row_snaps_to_the_first_match() {
        let mut app = app();
        app.selected = 1;
        app.filter = "package".into();
        app.clamp_selection_to_visible();
        assert_eq!(app.selected, 0);
    }
}

fn verdict_color(verdict: Verdict) -> Color {
    match verdict {
        Verdict::Improved => Color::Green,
        Verdict::Regressed => Color::Red,
        Verdict::Unstable => Color::Yellow,
        Verdict::New => Color::Cyan,
        Verdict::Removed => Color::Magenta,
        Verdict::Stable => Color::DarkGray,
    }
}

/// The distribution behind the selected metric, plus its annotations.
fn detail_overlay(frame: &mut Frame, app: &App, area: Rect) {
    let Some(metric) = app.metrics.get(app.selected) else {
        return;
    };
    let popup = centered_rect(76, 66, area);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" {} ", metric.key));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let detail = &metric.detail;
    let row = |label: &'static str, value: String| {
        Line::from(vec![
            Span::styled(format!("{label:<9}"), Style::default().fg(Color::DarkGray)),
            Span::raw(value),
        ])
    };
    let unit = detail.unit.as_str();
    let mut lines = vec![
        row("mean", human_value(unit, detail.mean)),
        row("median", human_value(unit, detail.median)),
        row("p95", human_value(unit, detail.p95)),
        row(
            "min/max",
            format!(
                "{} / {}",
                human_value(unit, detail.min),
                human_value(unit, detail.max)
            ),
        ),
        row("stddev", human_value(unit, detail.stddev)),
        row(
            "samples",
            format!(
                "{} · cv {:.1}% · {}",
                detail.n,
                metric.cv,
                human_rate(detail.per_sec)
            ),
        ),
    ];

    if let Some(meta) = &metric.meta {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "annotations",
            Style::default().fg(Color::DarkGray),
        )));
        for line in meta.lines().take(inner.height.saturating_sub(8) as usize) {
            lines.push(Line::from(line.to_string()));
        }
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

/// Runs that recorded this metric, oldest first, as a sparkline.
fn trend_pane(frame: &mut Frame, app: &App, area: Rect) {
    let Some(metric) = app.metrics.get(app.selected) else {
        return;
    };
    let key = metric.key.clone();
    let points: Vec<(&str, f64)> = app
        .history
        .iter()
        .filter_map(|run| metric_value(run, &key).map(|value| (run.run.id.as_str(), value)))
        .collect();

    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" trend · {key} · {} runs ", points.len()));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if points.len() < 2 {
        frame.render_widget(
            Paragraph::new("fewer than two recorded runs in this directory contain this metric"),
            inner,
        );
        return;
    }

    let max = points
        .iter()
        .map(|(_, value)| *value)
        .fold(f64::MIN, f64::max)
        .max(f64::EPSILON);
    let min = points
        .iter()
        .map(|(_, value)| *value)
        .fold(f64::MAX, f64::min);
    let latest = points.last().map(|(_, value)| *value).unwrap_or_default();
    let data: Vec<u64> = points
        .iter()
        .map(|(_, value)| ((value / max) * 100.0).round() as u64)
        .collect();

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(1), Constraint::Length(2)])
        .split(inner);
    frame.render_widget(
        Sparkline::default()
            .data(&data)
            .max(100)
            .style(Style::default().fg(Color::Cyan)),
        rows[0],
    );

    let unit = metric.detail.unit.as_str();
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                format!(
                    "min {} · max {} · latest {}",
                    human_value(unit, min),
                    human_value(unit, max),
                    human_value(unit, latest)
                ),
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(Span::styled(
                format!(
                    "{} → {}",
                    points.first().map(|(id, _)| *id).unwrap_or_default(),
                    points.last().map(|(id, _)| *id).unwrap_or_default()
                ),
                Style::default().fg(Color::DarkGray),
            )),
        ]),
        rows[1],
    );
}

fn metric_value(run: &crate::RunResult, key: &str) -> Option<f64> {
    let (suite, name) = key.split_once('.')?;
    run.metrics
        .iter()
        .find(|metric| metric.suite == suite && metric.name == name)
        .map(|metric| metric.value)
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let margin_y = (100 - percent_y) / 2;
    let margin_x = (100 - percent_x) / 2;
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(margin_y),
            Constraint::Percentage(percent_y),
            Constraint::Percentage(margin_y),
        ])
        .split(area);
    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(margin_x),
            Constraint::Percentage(percent_x),
            Constraint::Percentage(margin_x),
        ])
        .split(vertical[1]);
    horizontal[1]
}

fn footer(frame: &mut Frame, app: &App, area: Rect) {
    let mut hint = String::from(" q quit · space pause · ↑↓ select · enter detail");
    if !app.compare.is_empty() || !app.history.is_empty() {
        hint.push_str(" · tab panes · k/j scroll");
    }
    hint.push(' ');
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
