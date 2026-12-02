//! `creg-bench` — measure CREG and record comparable results.
//!
//! ```text
//! creg-bench run --profile quick                 # measure, write JSON, print markdown
//! creg-bench run --profile full --node-url http://127.0.0.1:8080
//! creg-bench compare --baseline benchmarks/baselines/reference.json \
//!                    --current benchmarks/results/latest.json --fail-on-regression
//! creg-bench report --input benchmarks/results/latest.json --out report.md
//! ```

use anyhow::{anyhow, Context};
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use creg_bench::events::BenchEvent;
use creg_bench::{hostinfo, report, suites, Ctx, Profile, RunMeta, RunResult, SCHEMA_VERSION};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

/// Count allocations so the import suite can attribute memory to a single
/// `insert_block`; see `creg_bench::alloc`.
#[global_allocator]
static GLOBAL_ALLOCATOR: creg_bench::alloc::CountingAllocator =
    creg_bench::alloc::CountingAllocator;

#[derive(Parser)]
#[command(
    name = "creg-bench",
    version,
    about = "Measure CREG performance and record results that can be compared over time"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run benchmark suites, write a JSON result and print a markdown report.
    Run(RunOptions),
    /// Run the suites behind a live terminal dashboard.
    Tui(TuiOptions),
    /// Compare a result against a stored baseline and report regressions.
    Compare(CompareOptions),
    /// Render a stored result as markdown.
    Report(ReportOptions),
    /// List the available suites and profiles.
    List,
}

#[derive(Args)]
struct RunOptions {
    /// "quick" (commit-sized) or "full" (higher sample counts, 600k-round KDF).
    #[arg(long, default_value = "quick")]
    profile: String,
    /// Restrict to specific suites (repeatable). Default: all.
    #[arg(long = "suite", value_name = "NAME")]
    suite: Vec<String>,
    /// Where to write the JSON result. Default: benchmarks/results/<id>.json.
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
    /// Also write the markdown report here.
    #[arg(long, value_name = "PATH")]
    markdown: Option<PathBuf>,
    /// HTTP endpoint of a running node for the network suite.
    #[arg(long, value_name = "URL")]
    node_url: Option<String>,
    /// Replay a captured block (JSON) through the import suite instead of
    /// generating one. Capture it with `curl -s $NODE/block/<height>`.
    #[arg(long, value_name = "PATH")]
    block_file: Option<PathBuf>,
    /// Write the generated 1,000-transaction import block here as a JSON
    /// template for --block-file, then continue the run.
    #[arg(long, value_name = "PATH")]
    dump_block: Option<PathBuf>,
    /// Free-form label recorded with the run (e.g. "pre-release").
    #[arg(long)]
    label: Option<String>,
    /// Allow recording numbers from a debug build (not recommended).
    #[arg(long)]
    allow_debug: bool,
    /// Skip the CPU stabilization phase (numbers will not be comparable).
    #[arg(long)]
    no_stabilize: bool,
    /// Exit non-zero when any correctness check fails.
    #[arg(long)]
    fail_on_check: bool,
}

#[derive(Args)]
struct TuiOptions {
    /// "quick" (commit-sized) or "full" (higher sample counts, 600k-round KDF).
    #[arg(long, default_value = "quick")]
    profile: String,
    /// Restrict to specific suites (repeatable). Default: all.
    #[arg(long = "suite", value_name = "NAME")]
    suite: Vec<String>,
    /// Where to write the JSON result. Default: benchmarks/results/<id>.json.
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
    /// HTTP endpoint of a running node for the network suite.
    #[arg(long, value_name = "URL")]
    node_url: Option<String>,
    /// Replay a captured block (JSON) through the import suite instead of
    /// generating one. Capture it with `curl -s $NODE/block/<height>`.
    #[arg(long, value_name = "PATH")]
    block_file: Option<PathBuf>,
    /// Write the generated 1,000-transaction import block here as a JSON
    /// template for --block-file, then continue the run.
    #[arg(long, value_name = "PATH")]
    dump_block: Option<PathBuf>,
    /// Free-form label recorded with the run (e.g. "pre-release").
    #[arg(long)]
    label: Option<String>,
    /// Allow recording numbers from a debug build (not recommended).
    #[arg(long)]
    allow_debug: bool,
    /// Skip the CPU stabilization phase (numbers will not be comparable).
    #[arg(long)]
    no_stabilize: bool,
    /// Render the final dashboard frame as text here and exit (no TTY needed).
    #[arg(long, value_name = "PATH")]
    snapshot: Option<PathBuf>,
    /// Replay a recorded run instead of measuring one.
    #[arg(long, value_name = "PATH")]
    replay: Option<PathBuf>,
    /// Baseline to compare against when replaying.
    #[arg(long, value_name = "PATH", requires = "replay")]
    baseline: Option<PathBuf>,
    /// Smallest change treated as real when comparing, in percent. The laptop
    /// noise floor is 25-30%, so a tighter value reports drift as a regression.
    #[arg(long, default_value_t = 25.0, requires = "replay")]
    threshold_pct: f64,
    /// With --snapshot: which pane to render (checks, compare, trend, detail).
    #[arg(long, value_name = "VIEW", requires = "snapshot")]
    view: Option<String>,
    /// With --snapshot: metric to select, e.g. chain.block_decode_1000_tx.
    #[arg(long, value_name = "KEY", requires = "snapshot")]
    metric: Option<String>,
}

#[derive(Args)]
struct CompareOptions {
    /// Baseline result JSON. Default: benchmarks/baselines/reference-quick.json
    #[arg(long, value_name = "PATH")]
    baseline: Option<PathBuf>,
    /// Current result JSON. Default: benchmarks/results/latest.json
    #[arg(long, value_name = "PATH")]
    current: Option<PathBuf>,
    /// Smallest change treated as real, in percent. This laptop's noise floor
    /// is 25-30%, so a tighter value reports drift as a regression.
    #[arg(long, default_value_t = 25.0)]
    threshold_pct: f64,
    /// Exit non-zero if any metric regressed beyond the threshold.
    #[arg(long)]
    fail_on_regression: bool,
    /// Write the comparison as markdown here.
    #[arg(long, value_name = "PATH")]
    markdown: Option<PathBuf>,
}

#[derive(Args)]
struct ReportOptions {
    /// Result JSON to render. Default: benchmarks/results/latest.json
    #[arg(long, value_name = "PATH")]
    input: Option<PathBuf>,
    /// Write markdown here instead of stdout.
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Run(options) => run(options),
        Command::Tui(options) => tui(options),
        Command::Compare(options) => compare(options),
        Command::Report(options) => render(options),
        Command::List => list(),
    };

    match code {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("creg-bench: {error:#}");
            std::process::exit(2);
        }
    }
}

fn run(options: RunOptions) -> anyhow::Result<i32> {
    let outcome = perform_run(&options, None)?;

    match &options.markdown {
        Some(path) => eprintln!("creg-bench: markdown written to {}", path.display()),
        None => println!("{}", outcome.markdown),
    }

    println!(
        "\nresult: {}\nmetrics: {} · checks: {} ({} failed) · duration: {:.1}s",
        outcome.path.display(),
        outcome.result.metrics.len(),
        outcome.result.checks.len(),
        outcome.failed_checks,
        outcome.result.run.duration_ms as f64 / 1000.0
    );

    if options.fail_on_check && outcome.failed_checks > 0 {
        eprintln!(
            "creg-bench: {} correctness check(s) failed",
            outcome.failed_checks
        );
        return Ok(1);
    }
    Ok(0)
}

/// What a completed run produced.
struct RunOutcome {
    result: RunResult,
    path: PathBuf,
    markdown: String,
    failed_checks: usize,
}

/// Load a captured block and refuse it if its transactions do not hash to the
/// header's merkle root — replaying a mismatched block would measure the wrong
/// thing while looking perfectly successful.
fn load_block(path: &Path) -> anyhow::Result<common::Block> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read block file {}", path.display()))?;
    let block: common::Block = serde_json::from_str(&raw)
        .with_context(|| format!("parse block file {} as a CREG block", path.display()))?;
    anyhow::ensure!(
        !block.transactions.is_empty(),
        "block file {} contains no transactions",
        path.display()
    );
    let computed = common::merkle_root(&block.transactions);
    anyhow::ensure!(
        computed == block.header.merkle_root,
        "block file {} is inconsistent: header merkle_root is {} but its transactions hash to {}",
        path.display(),
        block.header.merkle_root,
        computed
    );
    Ok(block)
}

/// Execute a run and persist it.
///
/// This is the single measurement path: the plain CLI and the dashboard both
/// call it, so a watched run records exactly what an unwatched run records.
/// With `events` set, progress goes to the viewer instead of stderr.
fn perform_run(
    options: &RunOptions,
    events: Option<mpsc::Sender<BenchEvent>>,
) -> anyhow::Result<RunOutcome> {
    let profile = Profile::parse(&options.profile).ok_or_else(|| {
        anyhow!(
            "unknown profile '{}' (expected quick or full)",
            options.profile
        )
    })?;

    if cfg!(debug_assertions) && !options.allow_debug {
        return Err(anyhow!(
            "this is a debug build; timings would not be representative. \
             Rebuild with `cargo run --release -p creg-bench -- run ...` or pass --allow-debug."
        ));
    }

    let cwd = std::env::current_dir().context("resolve working directory")?;
    let root = hostinfo::repo_root(&cwd);
    let started = Utc::now();

    let mut ctx = Ctx::new(profile, options.node_url.clone());
    ctx.events = events;
    ctx.replay = match &options.block_file {
        Some(path) => Some(load_block(path)?),
        None => None,
    };
    ctx.dump_block = options.dump_block.clone();
    if let Some(block) = &ctx.replay {
        ctx.note(format!(
            "[creg-bench] replaying {} transactions captured at height {}",
            block.transactions.len(),
            block.header.height
        ));
    }

    let stabilize_secs = if options.no_stabilize {
        0
    } else {
        profile.stabilize_secs()
    };
    if stabilize_secs > 0 {
        ctx.note(format!(
            "[creg-bench] stabilizing CPU for {stabilize_secs}s"
        ));
        creg_bench::stabilize_for(stabilize_secs);
    }

    let planned = if options.suite.is_empty() {
        suites::all_suites().len()
    } else {
        options.suite.len()
    };
    ctx.emit(BenchEvent::RunStarted {
        profile: profile.as_str().to_string(),
        suites: planned,
    });

    suites::run_selected(&mut ctx, &options.suite)?;

    let finished = Utc::now();
    let failed_checks = ctx.failed_checks();
    let run_id = format!("{}-{}", started.format("%Y%m%dT%H%M%SZ"), profile.as_str());

    let result = RunResult {
        schema_version: SCHEMA_VERSION,
        run: RunMeta {
            id: run_id.clone(),
            label: options.label.clone(),
            profile: profile.as_str().to_string(),
            started_at: started.to_rfc3339(),
            duration_ms: (finished - started).num_milliseconds().max(0) as u64,
            stabilize_secs,
            command: std::env::args().collect(),
            host: hostinfo::collect(),
            git: hostinfo::git_info(root.as_deref()),
        },
        metrics: ctx.metrics,
        checks: ctx.checks,
        key_strength: ctx.key_strength,
        models: ctx.models,
    };

    let out = options
        .out
        .clone()
        .unwrap_or_else(|| default_result_path(&run_id));
    report::write_json(&result, &out)?;

    // Keep a stable "latest" pointer, but only for timestamped runs: writing
    // latest.json next to an explicit --out baseline would pollute the
    // baselines directory.
    if options.out.is_none() {
        if let Some(parent) = out.parent() {
            let latest = parent.join("latest.json");
            if let Ok(json) = serde_json::to_string_pretty(&result) {
                let _ = std::fs::write(&latest, json);
            }
        }
    }

    let markdown = report::render_markdown(&result);
    if let Some(path) = &options.markdown {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(path, &markdown)
            .with_context(|| format!("write markdown to {}", path.display()))?;
    }

    Ok(RunOutcome {
        result,
        path: out,
        markdown,
        failed_checks,
    })
}

fn tui(options: TuiOptions) -> anyhow::Result<i32> {
    if let Some(path) = &options.replay {
        let run = report::read_json(path).with_context(|| format!("read {}", path.display()))?;
        let baseline = match &options.baseline {
            Some(path) => Some(
                report::read_json(path)
                    .with_context(|| format!("read baseline {}", path.display()))?,
            ),
            None => None,
        };

        let history = load_history(path, &run.run.profile, 12);

        if let Some(snapshot) = &options.snapshot {
            let text = creg_bench::tui::replay_text(
                &run,
                baseline.as_ref(),
                history,
                options.threshold_pct,
                creg_bench::tui::SnapshotOptions {
                    view: options.view.as_deref().unwrap_or("auto"),
                    metric: options.metric.as_deref(),
                    width: 120,
                    height: 40,
                },
            );
            if let Some(parent) = snapshot.parent() {
                std::fs::create_dir_all(parent).ok();
            }
            std::fs::write(snapshot, text)
                .with_context(|| format!("write snapshot to {}", snapshot.display()))?;
            println!("snapshot written to {}", snapshot.display());
            return Ok(0);
        }

        creg_bench::tui::replay(&run, baseline.as_ref(), history, options.threshold_pct)?;
        return Ok(0);
    }

    let profile = Profile::parse(&options.profile).ok_or_else(|| {
        anyhow!(
            "unknown profile '{}' (expected quick or full)",
            options.profile
        )
    })?;

    let cwd = std::env::current_dir().context("resolve working directory")?;
    let root = hostinfo::repo_root(&cwd);
    let git = hostinfo::git_info(root.as_deref());
    let commit = match (&git.commit, git.dirty_files) {
        (Some(commit), Some(dirty)) => {
            format!("{} (+{dirty} dirty)", &commit[..commit.len().min(7)])
        }
        (Some(commit), None) => commit[..commit.len().min(7)].to_string(),
        _ => "unknown".to_string(),
    };

    let suite_names: Vec<String> = if options.suite.is_empty() {
        suites::all_suites()
            .iter()
            .map(|name| name.to_string())
            .collect()
    } else {
        options.suite.clone()
    };

    let header = creg_bench::tui::Header {
        profile: profile.as_str().to_string(),
        label: options.label.clone(),
        commit,
        suites: suite_names,
        title: None,
    };

    let run_options = RunOptions {
        profile: options.profile.clone(),
        suite: options.suite.clone(),
        out: options.out.clone(),
        markdown: None,
        node_url: options.node_url.clone(),
        block_file: options.block_file.clone(),
        dump_block: options.dump_block.clone(),
        label: options.label.clone(),
        allow_debug: options.allow_debug,
        no_stabilize: options.no_stabilize,
        fail_on_check: false,
    };

    let (worker, receiver) = spawn_run(run_options);

    if let Some(path) = &options.snapshot {
        let text =
            creg_bench::tui::snapshot(receiver, header, std::time::Duration::from_secs(900))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(path, text)
            .with_context(|| format!("write snapshot to {}", path.display()))?;
        let _ = worker.join();
        println!("snapshot written to {}", path.display());
        return Ok(0);
    }

    let ui_result = creg_bench::tui::run(receiver, header);

    // Quitting early abandons the run: nothing has been persisted yet, so the
    // honest behaviour is to say so rather than block on a half-finished run.
    if !worker.is_finished() {
        println!("run aborted before completion; nothing was recorded");
        return Ok(0);
    }

    let outcome = worker
        .join()
        .map_err(|_| anyhow!("benchmark thread panicked"))?;
    ui_result?;

    match outcome {
        Some(outcome) => {
            println!(
                "result: {}\nmetrics: {} · checks: {} ({} failed) · duration: {:.1}s",
                outcome.path.display(),
                outcome.result.metrics.len(),
                outcome.result.checks.len(),
                outcome.failed_checks,
                outcome.result.run.duration_ms as f64 / 1000.0
            );
            Ok(0)
        }
        None => Ok(2),
    }
}

fn spawn_run(
    run_options: RunOptions,
) -> (
    std::thread::JoinHandle<Option<RunOutcome>>,
    mpsc::Receiver<BenchEvent>,
) {
    let (sender, receiver) = mpsc::channel();
    let worker_sender = sender.clone();
    let worker =
        std::thread::spawn(
            move || match perform_run(&run_options, Some(worker_sender.clone())) {
                Ok(outcome) => {
                    let _ = worker_sender.send(BenchEvent::RunFinished {
                        metrics: outcome.result.metrics.len(),
                        checks: outcome.result.checks.len(),
                        failed: outcome.failed_checks,
                        duration_ms: outcome.result.run.duration_ms,
                        path: outcome.path.display().to_string(),
                    });
                    Some(outcome)
                }
                Err(error) => {
                    let _ = worker_sender.send(BenchEvent::Failed {
                        message: format!("{error:#}"),
                    });
                    None
                }
            },
        );
    (worker, receiver)
}

/// Resolve a benchmark path against the workspace root, so `compare` and
/// `report` find their default targets from any directory inside the checkout.
///
/// The git root is not enough here: this repository keeps the Rust workspace in
/// `chain-registry/`, one level below `.git`, so the search looks for the
/// directory that actually holds `benchmarks/` next to a `Cargo.toml`.
fn is_workspace(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file() && dir.join("benchmarks").is_dir()
}

/// The last checkout the harness resolved, remembered so that `compare` and
/// `report` work from any directory (a shell usually starts outside the repo).
fn saved_root_path() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(home).join(".creg").join("bench-root"))
}

fn saved_root() -> Option<PathBuf> {
    let path = saved_root_path()?;
    let text = std::fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

fn remember_root(root: &Path) {
    let Some(path) = saved_root_path() else { return };
    let rendered = root.to_string_lossy().to_string();
    if std::fs::read_to_string(&path).ok().as_deref() == Some(rendered.as_str()) {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, rendered);
}

fn workspace_root(cwd: &Path) -> Option<PathBuf> {
    // 1. Explicit override wins.
    if let Some(root) = std::env::var_os("CREG_BENCH_ROOT") {
        let root = PathBuf::from(root);
        if is_workspace(&root) {
            return Some(root);
        }
    }
    // 2. Walk up from the working directory.
    let mut dir = Some(cwd.to_path_buf());
    while let Some(current) = dir {
        if is_workspace(&current) {
            remember_root(&current);
            return Some(current);
        }
        dir = current.parent().map(|parent| parent.to_path_buf());
    }
    // 3. Fall back to the last checkout that worked.
    saved_root().filter(|root| is_workspace(root))
}

fn bench_path(cwd: &Path, relative: &str) -> PathBuf {
    workspace_root(cwd)
        .or_else(|| hostinfo::repo_root(cwd))
        .unwrap_or_else(|| cwd.to_path_buf())
        .join(relative)
}

fn compare(options: CompareOptions) -> anyhow::Result<i32> {
    let cwd = std::env::current_dir().context("resolve working directory")?;
    let baseline_path = options
        .baseline
        .unwrap_or_else(|| bench_path(&cwd, "benchmarks/baselines/reference-quick.json"));
    let current_path = options
        .current
        .unwrap_or_else(|| bench_path(&cwd, "benchmarks/results/latest.json"));
    anyhow::ensure!(
        baseline_path.is_file(),
        "baseline {} not found; pass --baseline, or run from inside the repository",
        baseline_path.display()
    );
    anyhow::ensure!(
        current_path.is_file(),
        "current {} not found; run `creg-bench run` first, pass --current, or run from inside the repository",
        current_path.display()
    );
    let baseline = report::read_json(&baseline_path)
        .with_context(|| format!("read baseline {}", baseline_path.display()))?;
    let current = report::read_json(&current_path)
        .with_context(|| format!("read current {}", current_path.display()))?;

    if baseline.run.profile != current.run.profile {
        eprintln!(
            "creg-bench: warning: profiles differ ({} vs {}); only metrics with identical \
             names are compared, but treat the deltas with suspicion",
            baseline.run.profile, current.run.profile
        );
    }

    let rows = report::compare(&baseline, &current, options.threshold_pct);

    println!(
        "baseline: {} ({})\ncurrent:  {} ({})\nthreshold: {}%\n",
        baseline.run.id,
        baseline.run.started_at,
        current.run.id,
        current.run.started_at,
        options.threshold_pct
    );
    println!(
        "{:<44} {:>16} {:>16} {:>10} {:>8}  verdict",
        "metric", "baseline", "current", "change", "noise"
    );
    println!("{}", "-".repeat(110));
    for row in &rows {
        let change = if row.ratio.is_finite() {
            format!("{:+.1}%", (row.ratio - 1.0) * 100.0)
        } else {
            "-".to_string()
        };
        println!(
            "{:<44} {:>16} {:>16} {:>10} {:>7.1}%  {}",
            row.key,
            report::format_value(&row.unit, row.baseline),
            report::format_value(&row.unit, row.current),
            change,
            row.noise_pct,
            row.verdict.as_str()
        );
    }
    print!("{}", report::summary_line(&rows));

    if let Some(path) = &options.markdown {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(path, report::render_comparison(&baseline, &current, &rows))
            .with_context(|| format!("write comparison to {}", path.display()))?;
    }

    let regressions = rows
        .iter()
        .filter(|row| row.verdict == creg_bench::Verdict::Regressed)
        .count();
    if options.fail_on_regression && regressions > 0 {
        eprintln!(
            "creg-bench: {regressions} regression(s) beyond {:.1}%",
            options.threshold_pct
        );
        return Ok(1);
    }
    Ok(0)
}

fn render(options: ReportOptions) -> anyhow::Result<i32> {
    let cwd = std::env::current_dir().context("resolve working directory")?;
    let input = options
        .input
        .unwrap_or_else(|| bench_path(&cwd, "benchmarks/results/latest.json"));
    anyhow::ensure!(
        input.is_file(),
        "{} not found; run `creg-bench run` first, pass --input, or run from inside the repository",
        input.display()
    );
    let result = report::read_json(&input).with_context(|| format!("read {}", input.display()))?;
    let markdown = report::render_markdown(&result);
    match &options.out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).ok();
            }
            std::fs::write(path, markdown).with_context(|| format!("write {}", path.display()))?;
            println!("wrote {}", path.display());
        }
        None => println!("{markdown}"),
    }
    Ok(0)
}

fn list() -> anyhow::Result<i32> {
    println!("suites:");
    for (name, description) in suites::describe() {
        println!("  {:<14} {}", name, description);
    }
    println!("\nprofiles:");
    println!("  quick          commit-sized: fewer samples, 100k-round KDF");
    println!("  full           higher sample counts and the 600k-round KDF");
    println!("\nexample:");
    println!("  creg-bench run --profile quick --markdown benchmarks/results/latest.md");
    Ok(0)
}

/// Where results go: `chain-registry/benchmarks/results/`.
///
/// The git root is one level above the Cargo workspace, so `git rev-parse`
/// would put artefacts in the wrong tree. Prefer a `benchmarks/` directory in
/// the current directory, then fall back to the crate's workspace.
fn benchmarks_root() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("benchmarks").is_dir() {
        return cwd;
    }
    // CARGO_MANIFEST_DIR is <repo>/chain-registry/crates/bench at build time.
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    crate_dir
        .ancestors()
        .nth(2)
        .map(Path::to_path_buf)
        .unwrap_or(cwd)
}

/// Recent runs of the same profile from the directory holding `path`, oldest
/// first. Feeds the trend pane; `latest.json` is skipped because it duplicates a
/// timestamped file.
fn load_history(path: &Path, profile: &str, limit: usize) -> Vec<RunResult> {
    let Some(directory) = path.parent() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };

    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|candidate| {
            candidate
                .extension()
                .is_some_and(|extension| extension == "json")
        })
        .filter(|candidate| {
            candidate
                .file_name()
                .is_some_and(|name| name != "latest.json")
        })
        .collect();
    files.sort();

    let mut runs: Vec<RunResult> = files
        .iter()
        .filter_map(|file| report::read_json(file).ok())
        .filter(|run| run.run.profile == profile)
        .collect();
    // File names are not ordered like runs: hand-named files ("import-quick3")
    // sort after timestamps and used to crowd real runs out of the window.
    runs.sort_by(|left, right| left.run.started_at.cmp(&right.run.started_at));
    let start = runs.len().saturating_sub(limit);
    runs.split_off(start)
}

fn default_result_path(run_id: &str) -> PathBuf {
    benchmarks_root()
        .join("benchmarks")
        .join("results")
        .join(format!("{run_id}.json"))
}
