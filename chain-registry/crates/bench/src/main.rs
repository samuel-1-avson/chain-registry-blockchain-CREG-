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
use creg_bench::{hostinfo, report, suites, Ctx, Profile, RunMeta, RunResult, SCHEMA_VERSION};
use std::path::{Path, PathBuf};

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
struct CompareOptions {
    /// Baseline result JSON.
    #[arg(long, value_name = "PATH")]
    baseline: PathBuf,
    /// Current result JSON.
    #[arg(long, value_name = "PATH")]
    current: PathBuf,
    /// Smallest change treated as real, in percent.
    #[arg(long, default_value_t = 10.0)]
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
    /// Result JSON to render.
    #[arg(long, value_name = "PATH")]
    input: PathBuf,
    /// Write markdown here instead of stdout.
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Run(options) => run(options),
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

    let stabilize_secs = if options.no_stabilize {
        0
    } else {
        profile.stabilize_secs()
    };
    if stabilize_secs > 0 {
        eprintln!("[creg-bench] stabilizing CPU for {stabilize_secs}s");
        creg_bench::stabilize_for(stabilize_secs);
    }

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
    match &options.markdown {
        Some(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).ok();
            }
            std::fs::write(path, &markdown)
                .with_context(|| format!("write markdown to {}", path.display()))?;
            eprintln!("creg-bench: markdown written to {}", path.display());
        }
        None => println!("{markdown}"),
    }

    println!(
        "\nresult: {}\nmetrics: {} · checks: {} ({} failed) · duration: {:.1}s",
        out.display(),
        result.metrics.len(),
        result.checks.len(),
        failed_checks,
        result.run.duration_ms as f64 / 1000.0
    );

    if options.fail_on_check && failed_checks > 0 {
        eprintln!("creg-bench: {failed_checks} correctness check(s) failed");
        return Ok(1);
    }
    Ok(0)
}

fn compare(options: CompareOptions) -> anyhow::Result<i32> {
    let baseline = report::read_json(&options.baseline)
        .with_context(|| format!("read baseline {}", options.baseline.display()))?;
    let current = report::read_json(&options.current)
        .with_context(|| format!("read current {}", options.current.display()))?;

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
    let result = report::read_json(&options.input)
        .with_context(|| format!("read {}", options.input.display()))?;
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

fn default_result_path(run_id: &str) -> PathBuf {
    benchmarks_root()
        .join("benchmarks")
        .join("results")
        .join(format!("{run_id}.json"))
}
