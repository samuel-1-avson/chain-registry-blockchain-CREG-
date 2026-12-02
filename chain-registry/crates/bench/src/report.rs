//! Recording and reporting: JSON on disk, markdown for humans, and baseline
//! comparison with an explicit verdict per metric.

use crate::{Comparison, RunResult, Verdict};
use std::path::Path;

pub fn write_json(result: &RunResult, path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(result)?;
    std::fs::write(path, json)?;
    Ok(())
}

pub fn read_json(path: &Path) -> anyhow::Result<RunResult> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

/// Whether larger values of `unit` mean a better result.
///
/// Only latency-style units are "lower is better"; throughput and rates are
/// the opposite. Getting this backwards would label every speed-up a regression.
fn higher_is_better(unit: &str) -> bool {
    !matches!(unit, "ns/op" | "ms/op" | "us/op")
}

/// Statistical quality scalars are not performance: a chi-square that moves
/// from 258 to 238 is not an improvement or a regression, and putting it in the
/// gate would add noise to every comparison.
fn is_comparable_unit(unit: &str) -> bool {
    unit != "chi2"
}

/// A metric needs repeated samples to have a noise estimate. Single-sample
/// scalars (entropy over one buffer, core count, a value derived from another
/// metric) cannot be gated: their CV is structurally 0 and would make every
/// delta look like signal.
fn is_gateable(metric: &crate::Metric) -> bool {
    is_comparable_unit(&metric.unit) && metric.stats.n >= 2
}

/// Compare current against baseline. `threshold_pct` is the smallest change
/// treated as real; a metric whose own run-to-run noise exceeds the threshold is
/// reported as `unstable` instead of being called an improvement or regression.
pub fn compare(baseline: &RunResult, current: &RunResult, threshold_pct: f64) -> Vec<Comparison> {
    let threshold = (threshold_pct.max(0.0)) / 100.0;
    let mut rows = Vec::new();

    for metric in &current.metrics {
        let key = metric.key();
        if !is_gateable(metric) {
            continue;
        }
        match baseline.metric(&key) {
            Some(base) => {
                let ratio = if base.value.abs() > f64::EPSILON {
                    metric.value / base.value
                } else {
                    f64::NAN
                };
                let noise_pct = metric.stats.cv_pct.max(base.stats.cv_pct);
                let higher = higher_is_better(&metric.unit);
                let delta = ratio - 1.0;
                let verdict = if !ratio.is_finite() {
                    Verdict::Stable
                } else if noise_pct > threshold_pct {
                    Verdict::Unstable
                } else if higher {
                    if delta > threshold {
                        Verdict::Improved
                    } else if delta < -threshold {
                        Verdict::Regressed
                    } else {
                        Verdict::Stable
                    }
                } else if delta < -threshold {
                    Verdict::Improved
                } else if delta > threshold {
                    Verdict::Regressed
                } else {
                    Verdict::Stable
                };

                rows.push(Comparison {
                    key,
                    unit: metric.unit.clone(),
                    baseline: base.value,
                    current: metric.value,
                    ratio,
                    noise_pct,
                    verdict,
                });
            }
            None => rows.push(Comparison {
                key,
                unit: metric.unit.clone(),
                baseline: f64::NAN,
                current: metric.value,
                ratio: f64::NAN,
                noise_pct: metric.stats.cv_pct,
                verdict: Verdict::New,
            }),
        }
    }

    for metric in &baseline.metrics {
        if !is_gateable(metric) {
            continue;
        }
        if current.metric(&metric.key()).is_none() {
            rows.push(Comparison {
                key: metric.key(),
                unit: metric.unit.clone(),
                baseline: metric.value,
                current: f64::NAN,
                ratio: f64::NAN,
                noise_pct: metric.stats.cv_pct,
                verdict: Verdict::Removed,
            });
        }
    }

    rows.sort_by(|a, b| a.key.cmp(&b.key));
    rows
}

/// Human-readable value with a unit chosen for the magnitude.
pub fn format_value(unit: &str, value: f64) -> String {
    if !value.is_finite() {
        return "-".to_string();
    }
    match unit {
        "ns/op" => {
            if value >= 1_000_000.0 {
                format!("{:.2} ms", value / 1_000_000.0)
            } else if value >= 1_000.0 {
                format!("{:.2} us", value / 1_000.0)
            } else {
                format!("{:.1} ns", value)
            }
        }
        "MiB/s" => format!("{:.1} MiB/s", value),
        "bits/byte" => format!("{:.4} bits/byte", value),
        "chi2" => format!("{:.1}", value),
        _ => format!("{:.2} {}", value, unit),
    }
}

pub fn render_markdown(result: &RunResult) -> String {
    let mut out = String::new();
    out.push_str("# CREG benchmark run\n\n");

    out.push_str(&format!("- **Run id**: `{}`\n", result.run.id));
    if let Some(label) = &result.run.label {
        out.push_str(&format!("- **Label**: {}\n", label));
    }
    out.push_str(&format!(
        "- **Profile**: {} · **Started**: {} · **Duration**: {:.1}s\n",
        result.run.profile,
        result.run.started_at,
        result.run.duration_ms as f64 / 1000.0
    ));
    out.push_str(&format!(
        "- **Host**: {} · {} cores · {} MiB RAM\n",
        result
            .run
            .host
            .cpu_model
            .clone()
            .unwrap_or_else(|| "unknown CPU".into()),
        result.run.host.cpus,
        result
            .run
            .host
            .memory_mib
            .map(|m| m.to_string())
            .unwrap_or_else(|| "?".into())
    ));
    out.push_str(&format!(
        "- **Build**: {} · {}\n",
        result.run.host.build_profile,
        result
            .run
            .host
            .rustc
            .clone()
            .unwrap_or_else(|| "rustc unknown".into())
    ));
    out.push_str(&format!(
        "- **Git**: {} @ {} · {} dirty file(s)\n",
        result.run.git.branch.clone().unwrap_or_else(|| "?".into()),
        result
            .run
            .git
            .commit
            .clone()
            .map(|c| c.chars().take(12).collect::<String>())
            .unwrap_or_else(|| "?".into()),
        result
            .run
            .git
            .dirty_files
            .map(|d| d.to_string())
            .unwrap_or_else(|| "?".into())
    ));

    if result.run.host.debug_assertions {
        out.push_str(
            "\n> **Warning**: this was a debug build. Timings are not representative \
             of release performance.\n",
        );
    }

    let mut suites: Vec<&str> = result.metrics.iter().map(|m| m.suite.as_str()).collect();
    suites.sort_unstable();
    suites.dedup();

    for suite in suites {
        out.push_str(&format!("\n## {}\n\n", suite));
        out.push_str("| Metric | mean | median | p95 | CV | throughput | params |\n");
        out.push_str("| --- | ---: | ---: | ---: | ---: | ---: | --- |\n");
        for metric in result.metrics.iter().filter(|m| m.suite == suite) {
            let throughput = metric
                .ops_per_sec
                .map(|ops| format!("{:.0}/s", ops))
                .unwrap_or_else(|| "-".to_string());
            let params = if metric.meta.is_null() {
                String::new()
            } else {
                format!("`{}`", metric.meta)
            };
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {:.1}% | {} | {} |\n",
                metric.name,
                format_value(&metric.unit, metric.value),
                format_value(&metric.unit, metric.stats.median),
                format_value(&metric.unit, metric.stats.p95),
                metric.stats.cv_pct,
                throughput,
                params
            ));
        }
    }

    if !result.checks.is_empty() {
        out.push_str("\n## Correctness checks\n\n");
        out.push_str("| Check | Result | Detail |\n| --- | --- | --- |\n");
        for check in &result.checks {
            out.push_str(&format!(
                "| `{}.{}` | {} | {} |\n",
                check.suite,
                check.name,
                if check.passed { "PASS" } else { "**FAIL**" },
                check.detail
            ));
        }
    }

    if !result.key_strength.is_empty() {
        out.push_str("\n## Key strength (reference parameters)\n\n");
        out.push_str(
            "Published security levels for the primitives this build uses. This is a \
             reference table from the cited standards, not a certification of this \
             build's implementation.\n\n",
        );
        out.push_str("| Algorithm | Key/digest bits | Classical bits | Quantum | Source |\n");
        out.push_str("| --- | ---: | ---: | --- | --- |\n");
        for row in &result.key_strength {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                row.algorithm, row.key_or_digest_bits, row.classical_bits, row.quantum, row.source
            ));
        }
    }

    if !result.models.is_empty() {
        out.push_str("\n## Derived models (estimates, not measurements)\n\n");
        out.push_str("| Model | Value | Assumption |\n| --- | ---: | --- |\n");
        for row in &result.models {
            out.push_str(&format!(
                "| `{}` | {} | {} |\n",
                row.name,
                format_model_value(&row.unit, row.value),
                row.assumption
            ));
        }
    }

    out
}

/// Values that span many orders of magnitude (cracking times) are unreadable in
/// fixed notation, so they get scientific form.
pub fn format_model_value(unit: &str, value: f64) -> String {
    if !value.is_finite() {
        return "-".to_string();
    }
    match unit {
        "years" => {
            if value >= 1e6 {
                format!("{:.2e} years", value)
            } else if value >= 1.0 {
                format!("{:.1} years", value)
            } else {
                format!("{:.3e} years", value)
            }
        }
        "guesses/s" => format!("{:.3e} guesses/s", value),
        _ => format!("{:.3} {}", value, unit),
    }
}

pub fn render_comparison(baseline: &RunResult, current: &RunResult, rows: &[Comparison]) -> String {
    let mut out = String::new();
    out.push_str("# Baseline comparison\n\n");
    out.push_str(&format!(
        "- **Baseline**: `{}` ({} · {})\n",
        baseline.run.id, baseline.run.profile, baseline.run.started_at
    ));
    out.push_str(&format!(
        "- **Current**: `{}` ({} · {})\n\n",
        current.run.id, current.run.profile, current.run.started_at
    ));
    out.push_str("| Metric | Baseline | Current | Change | Noise (CV) | Verdict |\n");
    out.push_str("| --- | ---: | ---: | ---: | ---: | --- |\n");
    for row in rows {
        let change = if row.ratio.is_finite() {
            format!("{:+.1}%", (row.ratio - 1.0) * 100.0)
        } else {
            "-".to_string()
        };
        out.push_str(&format!(
            "| `{}` | {} | {} | {} | {:.1}% | {} |\n",
            row.key,
            format_value(&row.unit, row.baseline),
            format_value(&row.unit, row.current),
            change,
            row.noise_pct,
            row.verdict.as_str()
        ));
    }
    out.push_str(&summary_line(rows));
    out
}

pub fn summary_line(rows: &[Comparison]) -> String {
    let improved = rows
        .iter()
        .filter(|r| r.verdict == Verdict::Improved)
        .count();
    let regressed = rows
        .iter()
        .filter(|r| r.verdict == Verdict::Regressed)
        .count();
    let stable = rows.iter().filter(|r| r.verdict == Verdict::Stable).count();
    let unstable = rows
        .iter()
        .filter(|r| r.verdict == Verdict::Unstable)
        .count();
    format!(
        "\n{} improved · {} regressed · {} stable · {} unstable (noise above the threshold)\n",
        improved, regressed, stable, unstable
    )
}
