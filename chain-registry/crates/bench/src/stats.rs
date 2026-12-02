//! Sample statistics for benchmark results.
//!
//! Every timed benchmark records one value per sample (already normalised to
//! per-operation nanoseconds), then [`summarize`] reduces it. Mean alone hides
//! GC pauses, OS scheduler noise and thermal throttling, so results carry the
//! median, p95 and coefficient of variation as well.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    /// Number of samples.
    pub n: usize,
    /// Arithmetic mean.
    pub mean: f64,
    /// 50th percentile.
    pub median: f64,
    /// 95th percentile.
    pub p95: f64,
    pub min: f64,
    pub max: f64,
    /// Sample standard deviation (n-1).
    pub stddev: f64,
    /// stddev / mean * 100 — the noise indicator to check before trusting a delta.
    pub cv_pct: f64,
}

pub fn summarize(values: &[f64]) -> Stats {
    if values.is_empty() {
        return Stats::default();
    }

    let mut sorted: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return Stats::default();
    }
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let n = sorted.len();
    let mean = sorted.iter().sum::<f64>() / n as f64;
    let stddev = if n > 1 {
        let variance = sorted.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1) as f64;
        variance.sqrt()
    } else {
        0.0
    };

    Stats {
        n,
        mean,
        median: percentile_sorted(&sorted, 50.0),
        p95: percentile_sorted(&sorted, 95.0),
        min: sorted[0],
        max: sorted[n - 1],
        stddev,
        cv_pct: if mean > 0.0 {
            stddev / mean * 100.0
        } else {
            0.0
        },
    }
}

/// Linear-interpolated percentile over an already sorted slice.
fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    match sorted.len() {
        0 => 0.0,
        1 => sorted[0],
        n => {
            let rank = (p / 100.0) * (n - 1) as f64;
            let lower = rank.floor() as usize;
            let upper = rank.ceil() as usize;
            if lower == upper {
                sorted[lower]
            } else {
                let frac = rank - lower as f64;
                sorted[lower] * (1.0 - frac) + sorted[upper] * frac
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mean_and_percentiles_are_stable() {
        let s = summarize(&[1.0, 2.0, 3.0, 4.0, 5.0]);
        assert_eq!(s.n, 5);
        assert_eq!(s.mean, 3.0);
        assert_eq!(s.median, 3.0);
        assert_eq!(s.min, 1.0);
        assert_eq!(s.max, 5.0);
        assert!((s.p95 - 4.8).abs() < 1e-9);
    }

    #[test]
    fn empty_input_is_the_default() {
        assert_eq!(summarize(&[]), Stats::default());
    }

    #[test]
    fn single_sample_has_zero_spread() {
        let s = summarize(&[42.0]);
        assert_eq!(s.stddev, 0.0);
        assert_eq!(s.cv_pct, 0.0);
        assert_eq!(s.p95, 42.0);
    }

    #[test]
    fn order_does_not_matter() {
        let a = summarize(&[9.0, 1.0, 5.0, 3.0, 7.0]);
        let b = summarize(&[1.0, 3.0, 5.0, 7.0, 9.0]);
        assert_eq!(a, b);
    }
}
