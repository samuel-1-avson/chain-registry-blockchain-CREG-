//! Read-only validator concentration check (R-01).
//!
//! Reads the latest certified validator set from
//! `GET /v1/public/validator-set-transitions` and an operator-supplied
//! placement file (`{"<validator id>": {"host": "...", "operator": "..."}}`),
//! then reports how many validators each physical host and each operator
//! holds.
//!
//! Exit codes (`creg validator concentration`):
//! * `0` — no host and no operator reaches `ceil(n/3)`.
//! * `1` — some host or operator reaches `ceil(n/3)`: it can halt the chain.
//! * `2` — some host or operator reaches quorum `floor(2n/3)+1`: it can
//!   finalize alone.
//!
//! This command never reads key material and never contacts anything except
//! the node URL given on the command line.

use std::{collections::BTreeMap, path::Path, time::Duration};

use anyhow::{anyhow, bail, Context, Result};
use reqwest::{Client, Url};
use serde::Deserialize;

/// Public API used when neither `--node-url` nor `CREG_NODE_URL` is set.
const DEFAULT_API: &str = "https://api.testnet.cregnet.dev";

/// Smallest set that can finalize a block: `floor(2n/3) + 1`.
pub fn quorum(n: usize) -> usize {
    2 * n / 3 + 1
}

/// Smallest set that can halt the chain by withholding votes: `ceil(n/3)`.
pub fn halt_threshold(n: usize) -> usize {
    n.div_ceil(3)
}

/// Concentration verdict for a set of `n` validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    CanHalt,
    CanFinalizeAlone,
}

impl Verdict {
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Ok => 0,
            Verdict::CanHalt => 1,
            Verdict::CanFinalizeAlone => 2,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Verdict::Ok => "OK",
            Verdict::CanHalt => "CAN-HALT",
            Verdict::CanFinalizeAlone => "CAN-FINALIZE-ALONE",
        }
    }
}

/// One validator's placement. Roles, never real hostnames or addresses.
#[derive(Debug, Clone, Deserialize)]
pub struct PlacementEntry {
    pub host: String,
    pub operator: String,
}

/// The measured concentration of one validator set.
#[derive(Debug, Clone)]
pub struct ConcentrationReport {
    pub validators: Vec<String>,
    pub per_host: BTreeMap<String, usize>,
    pub per_operator: BTreeMap<String, usize>,
    pub quorum: usize,
    pub halt_threshold: usize,
    pub verdict: Verdict,
}

/// Verdict for the largest host and operator holdings.
pub fn verdict(n: usize, max_host: usize, max_operator: usize) -> Verdict {
    let quorum = quorum(n);
    let halt = halt_threshold(n);
    if max_host >= quorum || max_operator >= quorum {
        Verdict::CanFinalizeAlone
    } else if max_host >= halt || max_operator >= halt {
        Verdict::CanHalt
    } else {
        Verdict::Ok
    }
}

fn count_by(
    placements: &BTreeMap<String, PlacementEntry>,
    key: impl Fn(&PlacementEntry) -> &str,
) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in placements.values() {
        *counts.entry(key(entry).to_string()).or_insert(0) += 1;
    }
    counts
}

/// Builds the report, failing when any validator in the certified set has no
/// placement entry: an unknown host must never be silently treated as "safe".
pub fn build_report(
    validators: &[String],
    placements: &BTreeMap<String, PlacementEntry>,
) -> Result<ConcentrationReport> {
    if validators.is_empty() {
        bail!("the certified validator set is empty; nothing to measure");
    }
    let missing: Vec<&str> = validators
        .iter()
        .map(String::as_str)
        .filter(|id| !placements.contains_key(*id))
        .collect();
    if !missing.is_empty() {
        bail!(
            "placement file has no entry for: {} (add every validator in the certified set)",
            missing.join(", ")
        );
    }
    let per_host = count_by(placements, |entry| entry.host.as_str());
    let per_operator = count_by(placements, |entry| entry.operator.as_str());
    let max_host = per_host.values().copied().max().unwrap_or(0);
    let max_operator = per_operator.values().copied().max().unwrap_or(0);
    Ok(ConcentrationReport {
        validators: validators.to_vec(),
        per_host,
        per_operator,
        quorum: quorum(validators.len()),
        halt_threshold: halt_threshold(validators.len()),
        verdict: verdict(validators.len(), max_host, max_operator),
    })
}

async fn latest_validator_ids(node_url: Option<&str>) -> Result<Vec<String>> {
    let raw = node_url.unwrap_or(DEFAULT_API);
    let base = Url::parse(raw).with_context(|| format!("invalid node URL: {raw}"))?;
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()?;
    let url = base.join("/v1/public/validator-set-transitions")?;
    let response = client
        .get(url.clone())
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?;
    let snapshots: Vec<common::AuthenticatedValidatorSetSnapshot> = response
        .json()
        .await
        .with_context(|| format!("parsing {url}"))?;
    let latest = snapshots
        .last()
        .ok_or_else(|| anyhow!("{url} returned no certified validator-set transitions"))?;
    Ok(latest
        .validators
        .validators
        .iter()
        .map(|validator| validator.id.clone())
        .collect())
}

fn read_placement(path: &Path) -> Result<BTreeMap<String, PlacementEntry>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading placement file {}", path.display()))?;
    let placements: BTreeMap<String, PlacementEntry> = serde_json::from_str(&raw)
        .with_context(|| format!("parsing placement file {}", path.display()))?;
    if placements.is_empty() {
        bail!("placement file {} has no entries", path.display());
    }
    for (id, entry) in &placements {
        if entry.host.trim().is_empty() || entry.operator.trim().is_empty() {
            bail!("placement entry for {id} has an empty host or operator");
        }
    }
    Ok(placements)
}

fn print_report(report: &ConcentrationReport, placements: &BTreeMap<String, PlacementEntry>) {
    let n = report.validators.len();
    println!("Validators in the certified set: {n}");
    println!(
        "  quorum (can finalize alone): {}   halt threshold (can halt): {}",
        report.quorum, report.halt_threshold
    );
    println!("Per host:");
    for (host, count) in &report.per_host {
        let flag = if *count >= report.quorum {
            "  <- can finalize alone"
        } else if *count >= report.halt_threshold {
            "  <- can halt"
        } else {
            ""
        };
        println!("  {host}: {count}{flag}");
    }
    println!("Per operator:");
    for (operator, count) in &report.per_operator {
        let flag = if *count >= report.quorum {
            "  <- can finalize alone"
        } else if *count >= report.halt_threshold {
            "  <- can halt"
        } else {
            ""
        };
        println!("  {operator}: {count}{flag}");
    }
    let extra: Vec<&String> = placements
        .keys()
        .filter(|id| !report.validators.contains(*id))
        .collect();
    if !extra.is_empty() {
        println!(
            "Note: placement entries not in the certified set were ignored: {}",
            extra
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    println!(
        "VERDICT: {} (exit {})",
        report.verdict.label(),
        report.verdict.exit_code()
    );
}

/// Runs the command and returns its exit code (the caller exits with it).
pub async fn run(node_url: Option<&str>, placement: &Path, json: bool) -> Result<i32> {
    let validators = latest_validator_ids(node_url).await?;
    let placements = read_placement(placement)?;
    let report = build_report(&validators, &placements)?;
    if json {
        let value = serde_json::json!({
            "validator_count": report.validators.len(),
            "validators": report.validators,
            "quorum": report.quorum,
            "halt_threshold": report.halt_threshold,
            "per_host": report.per_host,
            "per_operator": report.per_operator,
            "verdict": report.verdict.label(),
            "exit_code": report.verdict.exit_code(),
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        print_report(&report, &placements);
    }
    Ok(report.verdict.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn placements(pairs: &[(&str, &str, &str)]) -> BTreeMap<String, PlacementEntry> {
        pairs
            .iter()
            .map(|(id, host, operator)| {
                (
                    (*id).to_string(),
                    PlacementEntry {
                        host: (*host).to_string(),
                        operator: (*operator).to_string(),
                    },
                )
            })
            .collect()
    }

    fn ids(n: usize) -> Vec<String> {
        (1..=n).map(|index| format!("validator-{index}")).collect()
    }

    #[test]
    fn quorum_and_halt_thresholds_match_pbft_for_four_seven_and_ten() {
        assert_eq!((quorum(4), halt_threshold(4)), (3, 2));
        assert_eq!((quorum(7), halt_threshold(7)), (5, 3));
        assert_eq!((quorum(10), halt_threshold(10)), (7, 4));
    }

    #[test]
    fn verdict_escalates_from_ok_to_halt_to_finalize_alone() {
        assert_eq!(verdict(7, 2, 7), Verdict::CanFinalizeAlone); // operator dimension alone trips it
        assert_eq!(verdict(7, 5, 1), Verdict::CanFinalizeAlone);
        assert_eq!(verdict(7, 3, 1), Verdict::CanHalt);
        assert_eq!(verdict(7, 2, 2), Verdict::Ok);
        assert_eq!(verdict(4, 2, 2), Verdict::CanHalt);
        assert_eq!(verdict(10, 4, 4), Verdict::CanHalt);
        assert_eq!(verdict(10, 3, 3), Verdict::Ok);
    }

    #[test]
    fn exit_codes_are_zero_one_two() {
        assert_eq!(Verdict::Ok.exit_code(), 0);
        assert_eq!(Verdict::CanHalt.exit_code(), 1);
        assert_eq!(Verdict::CanFinalizeAlone.exit_code(), 2);
    }

    #[test]
    fn five_of_seven_on_one_host_can_finalize_alone() {
        let set = ids(7);
        let map = placements(&[
            ("validator-1", "operator-pc", "maintainer"),
            ("validator-2", "operator-pc", "maintainer"),
            ("validator-3", "operator-pc", "maintainer"),
            ("validator-4", "operator-pc", "maintainer"),
            ("validator-5", "operator-pc", "maintainer"),
            ("validator-6", "gcp", "maintainer"),
            ("validator-7", "gcp", "maintainer"),
        ]);
        let report = build_report(&set, &map).expect("report");
        assert_eq!(report.per_host["operator-pc"], 5);
        assert_eq!(report.per_host["gcp"], 2);
        assert_eq!(report.quorum, 5);
        assert_eq!(report.verdict, Verdict::CanFinalizeAlone);
        assert_eq!(report.verdict.exit_code(), 2);
    }

    #[test]
    fn three_of_seven_on_one_host_can_halt() {
        let set = ids(7);
        let map = placements(&[
            ("validator-1", "host-a", "op-a"),
            ("validator-2", "host-a", "op-a"),
            ("validator-3", "host-b", "op-b"),
            ("validator-4", "host-b", "op-b"),
            ("validator-5", "host-c", "op-a"),
            ("validator-6", "host-c", "op-b"),
            ("validator-7", "host-c", "op-c"),
        ]);
        let report = build_report(&set, &map).expect("report");
        // host-c holds 3 (>= halt 3) so the verdict is CAN-HALT, not OK.
        assert_eq!(report.per_host["host-c"], 3);
        assert_eq!(report.verdict, Verdict::CanHalt);
    }

    #[test]
    fn missing_placement_is_an_error_not_a_guess() {
        let set = ids(7);
        let map = placements(&[("validator-1", "operator-pc", "maintainer")]);
        let error = build_report(&set, &map).expect_err("must fail");
        let text = error.to_string();
        assert!(text.contains("validator-2"), "{text}");
        assert!(text.contains("placement file has no entry for"), "{text}");
    }

    #[test]
    fn empty_set_is_an_error() {
        let map = placements(&[("validator-1", "operator-pc", "maintainer")]);
        let empty: Vec<String> = Vec::new();
        assert!(build_report(&empty, &map).is_err());
    }

    #[test]
    fn unknown_placement_entries_do_not_change_the_verdict() {
        let set = ids(4);
        let map = placements(&[
            ("validator-1", "host-a", "op-a"),
            ("validator-2", "host-a", "op-b"),
            ("validator-3", "host-b", "op-a"),
            ("validator-4", "host-b", "op-b"),
            ("validator-9", "host-c", "op-c"),
        ]);
        let report = build_report(&set, &map).expect("report");
        assert_eq!(report.validators.len(), 4);
        assert_eq!(report.per_host["host-a"], 2);
        assert_eq!(report.verdict, Verdict::CanHalt);
    }
}
