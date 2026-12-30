use crate::bundle::AnalysisBundleSet;
use crate::llm::LlmReview;
use crate::reputation::{FinalDecision, ReputationAssessment};
use common::{sha256_hex, DeterministicRiskSummary, Finding, FindingSeverity, PackageId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskBand {
    Low,
    Guarded,
    Elevated,
    High,
    Critical,
}

impl std::fmt::Display for RiskBand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            RiskBand::Low => "low",
            RiskBand::Guarded => "guarded",
            RiskBand::Elevated => "elevated",
            RiskBand::High => "high",
            RiskBand::Critical => "critical",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskDisposition {
    Accept,
    Review,
    Block,
}

impl std::fmt::Display for RiskDisposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            RiskDisposition::Accept => "accept",
            RiskDisposition::Review => "review",
            RiskDisposition::Block => "block",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskSummary {
    pub bundle_set: AnalysisBundleSet,
    pub score: u8,
    pub deterministic_score: u8,
    pub advisory_score: u8,
    pub ensemble_score: u8,
    pub band: RiskBand,
    pub disposition: RiskDisposition,
    pub deterministic_block: bool,
    pub llm_review_recommended: bool,
    pub llm_review_used: bool,
    pub deterministic_findings: usize,
    pub advisory_findings: usize,
    pub critical_findings: usize,
    pub high_findings: usize,
    pub medium_findings: usize,
    pub low_findings: usize,
    pub reputation_delta: i32,
    pub evidence_digest: String,
    pub reasons: Vec<String>,
}

impl RiskSummary {
    pub fn primary_reason(&self) -> String {
        self.reasons.first().cloned().unwrap_or_else(|| {
            format!(
                "Deterministic risk band '{}' (score {})",
                self.band, self.score
            )
        })
    }

    pub fn to_common_summary(&self) -> DeterministicRiskSummary {
        DeterministicRiskSummary {
            score: self.score,
            deterministic_score: self.deterministic_score,
            advisory_score: self.advisory_score,
            band: self.band.to_string(),
            disposition: self.disposition.to_string(),
            deterministic_findings: self.deterministic_findings,
            advisory_findings: self.advisory_findings,
            critical_findings: self.critical_findings,
            high_findings: self.high_findings,
            medium_findings: self.medium_findings,
            low_findings: self.low_findings,
            reasons: self.reasons.clone(),
        }
    }
}

pub struct RiskAggregator {
    block_threshold: u8,
    review_threshold: u8,
    llm_review_threshold: u8,
    /// Whether sandbox evidence counts toward the vote.
    sandbox_enforced: bool,
}

impl Default for RiskAggregator {
    fn default() -> Self {
        Self {
            block_threshold: env_u8("CREG_RISK_BLOCK_THRESHOLD", 85),
            review_threshold: env_u8("CREG_RISK_REVIEW_THRESHOLD", 55),
            llm_review_threshold: env_u8("CREG_RISK_LLM_THRESHOLD", 40),
            sandbox_enforced: crate::sandbox::sandbox_findings_enforced(),
        }
    }
}

impl RiskAggregator {
    #[allow(clippy::too_many_arguments)]
    pub fn summarize(
        &self,
        package: &PackageId,
        findings: &[Finding],
        deterministic_score: f64,
        advisory_score: f64,
        ensemble_score: f64,
        llm_review: Option<&LlmReview>,
        bundle_set: &AnalysisBundleSet,
        reputation: &ReputationAssessment,
    ) -> RiskSummary {
        let deterministic = deterministic_evidence(findings, self.sandbox_enforced);
        let advisory_findings = findings.len().saturating_sub(deterministic.len());
        let allow_testnet_dev_sandbox_bypass = allow_testnet_dev_sandbox_bypass();

        let critical_findings = deterministic
            .iter()
            .filter(|finding| finding.severity == FindingSeverity::Critical)
            .count();
        let high_findings = deterministic
            .iter()
            .filter(|finding| finding.severity == FindingSeverity::High)
            .count();
        let medium_findings = deterministic
            .iter()
            .filter(|finding| finding.severity == FindingSeverity::Medium)
            .count();
        let low_findings = deterministic
            .iter()
            .filter(|finding| finding.severity == FindingSeverity::Low)
            .count();

        let deterministic_score = deterministic_score.round().clamp(0.0, 100.0) as u8;
        let advisory_score = advisory_score.round().clamp(0.0, 100.0) as u8;
        let ensemble_score = ensemble_score.round().clamp(0.0, 100.0) as u8;

        let mut score = i32::from(deterministic_score);
        score += (critical_findings as i32) * 25;
        score += deterministic
            .iter()
            .filter(|finding| {
                finding.severity == FindingSeverity::High
                    && !is_non_blocking_testnet_dev_bypass(
                        finding,
                        allow_testnet_dev_sandbox_bypass,
                    )
            })
            .count() as i32
            * 15;
        score += (medium_findings as i32) * 5;
        score += low_findings as i32;

        if reputation.confidence_delta < 0 {
            score += (-reputation.confidence_delta + 4) / 5;
        } else {
            score -= reputation.confidence_delta / 20;
        }

        let score = score.clamp(0, 100) as u8;
        let deterministic_block = critical_findings > 0 || score >= self.block_threshold;
        let llm_review_used = llm_review.is_some_and(|review| !review.degraded);
        let llm_review_recommended = !llm_review_used
            && deterministic_score.max(advisory_score) >= self.llm_review_threshold;

        let disposition = if deterministic_block {
            RiskDisposition::Block
        } else if score >= self.review_threshold || high_findings > 0 {
            RiskDisposition::Review
        } else {
            RiskDisposition::Accept
        };

        let band = match score {
            0..=19 => RiskBand::Low,
            20..=44 => RiskBand::Guarded,
            45..=69 => RiskBand::Elevated,
            70..=89 => RiskBand::High,
            _ => RiskBand::Critical,
        };

        let reasons = build_reasons(&deterministic, reputation.confidence_delta);

        RiskSummary {
            bundle_set: bundle_set.clone(),
            score,
            deterministic_score,
            advisory_score,
            ensemble_score,
            band,
            disposition,
            deterministic_block,
            llm_review_recommended,
            llm_review_used,
            deterministic_findings: deterministic.len(),
            advisory_findings,
            critical_findings,
            high_findings,
            medium_findings,
            low_findings,
            reputation_delta: reputation.confidence_delta,
            evidence_digest: build_evidence_digest(
                package,
                &deterministic,
                bundle_set,
                reputation.confidence_delta,
                deterministic_score,
            ),
            reasons,
        }
    }

    pub fn decide(&self, summary: &RiskSummary) -> FinalDecision {
        match summary.disposition {
            RiskDisposition::Block => FinalDecision::Reject {
                reason: summary.primary_reason(),
                confidence: summary.score.max(70),
            },
            RiskDisposition::Review => FinalDecision::ApproveWithWarning {
                warning: format!(
                    "Deterministic risk band '{}' (score {}) requires review: {}",
                    summary.band,
                    summary.score,
                    summary.primary_reason()
                ),
                confidence: (90u8).saturating_sub(summary.score / 2).max(20),
            },
            RiskDisposition::Accept => FinalDecision::Approve {
                confidence: (95u8).saturating_sub(summary.score / 2).max(35),
            },
        }
    }
}

fn env_u8(key: &str, default: u8) -> u8 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.parse::<u8>().ok())
        .unwrap_or(default)
}

fn env_truthy(key: &str) -> bool {
    common::parse_env_bool(key)
}

fn allow_testnet_dev_sandbox_bypass() -> bool {
    env_truthy("CREG_TESTNET") && !env_truthy("CREG_PRODUCTION")
}

fn is_non_blocking_testnet_dev_bypass(
    finding: &Finding,
    allow_testnet_dev_sandbox_bypass: bool,
) -> bool {
    allow_testnet_dev_sandbox_bypass && finding.id == "SB012"
}

fn is_deterministic_finding(id: &str, sandbox_enforced: bool) -> bool {
    if id.starts_with("OSV") {
        return id == "OSV002" && ml_validator::osv_block_critical_enabled();
    }
    !matches!(
        id,
        "SA011" | "SA012" | "SB010" | "SB012" | "SB013" | "DF005" | "DF006" | "DF007"
    ) && !id.starts_with("LLM")
        && !id.starts_with("AI-")
        && (sandbox_enforced || !crate::sandbox::is_sandbox_evidence(id))
}

/// The findings that count toward the vote.
///
/// Sandbox evidence is reduced to one finding per id, keeping the most severe:
/// how often a run records a violation depends on timing, and the score and
/// the evidence digest must not.
fn deterministic_evidence(findings: &[Finding], sandbox_enforced: bool) -> Vec<&Finding> {
    let mut evidence: Vec<&Finding> = Vec::new();
    let mut sandbox_evidence: BTreeMap<&str, &Finding> = BTreeMap::new();
    for finding in findings {
        if !is_deterministic_finding(&finding.id, sandbox_enforced) {
            continue;
        }
        if !crate::sandbox::is_sandbox_evidence(&finding.id) {
            evidence.push(finding);
            continue;
        }
        let kept = sandbox_evidence.entry(&finding.id).or_insert(finding);
        if severity_rank(finding.severity) > severity_rank(kept.severity) {
            *kept = finding;
        }
    }
    evidence.extend(sandbox_evidence.into_values());
    evidence
}

fn build_reasons(findings: &[&Finding], reputation_delta: i32) -> Vec<String> {
    let mut ordered: Vec<&Finding> = findings.to_vec();
    ordered.sort_by_key(|finding| {
        (
            std::cmp::Reverse(severity_rank(finding.severity)),
            finding.id.as_str(),
            finding.file.as_str(),
            finding.line.unwrap_or(0),
        )
    });

    let mut reasons: Vec<String> = ordered
        .into_iter()
        .take(5)
        .map(|finding| format!("[{}] {}", finding.id, finding.title))
        .collect();

    if reputation_delta < 0 {
        reasons.push(format!(
            "Publisher reputation delta {} increases deterministic risk",
            reputation_delta
        ));
    }

    if reasons.is_empty() {
        reasons.push("No deterministic blockers detected".to_string());
    }

    reasons
}

fn severity_rank(severity: FindingSeverity) -> u8 {
    match severity {
        FindingSeverity::Critical => 4,
        FindingSeverity::High => 3,
        FindingSeverity::Medium => 2,
        FindingSeverity::Low => 1,
    }
}

fn build_evidence_digest(
    package: &PackageId,
    findings: &[&Finding],
    bundle_set: &AnalysisBundleSet,
    reputation_delta: i32,
    deterministic_score: u8,
) -> String {
    let mut evidence_items: Vec<String> = findings
        .iter()
        .map(|finding| {
            format!(
                "{}|{:?}|{}|{}|{}",
                finding.id,
                finding.severity,
                finding.file,
                finding.line.unwrap_or(0),
                finding.title
            )
        })
        .collect();
    evidence_items.sort_unstable();

    let digest_input = [
        package.canonical(),
        bundle_set.policy_bundle_id.clone(),
        bundle_set.feature_schema_id.clone(),
        bundle_set.expert_bundle_id.clone(),
        bundle_set.embedding_model_id.clone(),
        bundle_set.index_epoch.clone(),
        bundle_set.threshold_profile_id.clone(),
        bundle_set.osv_snapshot_epoch.clone(),
        reputation_delta.to_string(),
        deterministic_score.to_string(),
        evidence_items.join("||"),
    ]
    .join("::");

    sha256_hex(digest_input.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::LazyLock<std::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(()));

    fn finding(id: &str, severity: FindingSeverity) -> Finding {
        Finding {
            id: id.to_string(),
            title: format!("{} title", id),
            severity,
            description: String::new(),
            file: "file.rs".into(),
            line: None,
        }
    }

    fn reputation(delta: i32) -> ReputationAssessment {
        ReputationAssessment {
            confidence_delta: delta,
            publisher_pubkey: "pubkey".into(),
            notes: Vec::new(),
            revoked_pgp_fps: Vec::new(),
        }
    }

    #[test]
    fn critical_static_finding_blocks() {
        let aggregator = RiskAggregator::default();
        let summary = aggregator.summarize(
            &PackageId::new("npm", "pkg", "1.0.0"),
            &[finding("SA001", FindingSeverity::Critical)],
            75.0,
            0.0,
            25.0,
            None,
            &AnalysisBundleSet::default(),
            &reputation(0),
        );

        assert!(summary.deterministic_block);
        assert_eq!(summary.disposition, RiskDisposition::Block);
    }

    #[test]
    fn llm_only_findings_do_not_create_deterministic_block() {
        let aggregator = RiskAggregator::default();
        let summary = aggregator.summarize(
            &PackageId::new("npm", "pkg", "1.0.0"),
            &[finding("LLM000", FindingSeverity::Critical)],
            0.0,
            90.0,
            10.0,
            None,
            &AnalysisBundleSet::default(),
            &reputation(0),
        );

        assert!(!summary.deterministic_block);
        assert_eq!(summary.deterministic_findings, 0);
        assert_eq!(summary.advisory_findings, 1);
        assert_eq!(summary.disposition, RiskDisposition::Accept);
        assert!(summary.llm_review_recommended);
    }

    #[test]
    fn snippet_llm_static_finding_is_treated_as_advisory() {
        let aggregator = RiskAggregator::default();
        let summary = aggregator.summarize(
            &PackageId::new("npm", "pkg", "1.0.0"),
            &[finding("SA011", FindingSeverity::Critical)],
            0.0,
            90.0,
            15.0,
            None,
            &AnalysisBundleSet::default(),
            &reputation(0),
        );

        assert_eq!(summary.deterministic_findings, 0);
        assert_eq!(summary.advisory_findings, 1);
    }

    #[test]
    fn osv_findings_are_advisory_not_deterministic() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("CREG_OSV_BLOCK_CRITICAL");
        std::env::remove_var("CREG_OSV_CONSENSUS");

        let aggregator = RiskAggregator::default();
        let summary = aggregator.summarize(
            &PackageId::new("npm", "pkg", "1.0.0"),
            &[finding("OSV003", FindingSeverity::High)],
            0.0,
            0.0,
            65.0,
            None,
            &AnalysisBundleSet::default(),
            &reputation(0),
        );

        assert!(!summary.deterministic_block);
        assert_eq!(summary.deterministic_findings, 0);
        assert_eq!(summary.advisory_findings, 1);
    }

    #[test]
    fn osv002_blocks_when_block_critical_enabled() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("CREG_OSV_CONSENSUS", "true");
        std::env::set_var("CREG_OSV_BLOCK_CRITICAL", "true");

        let aggregator = RiskAggregator::default();
        let summary = aggregator.summarize(
            &PackageId::new("npm", "pkg", "1.0.0"),
            &[finding("OSV002", FindingSeverity::Critical)],
            0.0,
            90.0,
            15.0,
            None,
            &AnalysisBundleSet::default(),
            &reputation(0),
        );

        assert!(summary.deterministic_block);
        assert_eq!(summary.deterministic_findings, 1);
        assert_eq!(summary.disposition, RiskDisposition::Block);

        std::env::remove_var("CREG_OSV_BLOCK_CRITICAL");
        std::env::remove_var("CREG_OSV_CONSENSUS");
    }

    #[test]
    fn negative_reputation_can_force_review() {
        let aggregator = RiskAggregator::default();
        let summary = aggregator.summarize(
            &PackageId::new("npm", "pkg", "1.0.0"),
            &[finding("SA005", FindingSeverity::Low)],
            54.0,
            0.0,
            54.0,
            None,
            &AnalysisBundleSet::default(),
            &reputation(-40),
        );

        assert_eq!(summary.disposition, RiskDisposition::Review);
    }

    #[test]
    fn testnet_dev_sandbox_bypass_requires_review_not_block() {
        let _env_lock = ENV_LOCK.lock().unwrap();
        let old_testnet = std::env::var("CREG_TESTNET").ok();
        let old_production = std::env::var("CREG_PRODUCTION").ok();

        std::env::set_var("CREG_TESTNET", "true");
        std::env::remove_var("CREG_PRODUCTION");

        let aggregator = RiskAggregator::default();
        let summary = aggregator.summarize(
            &PackageId::new("npm", "pkg", "1.0.0"),
            &[finding("SB012", FindingSeverity::High)],
            75.0,
            0.0,
            75.0,
            None,
            &AnalysisBundleSet::default(),
            &reputation(0),
        );

        match old_testnet {
            Some(value) => std::env::set_var("CREG_TESTNET", value),
            None => std::env::remove_var("CREG_TESTNET"),
        }
        match old_production {
            Some(value) => std::env::set_var("CREG_PRODUCTION", value),
            None => std::env::remove_var("CREG_PRODUCTION"),
        }

        assert!(!summary.deterministic_block);
        assert_eq!(summary.disposition, RiskDisposition::Review);
    }

    #[test]
    fn sandbox_engine_findings_and_advisory_scores_do_not_perturb_evidence_digest() {
        let _guard = ENV_LOCK.lock().unwrap();
        let aggregator = RiskAggregator::default();
        let pkg = PackageId::new("npm", "pkg", "1.0.0");
        let bundles = AnalysisBundleSet::default();
        let base_findings = vec![finding("SA005", FindingSeverity::Low)];
        let base = aggregator.summarize(
            &pkg,
            &base_findings,
            12.0,
            5.0,
            10.0,
            None,
            &bundles,
            &reputation(0),
        );

        let mixed_findings = vec![
            finding("SA005", FindingSeverity::Low),
            finding("SB010", FindingSeverity::Medium),
            finding("SB012", FindingSeverity::High),
            finding("SB013", FindingSeverity::Low),
            finding("DF005", FindingSeverity::High),
            finding("LLM001", FindingSeverity::High),
        ];
        let mixed = aggregator.summarize(
            &pkg,
            &mixed_findings,
            12.0,
            95.0,
            85.0,
            None,
            &bundles,
            &reputation(0),
        );

        assert_eq!(base.evidence_digest, mixed.evidence_digest);
        assert_eq!(base.disposition, mixed.disposition);
        assert_eq!(base.score, mixed.score);
        assert_eq!(base.band, mixed.band);
    }

    /// While sandbox findings are advisory (no enforcing policy bundle), real
    /// kernel-behaviour telemetry cannot block a package or split the
    /// evidence digest between validators (implementation plan, section 2).
    #[test]
    fn advisory_sandbox_findings_do_not_block_or_change_the_evidence_digest() {
        let _guard = ENV_LOCK.lock().unwrap();
        assert!(!crate::sandbox::sandbox_findings_enforced());
        let aggregator = RiskAggregator::default();
        let pkg = PackageId::new("npm", "pkg", "1.0.0");
        let bundles = AnalysisBundleSet::default();
        let base_findings = vec![finding("SA005", FindingSeverity::Low)];
        let base = aggregator.summarize(
            &pkg,
            &base_findings,
            12.0,
            5.0,
            10.0,
            None,
            &bundles,
            &reputation(0),
        );

        let with_sandbox = vec![
            finding("SA005", FindingSeverity::Low),
            finding("KB-SECCOMP-VIOLATION", FindingSeverity::Critical),
            finding("KB-CANARY-EXFIL", FindingSeverity::Critical),
            finding("SB-ENGINE-FAILED", FindingSeverity::High),
            finding("SB-OUTPUT-FLOOD", FindingSeverity::Medium),
        ];
        let summary = aggregator.summarize(
            &pkg,
            &with_sandbox,
            12.0,
            5.0,
            10.0,
            None,
            &bundles,
            &reputation(0),
        );

        assert_eq!(base.evidence_digest, summary.evidence_digest);
        assert_eq!(base.disposition, summary.disposition);
        assert_eq!(base.score, summary.score);
        assert!(!summary.deterministic_block);
        assert_eq!(summary.critical_findings, 0);
        assert_eq!(summary.advisory_findings, 4);

        // Non-sandbox findings are unaffected by the gate.
        assert!(!crate::sandbox::is_shadow_sandbox_finding("SA001"));
        assert!(!crate::sandbox::is_shadow_sandbox_finding("SB006"));
        assert!(crate::sandbox::is_shadow_sandbox_finding("KB-FS-PERSIST"));
    }

    fn summarize(aggregator: &RiskAggregator, findings: &[Finding], score: f64) -> RiskSummary {
        aggregator.summarize(
            &PackageId::new("npm", "pkg", "1.0.0"),
            findings,
            score,
            0.0,
            0.0,
            None,
            &AnalysisBundleSet::default(),
            &reputation(0),
        )
    }

    /// HI-12: `DF004` reports a host the sandbox saw at run time, so it is as
    /// run-dependent as `KB-NET-UNDECLARED` and must stay advisory with it.
    #[test]
    fn hosts_seen_only_in_an_advisory_sandbox_do_not_change_the_vote() {
        let _guard = ENV_LOCK.lock().unwrap();
        let package = PackageId::new("npm", "pkg", "1.0.0");
        let manifest = common::PackageManifest::default();
        let vote = |observed: Vec<String>| {
            let sandbox = crate::sandbox::SandboxResult {
                findings: vec![],
                observed_network_hosts: observed,
                observed_fs_writes: vec![],
                observed_process_spawns: vec![],
                kernel_graph: None,
                metrics: crate::sandbox::SandboxMetrics {
                    engine_used: "nsjail".into(),
                    wall_time_ms: 0,
                    exit_code: 0,
                    observations_count: 0,
                    findings_count: 0,
                },
            };
            let mut report = crate::report::ValidationReport::new(package.clone());
            report.apply_diff(crate::diff::analyze(&manifest, &sandbox, None, None));
            let summary = summarize(
                &RiskAggregator::default(),
                &report.findings,
                report.deterministic_score,
            );
            (report.findings.len(), summary)
        };

        let (_, quiet) = vote(vec![]);
        let (reported, contacted) = vote(vec!["203.0.113.9".into()]);

        assert_eq!(reported, 1, "the observation is still reported");
        assert_eq!(contacted.advisory_findings, 1);
        assert_eq!(quiet.evidence_digest, contacted.evidence_digest);
        assert_eq!(quiet.band, contacted.band);
        assert_eq!(quiet.disposition, contacted.disposition);
    }

    /// HI-12: under a bundle that enforces sandbox evidence, how often or in
    /// which order a run recorded a violation must not split the vote.
    #[test]
    fn repeated_sandbox_violations_count_once_when_enforced() {
        let _guard = ENV_LOCK.lock().unwrap();
        let aggregator = RiskAggregator {
            sandbox_enforced: true,
            ..RiskAggregator::default()
        };
        let one_run = [
            finding("KB-NET-UNDECLARED", FindingSeverity::High),
            finding("KB-CANARY-READ", FindingSeverity::High),
        ];
        let other_run = [
            finding("KB-CANARY-READ", FindingSeverity::High),
            finding("KB-NET-UNDECLARED", FindingSeverity::Medium),
            finding("KB-NET-UNDECLARED", FindingSeverity::High),
            finding("KB-NET-UNDECLARED", FindingSeverity::High),
            finding("KB-CANARY-READ", FindingSeverity::High),
        ];

        let first = summarize(&aggregator, &one_run, 75.0);
        let second = summarize(&aggregator, &other_run, 75.0);

        assert_eq!(first.evidence_digest, second.evidence_digest);
        assert_eq!(first.score, second.score);
        assert_eq!(first.band, second.band);
        assert_eq!(first.disposition, second.disposition);

        // A malicious violation still blocks, and different violations are
        // still different evidence.
        let malicious = summarize(
            &aggregator,
            &[finding("KB-CANARY-EXFIL", FindingSeverity::Critical)],
            100.0,
        );
        assert_eq!(malicious.disposition, RiskDisposition::Block);
        assert_ne!(malicious.evidence_digest, first.evidence_digest);

        // Repeated static evidence is deterministic and keeps its weight.
        let once = summarize(
            &aggregator,
            &[finding("SA005", FindingSeverity::Medium)],
            50.0,
        );
        let twice = summarize(
            &aggregator,
            &[
                finding("SA005", FindingSeverity::Medium),
                finding("SA005", FindingSeverity::Medium),
            ],
            50.0,
        );
        assert_ne!(once.evidence_digest, twice.evidence_digest);
    }
}
