// crates/validator/src/lib.rs
// Mechanical consensus validator — runs all pipeline stages and returns a
// signed vote to the consensus engine.
//
// Pipeline stages (in order):
//   Stage 1 — Static Analysis    (static_analysis.rs)
//   Stage 2 — Behavioral Sandbox (sandbox.rs)
//   Stage 3 — Differential Diff  (diff.rs)
//   Stage 4 — LLM-Assisted Review(llm.rs)  ← deep semantic scan
//   Stage 5 — PGP Verification   (pgp.rs)
//   Stage 6 — Publisher Reputation(reputation.rs)
//   [AAA]   — External AI Auditor (opt-in, post-rejection only)

pub mod ai_agent;
pub mod bundle;
pub mod diff;
pub mod intelligence;
pub mod ipfs_fetch;
pub mod kernel_sandbox;
pub mod llm;
pub mod manifest_audit;
pub mod pgp;
pub mod report;
pub mod reputation;
pub mod risk;
pub mod sandbox;
pub mod sandbox_backend;
pub mod static_analysis;
pub mod typosquat;
pub mod wasm_sandbox;

use anyhow::Result;
use common::{Finding, PublishRequest, ValidatorVote};
use report::{AuditProof, ValidationReport};
use reputation::{assess_publisher_from_snapshot, FinalDecision, PublisherReputationSnapshot};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ValidationResult {
    pub vote: ValidatorVote,
    pub pgp_fingerprint: Option<String>,
    pub findings: Vec<Finding>,
    pub analysis_bundles: bundle::AnalysisBundleSet,
    pub deterministic_risk: risk::RiskSummary,
    /// Scanner version that actually ran (must be `degraded-*` when the scan
    /// timed out or failed so quorum filters exclude the vote).
    pub ml_model_version: String,
    /// Quantized Class C vote for `creg-vote-v4` (ADR-018/ADR-019), present
    /// only when the Layer 4 agent ran for real (not off, not shadow mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_vote: Option<common::SemanticVoteV4>,
}

/// Quantized semantic vote from a Layer 4 agent report: disposition, model
/// family and verified finding digests only (no prose). `None` for shadow
/// runs, agent-off runs and reports without a model family.
pub fn semantic_vote_from_agent(
    report: &ai_agent::AgentInvestigationReport,
) -> Option<common::SemanticVoteV4> {
    if report.shadow_mode || report.mode == ai_agent::AgentMode::Off {
        return None;
    }
    let disposition = match report.disposition {
        ai_agent::SemanticDisposition::Approve => common::SemanticDispositionV4::Approve,
        ai_agent::SemanticDisposition::QuarantineReview => {
            common::SemanticDispositionV4::QuarantineReview
        }
        ai_agent::SemanticDisposition::Reject => common::SemanticDispositionV4::Reject,
    };
    let finding_digests = report
        .semantic_findings
        .iter()
        .filter(|finding| finding.excerpt_verified)
        .map(|finding| finding.excerpt_sha256.trim().to_ascii_lowercase())
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
        .take(common::MAX_SEMANTIC_FINDING_DIGESTS)
        .collect();
    let vote = common::SemanticVoteV4 {
        disposition,
        model_family: report.model_family_used.trim().to_ascii_lowercase(),
        finding_digests,
    };
    vote.validate().ok().map(|_| vote)
}

/// Run all validator pipeline stages and produce a signed vote.
///
/// `prev_manifest` — manifest from the previous verified version of this
/// package, used by the diff stage to detect permission escalation.
///
/// `prev_sandbox` — sandbox result from the previous verified version, used
/// by the diff stage to detect runtime behavioral changes (DF005–DF007).
/// Pass `None` for the first publish of a package.
pub async fn validate_package(
    req: &PublishRequest,
    tarball: &[u8],
    privkey: &str,
    prev_manifest: Option<&common::PackageManifest>,
    prev_sandbox: Option<&sandbox::SandboxResult>,
) -> Result<ValidationResult> {
    validate_package_with_reputation(req, tarball, privkey, prev_manifest, prev_sandbox, None).await
}

/// Run all validator pipeline stages using the legacy in-process backend.
///
/// Public validators should call [`validate_package_with_backend`] with a
/// `Zone3IpcBackend`; this wrapper keeps test/dev and existing callers source
/// compatible during the P4 rollout.
pub async fn validate_package_with_reputation(
    req: &PublishRequest,
    tarball: &[u8],
    privkey: &str,
    prev_manifest: Option<&common::PackageManifest>,
    prev_sandbox: Option<&sandbox::SandboxResult>,
    reputation_snapshot: Option<&PublisherReputationSnapshot>,
) -> Result<ValidationResult> {
    let backend = sandbox_backend::backend_from_env()?;
    validate_package_with_backend(
        req,
        tarball,
        privkey,
        prev_manifest,
        prev_sandbox,
        reputation_snapshot,
        &*backend,
    )
    .await
}

/// Run all validator pipeline stages with an explicit Stage 2 backend.
pub async fn validate_package_with_backend(
    req: &PublishRequest,
    tarball: &[u8],
    _privkey: &str,
    prev_manifest: Option<&common::PackageManifest>,
    prev_sandbox: Option<&sandbox::SandboxResult>,
    reputation_snapshot: Option<&PublisherReputationSnapshot>,
    sandbox_backend: &dyn sandbox_backend::SandboxBackend,
) -> Result<ValidationResult> {
    let canonical = req.id.canonical();
    tracing::info!("Starting validator pipeline for {}", canonical);

    // Offline pinned typosquat baseline/snapshot and on-chain reputation only
    // (zero live HTTP calls on consensus path; VNA-20).
    let static_result =
        static_analysis::run_for_package(Some(&req.id), tarball, &req.manifest).await?;
    let ast_index = static_result.ast_index.clone();
    let binary_report = static_result.binary_report.clone();
    let rep = assess_publisher_from_snapshot(&req.publisher_pubkey, reputation_snapshot);

    let mut report = ValidationReport::new(req.id.clone());
    report.apply_static(static_result);

    // ── Stage 2 — Behavioral Sandbox ─────────────────────────────────────────
    let sandbox_result = sandbox_backend.run(&req.id, tarball, &req.manifest).await?;
    let initial_kernel_graph = sandbox_result.kernel_graph.clone();
    report.apply_sandbox(sandbox_result.clone());

    // Persist result for the next version's diff stage. This covers the common
    // case where the same node processes consecutive versions of a package.
    sandbox::store_result(&canonical, &sandbox_result);

    // ── Stage 3 — Differential Analysis ──────────────────────────────────────
    // prev_sandbox supplies the previous version's runtime observations so that
    // DF005 (new network host), DF006 (new fs write), and DF007 (new process
    // spawn) can fire. Without it these three findings are silently skipped.
    let diff_result = diff::analyze(&req.manifest, &sandbox_result, prev_manifest, prev_sandbox);
    report.apply_diff(diff_result);

    // ── Stage 4 — LLM-Assisted Review ────────────────────────────────────────
    // Performs deep semantic analysis: Shannon entropy scanning across all files,
    // per-file LLM analysis of high-risk and high-entropy content, and a holistic
    // package summary with an overall maliciousness score and risk tier.
    //
    // When CREG_LLM_ENABLED=true the review runs using the configured provider
    // chain (Anthropic → OpenAI → OpenRouter → Ollama). When disabled, the stage
    // returns a degraded result that still carries entropy data.
    //
    // LLM findings are integrated into the report via apply_llm():
    //   - Per-file findings (LLM001, LLM002, …) with severity and description
    //   - A summary finding (LLM000) when score ≥ 60
    //   - Entropy alerts (LLM-ENT) for high-entropy files
    //   - A skip notice (LLM-SKIP) when the stage is disabled
    tracing::info!("[{}] Stage 4 — LLM-assisted review", canonical);
    let llm_review = llm::review_package_with_context(
        tarball,
        &req.id,
        &req.manifest,
        &report.findings,
        &req.content_hash,
        ast_index.as_ref(),
        binary_report.as_ref(),
        initial_kernel_graph.as_ref(),
        prev_manifest,
        prev_sandbox,
        &report.analysis_bundles.policy_bundle_id,
    )
    .await;
    report.apply_llm(llm_review);

    // ── Stage 5 — Web-of-Trust PGP Verification ──────────────────────────────
    let mut pgp_fingerprint = None;
    if let (Some(sig_hex), Some(pubk_hex)) = (&req.pgp_signature, &req.pgp_public_key) {
        if let (Ok(sig_bytes), Ok(pubk_bytes)) = (hex::decode(sig_hex), hex::decode(pubk_hex)) {
            let pgp_res = pgp::verify_signature(tarball, &sig_bytes, &pubk_bytes);
            pgp_fingerprint = pgp_res.fingerprint.clone();
            report.apply_pgp(pgp_res);
        }
    }

    for note in &rep.notes {
        tracing::debug!("[{}] rep: {}", canonical, note);
    }

    // ── PGP key revocation check ──────────────────────────────────────────────
    // A publisher may have revoked their PGP key after it was compromised.
    // The revocation list is stored on-chain in the publisher's reputation record
    // and checked here after the signature has been cryptographically verified.
    // A revoked-key signature is treated as Critical even if the crypto is valid.
    if let Some(fp) = &pgp_fingerprint {
        if rep
            .revoked_pgp_fps
            .iter()
            .any(|r| r.eq_ignore_ascii_case(fp))
        {
            tracing::warn!(
                "[{}] PGP fingerprint {} is in publisher's revocation list",
                canonical,
                &fp[..fp.len().min(16)]
            );
            report.findings.push(Finding {
                id: "PGP004".into(),
                title: "Revoked PGP key used for signing".into(),
                severity: common::FindingSeverity::Critical,
                description: format!(
                    "Package was signed with PGP key {} which the publisher has declared revoked. \
                     This key may have been compromised. Reject until re-signed with a valid key.",
                    fp
                ),
                file: "pgp".into(),
                line: None,
            });
        }
    }

    // ── Deterministic risk aggregation ───────────────────────────────────────
    let risk_aggregator = risk::RiskAggregator::default();
    let deterministic_risk = risk_aggregator.summarize(
        &req.id,
        &report.findings,
        report.deterministic_score,
        report.advisory_score,
        report.ensemble_score,
        report.llm_review.as_ref(),
        &report.analysis_bundles,
        &rep,
    );
    tracing::info!(
        "[{}] Deterministic risk {} score={} disposition={} digest={}",
        canonical,
        deterministic_risk.band,
        deterministic_risk.score,
        deterministic_risk.disposition,
        &deterministic_risk.evidence_digest[..deterministic_risk.evidence_digest.len().min(12)]
    );
    report.record_deterministic_risk(deterministic_risk.clone());

    let mut decision = risk_aggregator.decide(&deterministic_risk);

    // ── AAA (Automated AI Auditor) Stage ──────────────────────────────────────
    // Only runs when CREG_AAA_ENABLED=true is explicitly set. The AAA auditor
    // is an external service that may not be deployed — calling it unconditionally
    // causes silent failures.
    let aaa_enabled = common::parse_env_bool("CREG_AAA_ENABLED");

    if decision.is_reject() && aaa_enabled {
        tracing::info!("[{}] Triggering Automated AI Audit (AAA)...", canonical);
        match aaa_audit(&report, req).await {
            Ok(proof) => {
                // Cryptographically verify the AAA proof before honouring it.
                // Operator must pin the trusted auditor pubkey via CREG_AAA_PUBKEY.
                // The signed message binds canonical || content_hash || verdict
                // so a leaked "cleared" signature cannot be replayed against a
                // different package or version.
                match verify_aaa_proof(&proof, &canonical, &req.content_hash) {
                    Ok(()) if proof.verdict == "cleared" => {
                        report.aaa_verdict = Some(proof);
                        decision = FinalDecision::Approve { confidence: 85 };
                        tracing::info!(
                            "[{}] AAA cleared the package with a signed proof",
                            canonical
                        );
                    }
                    Ok(()) => {
                        tracing::warn!(
                            "[{}] AAA returned verdict='{}' — rejection stands",
                            canonical,
                            proof.verdict
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            "[{}] AAA proof verification failed: {} — rejection stands",
                            canonical,
                            e
                        );
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    "[{}] AAA audit failed: {} — original rejection stands",
                    canonical,
                    e
                );
            }
        }
    } else if decision.is_reject() {
        tracing::debug!(
            "[{}] AAA is not enabled (set CREG_AAA_ENABLED=true to activate)",
            canonical
        );
    }

    let vote = if decision.is_reject() {
        let base = decision
            .reject_reason()
            .unwrap_or("Validation failed")
            .to_string();
        let detail = if report.has_critical_findings() {
            format!("{}; {}", base, report.critical_finding_summary())
        } else {
            base
        };
        tracing::warn!("[{}] REJECT — {}", canonical, detail);
        ValidatorVote::Reject { reason: detail }
    } else {
        if let reputation::FinalDecision::ApproveWithWarning { warning, .. } = &decision {
            tracing::warn!("[{}] APPROVE WITH WARNING — {}", canonical, warning);
        } else {
            tracing::info!("[{}] APPROVE", canonical);
        }
        ValidatorVote::Approve
    };

    let semantic_vote = report
        .llm_review
        .as_ref()
        .and_then(|review| review.agent_report.as_ref())
        .and_then(semantic_vote_from_agent);
    Ok(ValidationResult {
        vote,
        pgp_fingerprint,
        findings: report.findings,
        analysis_bundles: report.analysis_bundles,
        deterministic_risk,
        ml_model_version: report.ml_model_version,
        semantic_vote,
    })
}

/// Domain tag for the AAA signature format. Bumping this invalidates all
/// previously-issued auditor signatures.
const AAA_MESSAGE_DOMAIN: &str = "creg-aaa-v1";

/// Verify an AAA proof against the pinned auditor public key (env
/// `CREG_AAA_PUBKEY`, hex-encoded Ed25519). Binds the signature to the
/// canonical package id, the content hash, and the verdict so it cannot be
/// replayed across packages or versions.
fn verify_aaa_proof(proof: &AuditProof, canonical: &str, content_hash: &str) -> Result<()> {
    use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

    let pinned_pubkey = std::env::var("CREG_AAA_PUBKEY")
        .map_err(|_| anyhow::anyhow!("CREG_AAA_PUBKEY is not set — cannot verify AAA proof"))?;

    if proof.signature.is_empty() {
        anyhow::bail!("AAA proof has an empty signature");
    }
    if proof.auditor_pubkey.is_empty() {
        anyhow::bail!("AAA proof has an empty auditor_pubkey");
    }
    if !proof
        .auditor_pubkey
        .eq_ignore_ascii_case(pinned_pubkey.trim())
    {
        anyhow::bail!(
            "AAA auditor_pubkey does not match pinned CREG_AAA_PUBKEY (got {}, expected {})",
            proof.auditor_pubkey,
            pinned_pubkey
        );
    }

    let pubkey_bytes = hex::decode(proof.auditor_pubkey.trim())
        .map_err(|e| anyhow::anyhow!("auditor_pubkey is not valid hex: {}", e))?;
    let vk = PublicKey::from_bytes(SignatureScheme::Ed25519, &pubkey_bytes)
        .map_err(|e| anyhow::anyhow!("auditor_pubkey is not a valid Ed25519 key: {}", e))?;

    let sig_bytes = hex::decode(&proof.signature)
        .map_err(|e| anyhow::anyhow!("signature is not valid hex: {}", e))?;
    let sig = Signature::from_bytes(SignatureScheme::Ed25519, &sig_bytes)
        .map_err(|e| anyhow::anyhow!("signature is not a valid Ed25519 signature: {}", e))?;

    let msg = format!(
        "{}|{}|{}|{}",
        AAA_MESSAGE_DOMAIN, canonical, content_hash, proof.verdict
    );
    vk.verify(msg.as_bytes(), &sig, VerifyMode::Strict)
        .map_err(|e| anyhow::anyhow!("AAA signature verification failed: {}", e))?;

    Ok(())
}

/// Deep Audit call to an external AI Auditor provider.
///
/// Sends a structured audit envelope (findings + metadata) rather than the
/// full tarball. This prevents leaking proprietary package contents to a
/// third-party service. If the auditor needs the tarball for re-analysis,
/// it can fetch it directly from IPFS using the provided CID.
async fn aaa_audit(report: &ValidationReport, req: &PublishRequest) -> Result<AuditProof> {
    let auditor_url = std::env::var("AAA_AUDITOR_URL")
        .unwrap_or_else(|_| "http://ai-auditor-central.service.cluster.local/v1/audit".into());

    tracing::info!("Dispatching Deep Audit to {}", auditor_url);

    /// Structured audit envelope — does NOT include the raw tarball.
    /// The auditor may independently fetch the tarball from IPFS via `ipfs_cid`
    /// if it needs to re-run its own analysis.
    #[derive(serde::Serialize)]
    struct AuditReq<'a> {
        package: &'a common::PackageId,
        findings: &'a [Finding],
        /// SHA-256 of the tarball — auditor can verify integrity before fetching.
        content_hash: &'a str,
        /// IPFS CID — auditor fetches the tarball from here if needed.
        ipfs_cid: &'a str,
        /// Summary stats for the auditor to triage without fetching the tarball.
        finding_counts: FindingCounts,
    }

    #[derive(serde::Serialize)]
    struct FindingCounts {
        critical: usize,
        high: usize,
        medium: usize,
        low: usize,
    }

    let counts = FindingCounts {
        critical: report
            .findings
            .iter()
            .filter(|f| matches!(f.severity, common::FindingSeverity::Critical))
            .count(),
        high: report
            .findings
            .iter()
            .filter(|f| matches!(f.severity, common::FindingSeverity::High))
            .count(),
        medium: report
            .findings
            .iter()
            .filter(|f| matches!(f.severity, common::FindingSeverity::Medium))
            .count(),
        low: report
            .findings
            .iter()
            .filter(|f| matches!(f.severity, common::FindingSeverity::Low))
            .count(),
    };

    let audit_req = AuditReq {
        package: &report.package,
        findings: &report.findings,
        content_hash: &req.content_hash,
        ipfs_cid: &req.ipfs_cid,
        finding_counts: counts,
    };

    let resp = reqwest::Client::new()
        .post(&auditor_url)
        .json(&audit_req)
        .send()
        .await?;

    if !resp.status().is_success() {
        anyhow::bail!("AI Auditor returned error: {}", resp.status());
    }

    let proof: AuditProof = resp.json().await?;
    Ok(proof)
}

#[cfg(test)]
mod semantic_vote_tests {
    use super::*;
    use ai_agent::{AgentInvestigationReport, AgentMode, SemanticDisposition, SemanticFindingV1};

    fn report(mode: AgentMode, shadow: bool, family: &str) -> AgentInvestigationReport {
        AgentInvestigationReport {
            mode,
            shadow_mode: shadow,
            disposition: SemanticDisposition::QuarantineReview,
            maliciousness_score: 55,
            summary: "free-form prose that must not reach the vote".into(),
            semantic_findings: vec![
                SemanticFindingV1 {
                    category: "credential_exfiltration".into(),
                    severity: "high".into(),
                    file_path: "index.js".into(),
                    byte_range: [0, 10],
                    excerpt_sha256: "AB".repeat(32),
                    explanation: "prose".into(),
                    excerpt_verified: true,
                },
                SemanticFindingV1 {
                    category: "other".into(),
                    severity: "low".into(),
                    file_path: "x.js".into(),
                    byte_range: [0, 1],
                    excerpt_sha256: "cd".repeat(32),
                    explanation: "unverified excerpt".into(),
                    excerpt_verified: false,
                },
            ],
            witnesses: vec![],
            injection_attempts_detected: vec![],
            steps_taken: 3,
            total_tokens_used: 100,
            replay_attempts_used: 0,
            provider_used: "local".into(),
            model_family_used: family.into(),
            traces: vec![],
        }
    }

    #[test]
    fn only_real_agent_runs_produce_quantized_semantic_votes() {
        let vote = semantic_vote_from_agent(&report(AgentMode::TriageOnly, false, " Qwen "))
            .expect("semantic vote");
        assert_eq!(
            vote.disposition,
            common::SemanticDispositionV4::QuarantineReview
        );
        assert_eq!(vote.model_family, "qwen");
        // Only verified excerpts, normalized.
        assert_eq!(vote.finding_digests, vec!["ab".repeat(32)]);

        assert!(semantic_vote_from_agent(&report(AgentMode::TriageOnly, true, "qwen")).is_none());
        assert!(semantic_vote_from_agent(&report(AgentMode::Off, false, "qwen")).is_none());
        assert!(semantic_vote_from_agent(&report(AgentMode::TriageOnly, false, "")).is_none());
    }
}
