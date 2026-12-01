// crates/cli/src/install.rs
// Resolves trust verdict, then either proceeds or blocks the install.

use crate::evidence_panel;
use crate::output;
use crate::retry;
use anyhow::{bail, Result};
use chrono::Utc;
use colored::Colorize;
use common::{PackageId, VerdictStatus};
use resolver::light_client::VerifyOptions;
use std::time::Duration;

pub async fn run_with_options(
    raw_package: &str,
    ecosystem_hint: Option<&str>,
    allow_unverified: bool,
    node_url: Option<&str>,
    verify_opts: &VerifyOptions,
) -> Result<()> {
    // ── 1. Parse "name@version" or plain "name" ───────────────────────────────
    let (name, version) = parse_package_arg(raw_package);

    // ── C-23: Load config file settings ─────────────────────────────────────
    let cfg = crate::config_file::Config::load().unwrap_or_default();
    let ecosystem_raw = ecosystem_hint
        .map(String::from)
        .or_else(|| cfg.defaults.ecosystem.clone())
        .unwrap_or_else(detect_ecosystem);
    // Canonicalize user spellings (`pip`, `gem`, …) and reject unknown
    // ecosystems before any network I/O (F-09).
    let ecosystem = common::normalize_ecosystem(&ecosystem_raw)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unknown ecosystem {ecosystem_raw:?} (expected one of: {}; aliases pip, gem accepted). \
                 Pass -e/--ecosystem explicitly if auto-detection failed.",
                common::CANONICAL_ECOSYSTEMS.join(", ")
            )
        })?
        .to_string();

    let pkg_id = PackageId::new(&ecosystem, &name, version.as_deref().unwrap_or("latest"));

    // ── 2. Query the chain (cache-first, then live node) — with retry ────────
    // Effective node URL: CLI arg > env var > config file default
    let effective_node_url = node_url
        .map(String::from)
        .or_else(|| std::env::var("CREG_NODE_URL").ok())
        .or(Some(cfg.node.url.clone()));
    let effective_node_ref = effective_node_url.as_deref();

    println!(
        "{} Resolving {} ...",
        "→".cyan(),
        evidence_panel::safe_text(&pkg_id.canonical()).bold()
    );
    let verdict = match retry::with_retry("resolve package", 3, Duration::from_millis(500), || {
        resolver::install_gate::resolve_id_for_install_with_options(
            &pkg_id,
            effective_node_ref,
            verify_opts,
        )
    })
    .await
    {
        Ok(verdict) => verdict,
        Err(err) if allow_unverified => {
            println!(
                "{} chain registry unreachable ({err}); continuing because --unverified / {ALLOW} is set",
                "⚠".yellow(),
                ALLOW = resolver::install_gate::ALLOW_UNVERIFIED_ENV
            );
            common::TrustVerdict {
                package: pkg_id.clone(),
                status: VerdictStatus::Unknown,
                resolved_at: Utc::now(),
                source: common::VerdictSource::Chain {
                    node_url: effective_node_url
                        .clone()
                        .unwrap_or_else(|| "unconfigured".into()),
                },
                deterministic_risk: None,
                evidence_phase: None,
                block_phase: None,
                chain_status: None,
                publisher: None,
            }
        }
        Err(err) => {
            // A stale tip is not "unreachable": the node answered and the
            // proof verified cryptographically, but the chain's last block
            // is older than the freshness bound (F-01). Say so, and name
            // the knob, instead of pushing users to --unverified.
            if let Some(stale) = resolver::light_client::stale_tip_from_error(&err) {
                let tip_time = chrono::DateTime::<Utc>::from_timestamp(stale.tip_timestamp_unix, 0)
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_else(|| stale.tip_timestamp_unix.to_string());
                let height = stale
                    .tip_height
                    .map(|h| format!(" (height {h})"))
                    .unwrap_or_default();
                bail!(
                    "{} chain tip is stale: last proven block{height} at {tip_time} is {}s old, over the {}s freshness limit. \
                     This network only produces blocks on activity, so an idle chain's tip is old but not forged. \
                     To accept a tip this old, pass --max-tip-age-secs {} (or set CREG_MAX_TIP_AGE_SECS). Refusing installation for now.",
                    "✗".red().bold(),
                    stale.age_secs,
                    stale.max_age_secs,
                    stale.age_secs + 1,
                );
            }
            bail!(
                "{} chain registry unreachable ({err}). Refusing installation; use --unverified or {ALLOW}=true only as an explicit break-glass exception.",
                "✗".red().bold(),
                ALLOW = resolver::install_gate::ALLOW_UNVERIFIED_ENV
            );
        }
    };

    // ── C-22: Org-level policy check ─────────────────────────────────────────
    // Load ~/.creg/policy.toml (if it exists) and evaluate the package against
    // all configured rules before applying individual trust decisions.
    let policy_path = dirs::home_dir()
        .map(|h| h.join(".creg").join("policy.toml"))
        .filter(|p| p.exists());

    if let Some(ref path) = policy_path {
        match crate::policy::PolicyFile::load(path) {
            Ok(policy) => {
                // enforce_ecosystems: empty list means all ecosystems are enforced.
                let ecosystem_enforced = policy.enforce_ecosystems.is_empty()
                    || policy.enforce_ecosystems.iter().any(|e| e == &ecosystem);

                if ecosystem_enforced {
                    let status_str = verdict.status.label().to_lowercase();
                    let publisher = verdict.publisher.as_deref().unwrap_or("");
                    let mut violations =
                        policy.evaluate(&pkg_id.canonical(), &status_str, publisher);

                    // block_on_findings: check verified packages for matching severities.
                    if let VerdictStatus::Verified { findings, .. } = &verdict.status {
                        for finding in findings {
                            let sev = format!("{:?}", finding.severity);
                            if policy
                                .block_on_findings
                                .iter()
                                .any(|b| b.eq_ignore_ascii_case(&sev))
                            {
                                violations.push(format!(
                                    "Package has a {} finding: {}",
                                    sev,
                                    common::DisplayText::for_terminal(&finding.description)
                                ));
                            }
                        }
                    }

                    if !violations.is_empty() {
                        for v in &violations {
                            eprintln!("{} Policy violation: {}", "✗".red().bold(), v);
                        }
                        bail!(
                            "Install blocked by org policy ({} violation(s)). \
                             Run `creg policy show` to review active rules.",
                            violations.len()
                        );
                    }
                }
            }
            Err(e) => {
                // An org policy that exists but does not parse is an
                // operator error, not an absence of policy: fail
                // closed instead of silently skipping enforcement (F-14).
                bail!(
                    "org policy at {} could not be parsed ({e}) — refusing installation. \
                     Fix the policy file or remove it to proceed without a policy.",
                    path.display()
                );
            }
        }
    }

    // ── 3. Trust decision (shared with PATH shims, SHIM-301) ─────────────────
    output::print_verdict(&verdict);
    match resolver::install_gate::admit_install_live(&verdict, allow_unverified, effective_node_ref)
        .await?
    {
        resolver::install_gate::InstallDecision::Allow => {
            if let VerdictStatus::Verified { block_hash, .. } = &verdict.status {
                if !block_hash.is_empty() {
                    println!(
                        "  {} chain record: block {}",
                        "✓".green(),
                        &block_hash[..std::cmp::min(12, block_hash.len())]
                    );
                }
            }
        }
        resolver::install_gate::InstallDecision::AllowUnverified => {
            println!(
                "{} installing unverified package (--unverified / {} break-glass)",
                "⚠".yellow(),
                resolver::install_gate::ALLOW_UNVERIFIED_ENV
            );
        }
        resolver::install_gate::InstallDecision::Block { message, .. } => {
            let base_url = effective_node_ref.unwrap_or("http://localhost:8080");
            let (view_opt, witnesses) = evidence_panel::fetch_v4_evidence(
                &reqwest::Client::new(),
                base_url,
                &pkg_id.canonical(),
            )
            .await;
            if let Some(view) = view_opt {
                let findings: &[common::Finding] = match &verdict.status {
                    VerdictStatus::Revoked { findings, .. } => findings,
                    _ => &[],
                };
                let panel = evidence_panel::render_evidence_panel_from_view(
                    &view,
                    &witnesses,
                    None,
                    &[],
                    findings,
                    Utc::now().timestamp(),
                );
                evidence_panel::print_panel_lines(&panel);
            }
            bail!("{} {message}", "✗".red().bold());
        }
    }

    // ── 4. Swarm Download (Decentralised Distribution) ───────────────────────
    // Write audit receipt to the lockfile (C-21).
    let cwd = std::env::current_dir().unwrap_or_default();
    if let Err(e) = crate::lockfile::write_receipt(&cwd, &verdict) {
        eprintln!("{} Failed to write audit receipt: {}", "⚠".yellow(), e);
    }

    // ECA-14: the verified tarball lives in a private per-download directory
    // owned by this handle; it is deleted when the handle drops after the
    // package manager returns.
    let mut verified_download: Option<resolver::downloader::VerifiedDownload> = None;
    match &verdict.status {
        VerdictStatus::Verified {
            content_hash,
            ipfs_cid,
            ..
        } => {
            if ipfs_cid.is_empty() {
                bail!(
                    "{} Verified package '{}' has no IPFS CID. Cannot install without verified content.",
                    "X".red(),
                    pkg_id.canonical()
                );
            }
            println!("{} Fetching from P2P swarm...", "->".cyan());
            let fallback_node = effective_node_url
                .as_deref()
                .unwrap_or("http://localhost:8080")
                .to_string();

            let ipfs_cid_owned = ipfs_cid.clone();
            let content_hash_owned = content_hash.clone();
            let file_name = pkg_id.name.clone();
            // Deployed nodes do not serve /v1/ipfs/{cid}; race IPFS
            // gateways as well (F-22): the verified chain spec's
            // gateway first, then the configured IPFS URL. The
            // content hash is verified identically for every source.
            let mut gateways = Vec::new();
            if let Some(spec_gateway) = resolver::light_client::spec_ipfs_gateway().await {
                gateways.push(spec_gateway);
            }
            gateways.push(crate::config_file::effective_ipfs_url(None));
            match retry::with_retry("P2P download", 3, Duration::from_millis(500), || {
                let dl = resolver::downloader::P2PDownloader::new(vec![fallback_node.clone()])
                    .with_ipfs_gateways(gateways.clone());
                let cid = ipfs_cid_owned.clone();
                let hash = content_hash_owned.clone();
                let name = file_name.clone();
                async move { dl.download_verified(&cid, &hash, &name).await }
            })
            .await
            {
                Ok(download) => {
                    verified_download = Some(download);
                }
                Err(e) => {
                    bail!(
                        "{} P2P download failed for verified package '{}' after 3 attempts: {}. \
                         Refusing to fall back to unverified original registry.",
                        "X".red(),
                        pkg_id.canonical(),
                        e
                    );
                }
            }
        }
        VerdictStatus::Unverified | VerdictStatus::Unknown => {
            // For unverified/unknown packages, falling back to the original registry is acceptable.
        }
        VerdictStatus::Revoked { .. } | VerdictStatus::Quarantined { .. } => {
            // Hard blocks: `admit_install_live` already refused above.
            bail!(
                "{} '{}' is {} and cannot be installed.",
                "✗".red().bold(),
                pkg_id.canonical(),
                verdict.status.label()
            );
        }
    }

    // ── 5. Delegate to the real package manager ───────────────────────────────
    let local_file = verified_download
        .as_ref()
        .and_then(|download| download.path().to_str());

    delegate_to_real_pm(&ecosystem, &name, version.as_deref(), local_file)?;
    drop(verified_download);

    Ok(())
}

/// Package-manager binary name for a canonical ecosystem.
fn pm_binary_name(ecosystem: &str) -> Result<&'static str> {
    Ok(match ecosystem {
        "npm" => "npm",
        "pypi" => "pip",
        "cargo" => "cargo",
        "rubygems" => "gem",
        "maven" => "mvn",
        _ => bail!("Unknown ecosystem: {}", ecosystem),
    })
}

/// Build the real package manager's install argv (pure; unit-tested).
///
/// Each manager has its own pinned-version syntax — passing the
/// chain-registry `name@version` form verbatim only works for npm and
/// cargo (pip reads `name @ version` as a PEP 508 direct reference and
/// fails; gem needs `-v`; maven needs coordinates) (F-09).
///
/// `local_file` is the hash-verified downloaded tarball, when one was
/// fetched. npm/pip/gem install local archives directly. cargo and
/// maven cannot consume a tarball this way (`cargo add` edits
/// Cargo.toml; Maven resolves coordinates), so they use the
/// coordinates and fetch from their registry — the chain verdict was
/// still the gate for getting here.
fn pm_install_args(
    ecosystem: &str,
    name: &str,
    version: Option<&str>,
    local_file: Option<&str>,
) -> Result<Vec<String>> {
    let pinned = version.filter(|v| !v.is_empty() && *v != "latest");
    let args: Vec<String> = match (ecosystem, local_file) {
        ("npm", Some(file)) => vec!["install".into(), file.into()],
        ("npm", None) => vec![
            "install".into(),
            match pinned {
                Some(v) => format!("{name}@{v}"),
                None => name.into(),
            },
        ],
        ("pypi", Some(file)) => vec!["install".into(), file.into()],
        ("pypi", None) => vec![
            "install".into(),
            match pinned {
                Some(v) => format!("{name}=={v}"),
                None => name.into(),
            },
        ],
        ("cargo", _) => vec![
            "add".into(),
            match pinned {
                Some(v) => format!("{name}@{v}"),
                None => name.into(),
            },
        ],
        ("rubygems", Some(file)) => vec!["install".into(), file.into()],
        ("rubygems", None) => match pinned {
            Some(v) => vec!["install".into(), name.into(), "-v".into(), v.into()],
            None => vec!["install".into(), name.into()],
        },
        ("maven", _) => {
            // `name` carries `groupId:artifactId` for Maven packages.
            let version = pinned.ok_or_else(|| {
                anyhow::anyhow!(
                    "maven installs need an explicit version: creg install <groupId>:<artifactId>@<version> -e maven"
                )
            })?;
            if name.matches(':').count() != 1 {
                bail!("maven package must be <groupId>:<artifactId>@<version>, got name {name:?}");
            }
            vec![
                "dependency:get".into(),
                format!("-Dartifact={name}:{version}"),
            ]
        }
        _ => bail!("Unknown ecosystem: {}", ecosystem),
    };
    Ok(args)
}

/// Calls the real package manager (the one on PATH *after* our shim dir).
fn delegate_to_real_pm(
    ecosystem: &str,
    name: &str,
    version: Option<&str>,
    local_file: Option<&str>,
) -> Result<()> {
    let pm_name = pm_binary_name(ecosystem)?;

    // Find the real package manager binary, skipping our own shim directory
    // (Unix ~/.local/bin or Windows %LOCALAPPDATA%\creg\bin).
    let real_bin = which::which_all(pm_name)?
        .find(|p| !crate::intercept::path_is_in_shim_dir(p))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Real '{}' not found in PATH (only our shim exists)",
                pm_name
            )
        })?;

    let mut args = pm_install_args(ecosystem, name, version, local_file)?;

    // Pass through any extra args from CREG_PM_ARGS env var
    let extra_args = std::env::var("CREG_PM_ARGS").unwrap_or_default();
    args.extend(extra_args.split_whitespace().map(str::to_string));

    let status = std::process::Command::new(&real_bin).args(&args).status()?;

    if !status.success() {
        bail!("Package manager exited with status {}", status);
    }
    Ok(())
}

/// Splits "express@4.18.0" → ("express", Some("4.18.0"))
fn parse_package_arg(raw: &str) -> (String, Option<String>) {
    // Handle scoped npm packages: @scope/pkg@version
    if let Some(rest) = raw.strip_prefix('@') {
        if let Some(idx) = rest.rfind('@') {
            let name = format!("@{}", &rest[..idx]);
            let version = rest[idx + 1..].to_string();
            return (name, Some(version));
        }
        return (raw.to_string(), None);
    }
    match raw.rfind('@') {
        Some(idx) => (raw[..idx].to_string(), Some(raw[idx + 1..].to_string())),
        None => (raw.to_string(), None),
    }
}

/// Detects the current project's ecosystem from files in the working directory.
fn detect_ecosystem() -> String {
    let cwd = std::env::current_dir().unwrap_or_default();
    if cwd.join("package.json").exists() {
        return "npm".into();
    }
    if cwd.join("Cargo.toml").exists() {
        return "cargo".into();
    }
    if cwd.join("requirements.txt").exists() || cwd.join("pyproject.toml").exists() {
        return "pypi".into();
    }
    if cwd.join("Gemfile").exists() {
        return "rubygems".into();
    }
    if cwd.join("pom.xml").exists() {
        return "maven".into();
    }
    "unknown".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pm_args_use_each_managers_pinned_syntax() {
        assert_eq!(
            pm_install_args("npm", "express", Some("4.18.0"), None).unwrap(),
            ["install", "express@4.18.0"]
        );
        assert_eq!(
            pm_install_args("pypi", "requests", Some("2.31.0"), None).unwrap(),
            ["install", "requests==2.31.0"],
            "pip must not receive name@version (PEP 508 direct reference)"
        );
        assert_eq!(
            pm_install_args("cargo", "serde", Some("1.0.0"), None).unwrap(),
            ["add", "serde@1.0.0"]
        );
        assert_eq!(
            pm_install_args("rubygems", "rake", Some("13.0.0"), None).unwrap(),
            ["install", "rake", "-v", "13.0.0"]
        );
        assert_eq!(
            pm_install_args("maven", "org.example:lib", Some("1.2.3"), None).unwrap(),
            ["dependency:get", "-Dartifact=org.example:lib:1.2.3"]
        );
    }

    #[test]
    fn pm_args_unpinned_and_local_file_forms() {
        assert_eq!(
            pm_install_args("npm", "express", None, None).unwrap(),
            ["install", "express"]
        );
        assert_eq!(
            pm_install_args("pypi", "requests", Some("latest"), None).unwrap(),
            ["install", "requests"]
        );
        assert_eq!(
            pm_install_args("npm", "express", Some("4.18.0"), Some("/tmp/x.tgz")).unwrap(),
            ["install", "/tmp/x.tgz"]
        );
        assert_eq!(
            pm_install_args("pypi", "requests", Some("2.31.0"), Some("/tmp/x.tgz")).unwrap(),
            ["install", "/tmp/x.tgz"]
        );
        // cargo/maven never consume the tarball path.
        assert_eq!(
            pm_install_args("cargo", "serde", Some("1.0.0"), Some("/tmp/x.tgz")).unwrap(),
            ["add", "serde@1.0.0"]
        );
    }

    #[test]
    fn pm_args_reject_unknown_ecosystem_and_bad_maven() {
        assert!(pm_install_args("pip", "requests", Some("2.31.0"), None).is_err());
        assert!(pm_install_args("maven", "lib", Some("1.0.0"), None).is_err());
        assert!(pm_install_args("maven", "g:a", None, None).is_err());
        assert!(pm_install_args("nuget", "x", None, None).is_err());
    }

    #[test]
    fn parse_package_arg_handles_scoped_and_plain() {
        assert_eq!(
            parse_package_arg("express@4.18.0"),
            ("express".into(), Some("4.18.0".into()))
        );
        assert_eq!(parse_package_arg("express"), ("express".into(), None));
        assert_eq!(
            parse_package_arg("@scope/pkg@1.0.0"),
            ("@scope/pkg".into(), Some("1.0.0".into()))
        );
    }
}
