use ai_config::{check_ai_config, AiConfigCheckReportV1, ValidatorAiConfig};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zone_ipc::{
    OperatorIpcKeyBundleV1, ProviderProbeReportV1, ZoneCapabilitiesV1, ZoneCapabilityReportV1,
    ZoneId, ZoneRequest, ZoneResponse, OPERATOR_KEY_FILE_ENV,
};

const ZONE_IPC_TIMEOUT_SECS: u64 = 5;
const PROBE_IPC_TIMEOUT_SECS: u64 = 20;
const MAX_AI_CONFIG_BYTES: u64 = 256 * 1024;

pub const VALIDATOR_ZONES_ORDER: [ZoneId; 4] = [
    ZoneId::Gateway,
    ZoneId::Consensus,
    ZoneId::Sandbox,
    ZoneId::AgentRunner,
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZoneProbeStatus {
    pub zone: ZoneId,
    pub endpoint: String,
    pub reachable: bool,
    pub healthy: bool,
    pub status: Option<String>,
    pub capabilities: Option<ZoneCapabilityReportV1>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopDoctorReport {
    pub schema_version: u16,
    pub ok: bool,
    pub operator_key_file: Option<String>,
    pub zones: Vec<ZoneProbeStatus>,
    pub ai_config: Option<AiConfigCheckReportV1>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn default_operator_key_file() -> PathBuf {
    if let Ok(path) = std::env::var(OPERATOR_KEY_FILE_ENV) {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(data_dir) = std::env::var("CREG_DATA_DIR") {
        let trimmed = data_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("operator-ipc-keys.json");
        }
    }
    if let Some(home) = dirs::home_dir() {
        let candidate = home.join(".creg").join("operator-ipc-keys.json");
        if candidate.exists() {
            return candidate;
        }
    }
    let system_default = PathBuf::from("/var/lib/creg/operator-ipc-keys.json");
    if system_default.exists() {
        return system_default;
    }
    dirs::home_dir()
        .map(|h| h.join(".creg").join("operator-ipc-keys.json"))
        .unwrap_or_else(|| PathBuf::from("operator-ipc-keys.json"))
}

fn zone_capabilities_match_target(zone: ZoneId, caps: &ZoneCapabilitiesV1) -> bool {
    matches!(
        (zone, caps),
        (ZoneId::Gateway, ZoneCapabilitiesV1::Gateway { .. })
            | (ZoneId::Consensus, ZoneCapabilitiesV1::Consensus { .. })
            | (ZoneId::Sandbox, ZoneCapabilitiesV1::Sandbox { .. })
            | (ZoneId::AgentRunner, ZoneCapabilitiesV1::AgentRunner { .. })
    )
}

async fn probe_single_zone(bundle: &OperatorIpcKeyBundleV1, zone: ZoneId) -> ZoneProbeStatus {
    let endpoint = bundle
        .endpoint_and_key(zone)
        .map(|entry| entry.endpoint.clone())
        .unwrap_or_default();

    let client = match bundle.client_for(zone) {
        Ok(c) => c,
        Err(err) => {
            return ZoneProbeStatus {
                zone,
                endpoint,
                reachable: false,
                healthy: false,
                status: None,
                capabilities: None,
                error: Some(format!("{err:#}")),
            };
        }
    };

    let call = client.call(1, &ZoneRequest::Capabilities {});
    let response =
        match tokio::time::timeout(Duration::from_secs(ZONE_IPC_TIMEOUT_SECS), call).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                return ZoneProbeStatus {
                    zone,
                    endpoint,
                    reachable: false,
                    healthy: false,
                    status: None,
                    capabilities: None,
                    error: Some(format!("{err:#}")),
                };
            }
            Err(_) => {
                return ZoneProbeStatus {
                    zone,
                    endpoint,
                    reachable: false,
                    healthy: false,
                    status: None,
                    capabilities: None,
                    error: Some(format!(
                        "IPC request timed out after {ZONE_IPC_TIMEOUT_SECS}s"
                    )),
                };
            }
        };

    match response {
        ZoneResponse::Capabilities { report_json } => {
            match serde_json::from_str::<ZoneCapabilityReportV1>(&report_json) {
                Ok(report) => {
                    if report.zone != zone {
                        return ZoneProbeStatus {
                            zone,
                            endpoint,
                            reachable: true,
                            healthy: false,
                            status: Some(report.status.clone()),
                            capabilities: Some(report.clone()),
                            error: Some(format!(
                                "capability zone mismatch: expected {}, got {}",
                                zone, report.zone
                            )),
                        };
                    }
                    if !zone_capabilities_match_target(zone, &report.capabilities) {
                        return ZoneProbeStatus {
                            zone,
                            endpoint,
                            reachable: true,
                            healthy: false,
                            status: Some(report.status.clone()),
                            capabilities: Some(report.clone()),
                            error: Some(format!(
                                "capability payload kind does not match zone {zone}"
                            )),
                        };
                    }
                    let normalized = report.status.trim().to_ascii_lowercase();
                    let healthy = matches!(normalized.as_str(), "ok" | "healthy" | "ready");
                    let error = if healthy {
                        None
                    } else {
                        Some(format!(
                            "zone {zone} reported non-healthy status '{}'",
                            report.status
                        ))
                    };
                    ZoneProbeStatus {
                        zone,
                        endpoint,
                        reachable: true,
                        healthy,
                        status: Some(report.status.clone()),
                        capabilities: Some(report),
                        error,
                    }
                }
                Err(err) => ZoneProbeStatus {
                    zone,
                    endpoint,
                    reachable: true,
                    healthy: false,
                    status: None,
                    capabilities: None,
                    error: Some(format!("invalid ZoneCapabilityReportV1 payload: {err}")),
                },
            }
        }
        ZoneResponse::Error { code, message } => ZoneProbeStatus {
            zone,
            endpoint,
            reachable: true,
            healthy: false,
            status: Some("error".to_string()),
            capabilities: None,
            error: Some(format!("zone error {code}: {message}")),
        },
        other => ZoneProbeStatus {
            zone,
            endpoint,
            reachable: true,
            healthy: false,
            status: None,
            capabilities: None,
            error: Some(format!("unexpected IPC response variant: {other:?}")),
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ZoneHealth {
    pub zone: String,
    pub ready: bool,
    pub detail: String,
}

/// Authenticated `Health` probe of all four zones, concurrently, with a short
/// deadline. Used to report native supervisor readiness (audit finding 4).
pub async fn quick_zone_health(operator_key_file: &Path) -> Vec<ZoneHealth> {
    const DEADLINE: Duration = Duration::from_millis(1500);
    let bundle = match OperatorIpcKeyBundleV1::read_owner_only(operator_key_file) {
        Ok(bundle) => bundle,
        Err(err) => {
            let detail = format!("operator key bundle unavailable: {err:#}");
            return VALIDATOR_ZONES_ORDER
                .iter()
                .map(|zone| ZoneHealth {
                    zone: zone.to_string(),
                    ready: false,
                    detail: detail.clone(),
                })
                .collect();
        }
    };
    let probes = VALIDATOR_ZONES_ORDER.iter().map(|&zone| {
        let bundle = &bundle;
        async move {
            let result = match bundle.client_for(zone) {
                Ok(client) => {
                    match tokio::time::timeout(DEADLINE, client.call(1, &ZoneRequest::Health {}))
                        .await
                    {
                        Ok(Ok(ZoneResponse::Health { status, .. })) => {
                            let ok = matches!(
                                status.trim().to_ascii_lowercase().as_str(),
                                "ok" | "healthy" | "ready"
                            );
                            (ok, format!("health: {status}"))
                        }
                        Ok(Ok(ZoneResponse::Error { code, message })) => {
                            (false, format!("zone error {code}: {message}"))
                        }
                        Ok(Ok(_)) => (false, "unexpected IPC response".to_string()),
                        Ok(Err(err)) => (false, format!("{err:#}")),
                        Err(_) => (false, "no answer within 1.5s".to_string()),
                    }
                }
                Err(err) => (false, format!("{err:#}")),
            };
            ZoneHealth {
                zone: zone.to_string(),
                ready: result.0,
                detail: result.1,
            }
        }
    });
    futures_util::future::join_all(probes).await
}

pub async fn probe_all_zones(
    operator_key_file: Option<&Path>,
    ai_config_path: Option<&Path>,
) -> DesktopDoctorReport {
    let key_path = operator_key_file
        .map(Path::to_path_buf)
        .unwrap_or_else(default_operator_key_file);
    let key_path_display = key_path.display().to_string();

    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut zones = Vec::with_capacity(4);

    match OperatorIpcKeyBundleV1::read_owner_only(&key_path) {
        Ok(bundle) => {
            for zone in VALIDATOR_ZONES_ORDER {
                let probe = probe_single_zone(&bundle, zone).await;
                if let Some(err) = &probe.error {
                    errors.push(format!("{}: {}", probe.zone, err));
                }
                zones.push(probe);
            }
        }
        Err(err) => {
            errors.push(format!(
                "Failed to load operator IPC key bundle '{}': {err:#}",
                key_path.display()
            ));
            for zone in VALIDATOR_ZONES_ORDER {
                zones.push(ZoneProbeStatus {
                    zone,
                    endpoint: String::new(),
                    reachable: false,
                    healthy: false,
                    status: None,
                    capabilities: None,
                    error: Some("operator IPC key bundle unavailable".to_string()),
                });
            }
        }
    }

    let ai_config = match check_ai_config_file(ai_config_path) {
        Ok(report) => {
            if let Some(adv) = &report.diversity_advisory {
                warnings.push(adv.clone());
            }
            for e in &report.errors {
                errors.push(format!("ai-config: {e}"));
            }
            for w in &report.warnings {
                warnings.push(format!("ai-config: {w}"));
            }
            Some(report)
        }
        Err(err) => {
            warnings.push(format!("AI config check skipped: {err:#}"));
            None
        }
    };

    let all_zones_healthy = zones.iter().all(|z| z.healthy);
    let ok = all_zones_healthy && errors.is_empty();

    DesktopDoctorReport {
        schema_version: 1,
        ok,
        operator_key_file: Some(key_path_display),
        zones,
        ai_config,
        errors,
        warnings,
    }
}

pub fn check_ai_config_file(config_path: Option<&Path>) -> Result<AiConfigCheckReportV1> {
    let resolved = config_path.map(Path::to_path_buf).or_else(|| {
        std::env::var("CREG_AI_CONFIG")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });

    let (cfg, label) = match resolved {
        Some(path) => (
            ValidatorAiConfig::from_file(&path)?,
            Some(path.display().to_string()),
        ),
        None => (ValidatorAiConfig::from_env()?, None),
    };

    Ok(check_ai_config(&cfg, label, false))
}

pub fn check_ai_config_toml_str(
    toml_text: &str,
    label: Option<String>,
) -> Result<AiConfigCheckReportV1> {
    let cfg = ValidatorAiConfig::from_toml_str(toml_text)?;
    Ok(check_ai_config(&cfg, label, false))
}

/// An AI config file as loaded by the editor (audit finding 5).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AiConfigDocument {
    pub path: String,
    pub exists: bool,
    pub text: Option<String>,
    /// SHA-256 (hex) of the file bytes; the save precondition.
    pub revision: Option<String>,
    pub size_bytes: Option<u64>,
    pub modified_unix_ms: Option<i64>,
    pub report: Option<AiConfigCheckReportV1>,
}

/// Prefix for save errors caused by a concurrent change, so the UI can offer
/// a reload instead of a generic failure.
pub const AI_CONFIG_CONFLICT_PREFIX: &str = "conflict: ";

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn check_ai_config_path(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!("the AI config path must be absolute");
    }
    let is_toml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if !is_toml {
        bail!("the AI config must be a .toml file");
    }
    Ok(())
}

/// Read the current bytes, or `None` when the file does not exist. Rejects
/// directories, symlinks, oversized files and non-UTF-8 content.
fn read_ai_config_bytes(path: &Path) -> Result<Option<(Vec<u8>, std::fs::Metadata)>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to inspect '{}'", path.display()))
        }
    };
    if !meta.file_type().is_file() {
        bail!(
            "'{}' is not a regular file (directories and links are not opened)",
            path.display()
        );
    }
    if meta.len() > MAX_AI_CONFIG_BYTES {
        bail!("the AI config file exceeds the {MAX_AI_CONFIG_BYTES}-byte limit");
    }
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to read '{}'", path.display()))?;
    if bytes.len() as u64 > MAX_AI_CONFIG_BYTES {
        bail!("the AI config file exceeds the {MAX_AI_CONFIG_BYTES}-byte limit");
    }
    Ok(Some((bytes, meta)))
}

/// Decide whether file text may be shown in the WebView. The structure must
/// parse as `validator-ai.toml`, and every `api_key_secret_ref` must be a
/// reference, so a wrong file or an inline secret is never displayed. Error
/// text never quotes the file content.
fn displayable_ai_config(text: &str) -> Result<ValidatorAiConfig> {
    let cfg: ValidatorAiConfig = toml::from_str(text).map_err(|err| {
        let line = err.span().map(|span| {
            text.get(..span.start)
                .map_or(1, |before| before.matches('\n').count() + 1)
        });
        match line {
            Some(line) => anyhow::anyhow!(
                "the file is not a valid validator-ai.toml (parse error near line {line}); it was not displayed"
            ),
            None => anyhow::anyhow!("the file is not a valid validator-ai.toml; it was not displayed"),
        }
    })?;
    for (name, provider) in &cfg.providers {
        if let Some(reference) = &provider.api_key_secret_ref {
            if ai_config::parse_secret_ref(reference).is_err() {
                bail!(
                    "provider '{name}' has an api_key_secret_ref that is not an env:, vault: or file: reference. The console does not display this file because it may contain a plaintext secret; correct it in a text editor."
                );
            }
        }
    }
    Ok(cfg)
}

pub fn load_ai_config_document(path: &Path) -> Result<AiConfigDocument> {
    check_ai_config_path(path)?;
    let Some((bytes, meta)) = read_ai_config_bytes(path)? else {
        return Ok(AiConfigDocument {
            path: path.display().to_string(),
            exists: false,
            text: None,
            revision: None,
            size_bytes: None,
            modified_unix_ms: None,
            report: None,
        });
    };
    let text = String::from_utf8(bytes.clone()).map_err(|_| {
        anyhow::anyhow!("the AI config file is not UTF-8 text; it was not displayed")
    })?;
    let cfg = displayable_ai_config(&text)?;
    let report = check_ai_config(&cfg, Some(path.display().to_string()), false);
    Ok(AiConfigDocument {
        path: path.display().to_string(),
        exists: true,
        revision: Some(sha256_hex(&bytes)),
        size_bytes: Some(meta.len()),
        modified_unix_ms: meta.modified().ok().and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_millis() as i64)
        }),
        text: Some(text),
        report: Some(report),
    })
}

fn current_revision(path: &Path) -> Result<Option<String>> {
    Ok(read_ai_config_bytes(path)?.map(|(bytes, _)| sha256_hex(&bytes)))
}

fn require_revision(path: &Path, expected: Option<&str>, create_new: bool) -> Result<()> {
    match (current_revision(path)?, expected, create_new) {
        (None, None, true) => Ok(()),
        (Some(_), _, true) => bail!(
            "{AI_CONFIG_CONFLICT_PREFIX}'{}' already exists; load it before saving",
            path.display()
        ),
        (None, Some(_), _) => bail!(
            "{AI_CONFIG_CONFLICT_PREFIX}'{}' was removed after it was loaded",
            path.display()
        ),
        (None, None, false) => bail!(
            "'{}' does not exist; choose Create new file to write it",
            path.display()
        ),
        (Some(_), None, false) => bail!("load '{}' before saving over it", path.display()),
        (Some(found), Some(expected), false) if found != expected => bail!(
            "{AI_CONFIG_CONFLICT_PREFIX}'{}' changed on disk after it was loaded (loaded {}, now {}); reload it before saving",
            path.display(),
            expected.chars().take(12).collect::<String>(),
            found.chars().take(12).collect::<String>()
        ),
        _ => Ok(()),
    }
}

fn staging_path(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("validator-ai.toml");
    path.with_file_name(format!(
        ".{name}.{}.{nanos}.{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Validate and save. `expected_revision` must match the file on disk;
/// `create_new` writes only when no file exists. The new content is staged in
/// a uniquely named file in the same directory, given the existing file's
/// permissions, and moved into place after a final revision check.
pub fn save_ai_config_document(
    path: &Path,
    toml_text: &str,
    expected_revision: Option<&str>,
    create_new: bool,
) -> Result<AiConfigDocument> {
    check_ai_config_path(path)?;
    let normalized = toml_text.replace("\r\n", "\n");
    if normalized.len() as u64 > MAX_AI_CONFIG_BYTES {
        bail!("the AI config exceeds the {MAX_AI_CONFIG_BYTES}-byte limit");
    }
    let cfg = ValidatorAiConfig::from_toml_str(&normalized)
        .context("validator-ai.toml failed schema/validation checks")?;
    let report = check_ai_config(&cfg, Some(path.display().to_string()), false);
    if !report.ok {
        bail!(
            "refusing to write invalid AI config: {}",
            report.errors.join("; ")
        );
    }
    require_revision(path, expected_revision, create_new)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("the AI config path needs a parent directory")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create '{}'", parent.display()))?;
    let existing_permissions = std::fs::metadata(path).ok().map(|m| m.permissions());

    let staged = staging_path(path);
    let write = || -> Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&staged)
            .with_context(|| format!("failed to create '{}'", staged.display()))?;
        file.write_all(normalized.as_bytes())?;
        file.sync_all()?;
        drop(file);
        if let Some(perms) = existing_permissions {
            std::fs::set_permissions(&staged, perms)
                .context("failed to copy the existing file's permissions")?;
        }
        // Narrow the window for a concurrent writer before replacing.
        require_revision(path, expected_revision, create_new)?;
        if create_new {
            // A hard link fails if another process created the file meanwhile.
            match std::fs::hard_link(&staged, path) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&staged);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => bail!(
                    "{AI_CONFIG_CONFLICT_PREFIX}'{}' was created by another process",
                    path.display()
                ),
                Err(_) => std::fs::rename(&staged, path)
                    .with_context(|| format!("failed to create '{}'", path.display()))?,
            }
        } else {
            std::fs::rename(&staged, path)
                .with_context(|| format!("failed to replace '{}'", path.display()))?;
        }
        Ok(())
    };
    if let Err(err) = write() {
        let _ = std::fs::remove_file(&staged);
        return Err(err);
    }
    load_ai_config_document(path)
}

/// Which config revision the running Zone 4 agent loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentConfigRevision {
    pub config_sha256: Option<String>,
    pub config_path: Option<String>,
    /// The agent answered but predates config revision reporting.
    pub reported: bool,
}

pub fn agent_config_revision_from_report(
    report: &ZoneCapabilityReportV1,
) -> Result<AgentConfigRevision> {
    match &report.capabilities {
        ZoneCapabilitiesV1::AgentRunner {
            config_sha256,
            config_path,
            ..
        } => Ok(AgentConfigRevision {
            reported: config_sha256.is_some() || config_path.is_some(),
            config_sha256: config_sha256.clone(),
            config_path: config_path.clone(),
        }),
        _ => bail!("the agent_runner endpoint returned another zone's capabilities"),
    }
}

pub async fn running_agent_config_revision(
    operator_key_file: Option<&Path>,
) -> Result<AgentConfigRevision> {
    let key_path = operator_key_file
        .map(Path::to_path_buf)
        .unwrap_or_else(default_operator_key_file);
    let bundle = OperatorIpcKeyBundleV1::read_owner_only(&key_path).with_context(|| {
        format!(
            "failed to load operator IPC key bundle '{}'",
            key_path.display()
        )
    })?;
    let probe = probe_single_zone(&bundle, ZoneId::AgentRunner).await;
    if let Some(err) = probe.error.filter(|_| probe.capabilities.is_none()) {
        bail!("Zone 4 agent did not report its capabilities: {err}");
    }
    let report = probe
        .capabilities
        .context("Zone 4 agent did not report its capabilities")?;
    agent_config_revision_from_report(&report)
}

pub async fn probe_ai_providers(
    operator_key_file: Option<&Path>,
    provider: Option<String>,
) -> Result<ProviderProbeReportV1> {
    let key_path = operator_key_file
        .map(Path::to_path_buf)
        .unwrap_or_else(default_operator_key_file);
    let bundle = OperatorIpcKeyBundleV1::read_owner_only(&key_path).with_context(|| {
        format!(
            "failed to load operator IPC key bundle '{}'",
            key_path.display()
        )
    })?;
    let client = bundle
        .client_for(ZoneId::AgentRunner)
        .context("operator key bundle has no route for agent_runner")?;

    let req = ZoneRequest::ProbeProvider { provider };
    let resp = tokio::time::timeout(
        Duration::from_secs(PROBE_IPC_TIMEOUT_SECS),
        client.call(1, &req),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!("AgentRunner ProbeProvider timed out after {PROBE_IPC_TIMEOUT_SECS}s")
    })?
    .context("ZoneIPC ProbeProvider call failed")?;

    match resp {
        ZoneResponse::ProviderProbeResult { report_json } => {
            serde_json::from_str::<ProviderProbeReportV1>(&report_json)
                .context("failed to parse ProviderProbeReportV1")
        }
        ZoneResponse::Error { code, message } => {
            bail!("agent_runner returned error {code}: {message}");
        }
        other => bail!("unexpected response from agent_runner: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probe_all_zones_fails_gracefully_when_key_bundle_missing() {
        let missing = PathBuf::from("/nonexistent/creg/operator-ipc-keys.json");
        let report = probe_all_zones(Some(&missing), None).await;
        assert!(!report.ok);
        assert_eq!(report.zones.len(), 4);
        assert!(report.zones.iter().all(|z| !z.reachable && !z.healthy));
        assert!(!report.errors.is_empty());
    }

    const INLINE_SECRET_TOML: &str = r#"
[agent]
mode = "triage_only"

[providers.cloud]
kind = "open_ai"
model = "gpt-4o-mini"
api_key_secret_ref = "sk-live-secret-not-a-ref"

[routing]
tier_fast = "cloud"
"#;

    const VALID_TOML: &str = r#"
[agent]
mode = "triage_only"

[providers.local_ollama]
kind = "ollama"
model = "qwen2.5:7b"
base_url = "http://127.0.0.1:11434"

[routing]
tier_fast = "local_ollama"
"#;

    fn no_staging_files(dir: &Path) -> bool {
        std::fs::read_dir(dir)
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp"))
    }

    #[test]
    fn missing_file_requires_explicit_creation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("validator-ai.toml");

        let doc = load_ai_config_document(&path).expect("missing file loads as absent");
        assert!(!doc.exists && doc.text.is_none() && doc.revision.is_none());

        let err = save_ai_config_document(&path, VALID_TOML, None, false).unwrap_err();
        assert!(err.to_string().contains("Create new file"), "{err:#}");
        assert!(!path.exists());

        assert!(save_ai_config_document(&path, INLINE_SECRET_TOML, None, true).is_err());
        assert!(!path.exists());

        let saved = save_ai_config_document(&path, VALID_TOML, None, true).expect("create");
        assert!(saved.exists);
        assert_eq!(
            saved.revision.as_deref(),
            Some(sha256_hex(VALID_TOML.as_bytes()).as_str())
        );
        assert!(saved.report.as_ref().unwrap().ok);
        assert!(no_staging_files(dir.path()));

        // Creating again over the existing file is refused.
        let err = save_ai_config_document(&path, VALID_TOML, None, true).unwrap_err();
        assert!(err.to_string().starts_with(AI_CONFIG_CONFLICT_PREFIX));
    }

    #[test]
    fn overwrite_requires_the_loaded_revision() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("validator-ai.toml");
        std::fs::write(&path, VALID_TOML).unwrap();
        let loaded = load_ai_config_document(&path).unwrap();
        let revision = loaded.revision.clone().unwrap();

        // Saving without loading first is refused.
        let edited = VALID_TOML.replace("qwen2.5:7b", "llama3.1:8b");
        assert!(save_ai_config_document(&path, &edited, None, false).is_err());

        // Another writer changes the file after it was loaded.
        let concurrent = VALID_TOML.replace("qwen2.5:7b", "mistral:7b");
        std::fs::write(&path, &concurrent).unwrap();
        let err = save_ai_config_document(&path, &edited, Some(&revision), false).unwrap_err();
        assert!(
            err.to_string().starts_with(AI_CONFIG_CONFLICT_PREFIX),
            "{err:#}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), concurrent);

        // With the current revision the save succeeds and reports the new one.
        let current = load_ai_config_document(&path).unwrap().revision.unwrap();
        let saved = save_ai_config_document(&path, &edited, Some(&current), false).unwrap();
        assert!(saved.text.unwrap().contains("llama3.1:8b"));
        assert_ne!(saved.revision.unwrap(), current);
        assert!(no_staging_files(dir.path()));
    }

    #[cfg(unix)]
    #[test]
    fn overwrite_keeps_existing_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("validator-ai.toml");
        std::fs::write(&path, VALID_TOML).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let rev = load_ai_config_document(&path).unwrap().revision.unwrap();
        save_ai_config_document(&path, VALID_TOML, Some(&rev), false).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    #[test]
    fn load_never_returns_text_from_the_wrong_file_or_with_a_plaintext_secret() {
        let dir = tempfile::tempdir().expect("tempdir");

        let secret = dir.path().join("secret.toml");
        std::fs::write(&secret, INLINE_SECRET_TOML).unwrap();
        let err = load_ai_config_document(&secret).unwrap_err().to_string();
        assert!(err.contains("plaintext secret"), "{err}");
        assert!(
            !err.contains("sk-live"),
            "error text must not echo the secret"
        );

        let wrong = dir.path().join("other.toml");
        std::fs::write(&wrong, "password = \"hunter2\"\n[agent\n").unwrap();
        let err = load_ai_config_document(&wrong).unwrap_err().to_string();
        assert!(err.contains("not a valid validator-ai.toml"), "{err}");
        assert!(!err.contains("hunter2"));

        let not_toml = dir.path().join("keys.json");
        std::fs::write(&not_toml, "{}").unwrap();
        assert!(load_ai_config_document(&not_toml).is_err());
        assert!(load_ai_config_document(Path::new("relative.toml")).is_err());

        let as_dir = dir.path().join("dir.toml");
        std::fs::create_dir(&as_dir).unwrap();
        assert!(load_ai_config_document(&as_dir).is_err());

        let big = dir.path().join("big.toml");
        std::fs::write(&big, vec![b'#'; MAX_AI_CONFIG_BYTES as usize + 1]).unwrap();
        assert!(load_ai_config_document(&big).is_err());
        let oversized = "#".repeat(MAX_AI_CONFIG_BYTES as usize + 1);
        assert!(
            save_ai_config_document(&dir.path().join("new.toml"), &oversized, None, true).is_err()
        );
    }

    #[test]
    fn agent_capabilities_report_the_loaded_config_revision() {
        let new_agent = r#"{"schema_version":1,"zone":"agent_runner","status":"ok","capabilities":{
            "kind":"agent_runner","ai_mode":"TriageOnly","configured_providers":["local"],
            "distinct_model_families":1,"diversity_warning":null,"daily_budget_usd":25.0,
            "spent_today_usd":0.0,"ipfs_configured":false,"sandbox_ipc_configured":true,
            "config_sha256":"abc123","config_path":"/etc/creg/validator-ai.toml"}}"#;
        let report: ZoneCapabilityReportV1 = serde_json::from_str(new_agent).unwrap();
        let rev = agent_config_revision_from_report(&report).unwrap();
        assert!(rev.reported);
        assert_eq!(rev.config_sha256.as_deref(), Some("abc123"));

        // An agent from before this field still parses, and says so.
        let mut old_agent: serde_json::Value = serde_json::from_str(new_agent).unwrap();
        let caps = old_agent["capabilities"].as_object_mut().unwrap();
        caps.remove("config_sha256");
        caps.remove("config_path");
        let report: ZoneCapabilityReportV1 = serde_json::from_value(old_agent).unwrap();
        let rev = agent_config_revision_from_report(&report).unwrap();
        assert!(!rev.reported && rev.config_sha256.is_none());
    }
}
