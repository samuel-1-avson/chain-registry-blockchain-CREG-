//! Build identity and the companion CLI check (audit findings 1 and 8).

use crate::command::run_bounded;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CliInfo {
    pub path: Option<String>,
    /// `creg --version` output without the program name.
    pub version: Option<String>,
    /// Bundled next to this executable (the release layout).
    pub bundled: bool,
    pub matches_app: Option<bool>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildInfo {
    pub app_version: String,
    /// Release tag the build was produced from, when built by the release script.
    pub release_version: Option<String>,
    pub git_revision: String,
    /// `true`, `false`, or `unknown` when git was unavailable at build time.
    pub git_dirty: String,
    pub rustc_version: String,
    pub target: String,
    pub profile: String,
    pub executable: Option<String>,
    pub cli: CliInfo,
}

pub fn static_info() -> BuildInfo {
    BuildInfo {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        release_version: Some(env!("CREG_DESKTOP_RELEASE_VERSION").to_string())
            .filter(|v| !v.is_empty()),
        git_revision: env!("CREG_DESKTOP_GIT_REVISION").to_string(),
        git_dirty: env!("CREG_DESKTOP_GIT_DIRTY").to_string(),
        rustc_version: env!("CREG_DESKTOP_RUSTC_VERSION").to_string(),
        target: env!("CREG_DESKTOP_TARGET").to_string(),
        profile: env!("CREG_DESKTOP_PROFILE").to_string(),
        executable: std::env::current_exe()
            .ok()
            .map(|p| p.display().to_string()),
        cli: CliInfo {
            path: None,
            version: None,
            bundled: false,
            matches_app: None,
            error: None,
        },
    }
}

/// The CLI shipped beside the console executable, if present.
pub fn bundled_cli_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .map(|exe| exe.with_file_name(format!("creg{}", std::env::consts::EXE_SUFFIX)))
        .filter(|candidate| candidate.is_file())
}

/// Parse `creg 0.4.11-testnet` into `0.4.11-testnet`.
pub fn parse_cli_version(stdout: &str) -> Option<String> {
    let line = stdout.lines().next()?.trim();
    let version = line.strip_prefix("creg ")?.trim();
    (!version.is_empty() && !version.contains(char::is_whitespace)).then(|| version.to_string())
}

/// Whether the CLI and the console come from the same release. Without a
/// release version (a local build) the pair is not judged.
pub fn versions_match(release_version: Option<&str>, cli_version: Option<&str>) -> Option<bool> {
    let release = release_version?.trim_start_matches('v');
    Some(cli_version? == release)
}

pub async fn probe_cli(path: &Path, bundled: bool, release_version: Option<&str>) -> CliInfo {
    let mut info = CliInfo {
        path: Some(path.display().to_string()),
        version: None,
        bundled,
        matches_app: None,
        error: None,
    };
    match run_bounded(
        &path.display().to_string(),
        ["--version"],
        Duration::from_secs(5),
        4096,
    )
    .await
    {
        Ok(out) if out.success => match parse_cli_version(&out.stdout) {
            Some(version) => {
                info.matches_app = versions_match(release_version, Some(&version));
                info.version = Some(version);
            }
            None => info.error = Some("unrecognized `creg --version` output".to_string()),
        },
        Ok(out) => info.error = Some(format!("creg --version failed: {}", out.stderr_summary())),
        Err(err) => info.error = Some(format!("{err:#}")),
    }
    info
}

pub async fn build_info(fallback_cli: Option<PathBuf>) -> BuildInfo {
    let mut info = static_info();
    let bundled = bundled_cli_path();
    let is_bundled = bundled.is_some();
    info.cli = match bundled.or(fallback_cli) {
        Some(path) => probe_cli(&path, is_bundled, info.release_version.as_deref()).await,
        None => CliInfo {
            path: None,
            version: None,
            bundled: false,
            matches_app: None,
            error: Some("no creg CLI was found next to the console or on PATH".to_string()),
        },
    };
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_version_output_is_parsed_strictly() {
        assert_eq!(
            parse_cli_version("creg 0.4.11-testnet\n").as_deref(),
            Some("0.4.11-testnet")
        );
        assert_eq!(parse_cli_version("creg-other 1.0"), None);
        assert_eq!(parse_cli_version(""), None);
        assert_eq!(parse_cli_version("creg  \n"), None);
    }

    #[test]
    fn release_pairs_must_match_and_local_builds_are_not_judged() {
        assert_eq!(
            versions_match(Some("v0.4.11-testnet"), Some("0.4.11-testnet")),
            Some(true)
        );
        assert_eq!(
            versions_match(Some("0.4.12-testnet"), Some("0.4.11-testnet")),
            Some(false)
        );
        assert_eq!(versions_match(None, Some("0.4.11-testnet")), None);
        assert_eq!(versions_match(Some("0.4.11-testnet"), None), None);
    }

    #[test]
    fn static_info_reports_embedded_identity() {
        let info = static_info();
        assert_eq!(info.app_version, env!("CARGO_PKG_VERSION"));
        assert!(!info.git_revision.is_empty());
        assert!(["true", "false", "unknown"].contains(&info.git_dirty.as_str()));
    }
}
