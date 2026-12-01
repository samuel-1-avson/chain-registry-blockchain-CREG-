// crates/cli/src/update.rs
// Verified self-update for the `creg` CLI.
//
// Updates are explicit (the caller must pass --yes), use GitHub release
// metadata, require a SHA-256 digest from the release, and stage the binary
// before replacing the currently running executable. No private keys or node
// data are read by this module.

use anyhow::{bail, Context, Result};
use colored::Colorize;
use futures::StreamExt;
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Cursor, Write},
    path::{Path, PathBuf},
    time::Duration,
};

const DEFAULT_GITHUB_REPO: &str = "samuel-1-avson/chain-registry-blockchain-CREG-";
const GITHUB_API: &str = "https://api.github.com";

#[derive(Debug, Clone)]
struct ReleaseCandidate {
    tag: String,
    version: Version,
    asset_name: String,
    download_url: String,
    expected_sha256: String,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    /// GitHub may expose a digest directly; SHA256SUMS remains the fallback
    /// for older releases and is required when this field is absent.
    digest: Option<String>,
}

pub async fn run(check_only: bool, confirm: bool, requested_version: Option<&str>) -> Result<()> {
    let current = compiled_version();
    let requested_tag = requested_version.map(|value| value.trim().to_string());
    let requested = requested_tag.as_deref().map(normalize_tag).transpose()?;
    let repo =
        std::env::var("CREG_GITHUB_REPO").unwrap_or_else(|_| DEFAULT_GITHUB_REPO.to_string());

    println!(
        "{} Checking for creg updates (current: v{})...",
        "→".cyan(),
        current
    );
    if is_dev_build() {
        println!(
            "{} This is a development build (no CREG_RELEASE_VERSION at build time); \
             updating replaces it with the latest published release binary.",
            "ℹ".blue()
        );
    }

    let candidate = fetch_github_release(&repo, requested_tag.as_deref()).await?;

    if requested.is_none() && candidate.version <= current {
        println!(
            "{} Already up to date (v{}; release {})",
            "✓".green(),
            current,
            candidate.tag
        );
        return Ok(());
    }

    println!(
        "{} New release available: {}",
        "⬆".yellow().bold(),
        candidate.tag
    );
    println!("  Current: v{}", current);
    println!("  Target:  {}", candidate.tag);
    println!("  Asset:   {}", candidate.asset_name);

    if check_only {
        println!("\n  Check complete; no files were changed.");
        return Ok(());
    }
    if !confirm {
        println!(
            "\n  {} Update is staged only with explicit confirmation.",
            "ℹ".blue()
        );
        println!("  Re-run: creg update --yes");
        return Ok(());
    }

    install_update(&candidate).await
}

fn compiled_version() -> Version {
    let embedded = env!("CREG_EFFECTIVE_VERSION");
    Version::parse(embedded.trim().trim_start_matches('v'))
        .unwrap_or_else(|_| Version::new(0, 0, 0))
}

fn normalize_tag(value: &str) -> Result<Version> {
    let normalized = value.trim().trim_start_matches('v');
    Version::parse(normalized)
        .with_context(|| format!("release version is not valid semver: {value}"))
}

/// True when this binary was built without `CREG_RELEASE_VERSION`
/// (plain `cargo build`): the effective version falls back to the
/// crate version, so it says nothing about release currency.
fn is_dev_build() -> bool {
    env!("CREG_EFFECTIVE_VERSION") == env!("CARGO_PKG_VERSION")
}

/// Pick the newest non-draft semver release that actually ships a
/// `creg` archive for this platform (F-16). Newest overall is not
/// enough: e.g. `v0.4.10-testnet` ships only the Validator Console, so
/// taking the semver maximum and then failing on its missing archive
/// broke every update check; skip it and fall back to the newest
/// release with a matching asset. With `explicit` (a user-requested
/// tag) there is exactly one candidate and its missing archive is an
/// error that names that tag.
fn pick_release_with_asset(
    releases: Vec<GithubRelease>,
    explicit: bool,
) -> Result<(GithubRelease, GithubAsset)> {
    let mut parsed: Vec<(Version, GithubRelease)> = releases
        .into_iter()
        .filter(|release| !release.draft)
        .filter_map(|release| {
            let version = normalize_tag(&release.tag_name).ok()?;
            Some((version, release))
        })
        .collect();
    parsed.sort_by(|left, right| left.0.cmp(&right.0));

    if explicit {
        let (_, release) = parsed
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("requested release is not a semver release"))?;
        let asset = select_platform_asset(&release.assets, &release.tag_name)?;
        return Ok((release, asset));
    }

    let mut skipped_newest: Option<String> = None;
    while let Some((_, release)) = parsed.pop() {
        match select_platform_asset(&release.assets, &release.tag_name) {
            Ok(asset) => {
                if let Some(skipped) = skipped_newest {
                    println!(
                        "{} Release {} ships no creg archive for this platform; using {} instead.",
                        "ℹ".blue(),
                        skipped,
                        release.tag_name
                    );
                }
                return Ok((release, asset));
            }
            Err(_) => {
                if skipped_newest.is_none() {
                    skipped_newest = Some(release.tag_name.clone());
                }
            }
        }
    }
    Err(anyhow::anyhow!(
        "no GitHub release ships a creg archive for this platform"
    ))
}

async fn fetch_github_release(repo: &str, requested: Option<&str>) -> Result<ReleaseCandidate> {
    let client = http_client()?;
    let releases = if let Some(tag) = requested {
        let url = format!("{GITHUB_API}/repos/{repo}/releases/tags/{tag}");
        vec![client
            .get(url)
            .send()
            .await
            .context("GitHub release request failed")?
            .error_for_status()
            .context("requested GitHub release was not found")?
            .json::<GithubRelease>()
            .await
            .context("GitHub release metadata was not valid JSON")?]
    } else {
        let url = format!("{GITHUB_API}/repos/{repo}/releases?per_page=30");
        client
            .get(url)
            .send()
            .await
            .context("GitHub release list request failed")?
            .error_for_status()
            .context("GitHub release list was unavailable")?
            .json::<Vec<GithubRelease>>()
            .await
            .context("GitHub release list was not valid JSON")?
    };

    let (release, asset) = pick_release_with_asset(releases, requested.is_some())?;
    let version = normalize_tag(&release.tag_name)?;
    let expected_sha256 = match asset.digest.as_deref() {
        Some(digest) => canonical_sha256(digest.strip_prefix("sha256:").unwrap_or(digest))?,
        None => {
            let manifest = release
                .assets
                .iter()
                .find(|asset| asset.name.eq_ignore_ascii_case("SHA256SUMS"))
                .ok_or_else(|| anyhow::anyhow!("release has no SHA256SUMS asset"))?;
            let manifest_bytes = client
                .get(&manifest.browser_download_url)
                .send()
                .await
                .context("SHA256SUMS download failed")?
                .error_for_status()
                .context("SHA256SUMS asset was not available")?
                .bytes()
                .await
                .context("SHA256SUMS asset could not be read")?;
            checksum_for_asset(&manifest_bytes, &asset.name)?
        }
    };

    Ok(ReleaseCandidate {
        tag: release.tag_name,
        version,
        asset_name: asset.name,
        download_url: asset.browser_download_url,
        expected_sha256,
    })
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(format!(
            "creg/{} self-updater",
            env!("CREG_EFFECTIVE_VERSION")
        ))
        .build()
        .context("could not create update HTTP client")
}

fn select_platform_asset(assets: &[GithubAsset], tag: &str) -> Result<GithubAsset> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let arch_names: &[&str] = match arch {
        "x86_64" => &["amd64", "x86_64"],
        "aarch64" => &["arm64", "aarch64"],
        other => &[other],
    };
    let os_names: &[&str] = match os {
        "windows" => &["windows"],
        "macos" => &["macos", "darwin"],
        "linux" => &["linux"],
        other => &[other],
    };
    let tag = tag.trim_start_matches('v');
    let mut candidates = Vec::new();
    for os_name in os_names {
        for arch_name in arch_names {
            candidates.push(format!("chain-registry-v{tag}-{os_name}-{arch_name}.zip"));
            candidates.push(format!(
                "chain-registry-v{tag}-{os_name}-{arch_name}.tar.gz"
            ));
            candidates.push(format!("chain-registry-{tag}-{os_name}-{arch_name}.zip"));
            candidates.push(format!("chain-registry-{tag}-{os_name}-{arch_name}.tar.gz"));
        }
    }
    assets
        .iter()
        .find(|asset| candidates.iter().any(|name| name == &asset.name))
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("release {} has no {}-{} creg archive", tag, os, arch))
}

fn canonical_sha256(value: &str) -> Result<String> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("release checksum is not a canonical SHA-256 digest")
    }
    Ok(normalized)
}

fn checksum_for_asset(manifest: &[u8], asset_name: &str) -> Result<String> {
    let text = std::str::from_utf8(manifest).context("SHA256SUMS is not UTF-8")?;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(digest) = fields.next() else {
            continue;
        };
        let Some(name) = fields.next() else { continue };
        if name.trim_start_matches('*') == asset_name {
            return canonical_sha256(digest);
        }
    }
    bail!("SHA256SUMS does not contain an entry for {asset_name}")
}

async fn install_update(candidate: &ReleaseCandidate) -> Result<()> {
    println!("{} Downloading {}...", "→".cyan(), candidate.asset_name);
    let client = http_client()?;
    let response = client
        .get(&candidate.download_url)
        .timeout(Duration::from_secs(180))
        .send()
        .await
        .context("failed to download update artifact")?
        .error_for_status()
        .context("update artifact was not available")?;
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.context("error reading update artifact")?);
    }
    let actual = hex::encode(Sha256::digest(&bytes));
    if actual != candidate.expected_sha256 {
        bail!(
            "update checksum mismatch (expected {}, got {})",
            candidate.expected_sha256,
            actual
        );
    }
    println!("  {} SHA-256 verified: {}", "✓".green(), &actual[..16]);

    let current_exe = std::env::current_exe().context("cannot determine current executable")?;
    let staging = unique_staging_dir(&current_exe)?;
    fs::create_dir_all(&staging)?;
    let result = (|| -> Result<()> {
        let staged = extract_binaries(&candidate.asset_name, &bytes, &staging)?;
        install_staged_binaries(&current_exe, &staging, &staged)?;
        #[cfg(not(windows))]
        fs::remove_dir_all(&staging).context("could not remove update staging directory")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

fn unique_staging_dir(current_exe: &Path) -> Result<PathBuf> {
    let parent = current_exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("current executable has no parent directory"))?;
    let name = format!(
        ".creg-update-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    );
    Ok(parent.join(name))
}

/// Binaries a release archive carries next to `creg` itself: the
/// PATH shim binaries. Updates must refresh them together with the
/// CLI or shims silently keep gating with an older build.
const COMPANION_BINARIES: [&str; 5] = ["npm", "pip", "cargo-shim", "gem", "mvn"];

fn binary_file_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

/// Extract `creg` and any companion shim binaries present in the
/// archive into `staging`. Returns the staged file names (creg
/// first); older archives containing only `creg` still work.
fn extract_binaries(asset_name: &str, bytes: &[u8], staging: &Path) -> Result<Vec<String>> {
    let wanted: Vec<String> = std::iter::once("creg")
        .chain(COMPANION_BINARIES)
        .map(binary_file_name)
        .collect();
    let mut extracted: Vec<String> = Vec::new();
    let mut extract_one = |name: &str, read: &mut dyn FnMut(&Path) -> Result<()>| -> Result<()> {
        if wanted.iter().any(|w| w == name) && !extracted.iter().any(|e: &String| e == name) {
            let destination = staging.join(name);
            read(&destination)?;
            set_executable(&destination)?;
            extracted.push(name.to_string());
        }
        Ok(())
    };

    if asset_name.ends_with(".zip") {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
            .context("update archive is not a valid ZIP")?;
        for index in 0..archive.len() {
            let mut entry = archive
                .by_index(index)
                .context("could not read ZIP entry")?;
            let Ok(entry_name) = entry.name() else {
                continue;
            };
            let Some(name) = Path::new(entry_name.as_ref())
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            extract_one(&name, &mut |destination| {
                let mut output = File::create(destination)?;
                io::copy(&mut entry, &mut output)?;
                output.flush()?;
                Ok(())
            })?;
        }
    } else if asset_name.ends_with(".tar.gz") || asset_name.ends_with(".tgz") {
        let decoder = flate2::read::GzDecoder::new(Cursor::new(bytes));
        let mut archive = tar::Archive::new(decoder);
        for entry in archive.entries().context("could not read tar archive")? {
            let mut entry = entry.context("could not read tar entry")?;
            let Some(name) = entry
                .path()
                .ok()
                .and_then(|path| path.file_name().map(|name| name.to_owned()))
                .and_then(|name| name.to_str().map(str::to_owned))
            else {
                continue;
            };
            extract_one(&name, &mut |destination| {
                let mut output = File::create(destination)?;
                io::copy(&mut entry, &mut output)?;
                output.flush()?;
                Ok(())
            })?;
        }
    } else {
        // Bare-binary asset (historical): it is the creg binary itself.
        let creg_name = binary_file_name("creg");
        extract_one(&creg_name.clone(), &mut |destination| {
            let mut output = File::create(destination)?;
            output.write_all(bytes)?;
            output.flush()?;
            Ok(())
        })?;
    }

    let creg_name = binary_file_name("creg");
    if !extracted.contains(&creg_name) {
        bail!("update archive does not contain {creg_name}");
    }
    // Keep creg first for the installers below.
    extracted.sort_by_key(|name| name != &creg_name);
    Ok(extracted)
}

fn set_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Install every staged binary next to the current executable.
/// `creg` itself gets the backup/replace dance; companion shim
/// binaries are replaced in place. Refreshes the install directory
/// only — copies previously made into a shim directory are refreshed
/// by re-running `creg setup-shims`, which we remind about.
fn install_staged_binaries(current: &Path, staging: &Path, staged_names: &[String]) -> Result<()> {
    let creg_name = binary_file_name("creg");
    #[cfg(not(windows))]
    let install_dir = current
        .parent()
        .ok_or_else(|| anyhow::anyhow!("current executable has no parent directory"))?;

    #[cfg(windows)]
    {
        install_windows(current, staging, staged_names, &creg_name)
    }
    #[cfg(not(windows))]
    {
        for name in staged_names {
            let staged = staging.join(name);
            let dest = install_dir.join(name);
            if name == &creg_name {
                let backup = current.with_extension("previous");
                let _ = fs::remove_file(&backup);
                fs::rename(current, &backup).context("could not stage the current creg binary")?;
                if let Err(error) = fs::rename(&staged, current) {
                    let _ = fs::rename(&backup, current);
                    return Err(error).context("could not install the updated creg binary");
                }
                let _ = fs::remove_file(backup);
            } else {
                // Rename overwrites atomically on Unix.
                fs::rename(&staged, &dest)
                    .with_context(|| format!("could not install updated {name}"))?;
            }
        }
        println!(
            "{} creg updated; restart the command to use {}",
            "✓".green().bold(),
            current.display()
        );
        if staged_names.len() > 1 {
            println!(
                "  Companion shim binaries updated in the install directory; \
                 if you use PATH shims from a shim directory, rerun `creg setup-shims` to refresh those copies."
            );
        }
        Ok(())
    }
}

#[cfg(windows)]
fn install_windows(
    current: &Path,
    staging: &Path,
    _staged_names: &[String],
    creg_name: &str,
) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let staged = staging.join(creg_name);
    let script = staged.with_extension("ps1");
    // The helper replaces creg.exe after this process exits, then
    // copies any other staged *.exe (the shim binaries) beside it.
    fs::write(
        &script,
        r#"param([int]$ParentPid,[string]$Current,[string]$Staged,[string]$Script)
while (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue) { Start-Sleep -Milliseconds 200 }
$Backup = "$Current.previous"
try {
  if (Test-Path -LiteralPath $Backup) { Remove-Item -LiteralPath $Backup -Force }
  Move-Item -LiteralPath $Current -Destination $Backup -Force
  Move-Item -LiteralPath $Staged -Destination $Current -Force
  Remove-Item -LiteralPath $Backup -Force -ErrorAction SilentlyContinue
} catch {
  if ((Test-Path -LiteralPath $Backup) -and !(Test-Path -LiteralPath $Current)) {
    Move-Item -LiteralPath $Backup -Destination $Current -Force
  }
  exit 1
}
$StageDir = Split-Path -Parent $Staged
$InstallDir = Split-Path -Parent $Current
Get-ChildItem -LiteralPath $StageDir -Filter *.exe -File -ErrorAction SilentlyContinue | ForEach-Object {
  Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $InstallDir $_.Name) -Force
}
Remove-Item -LiteralPath $Script -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
"#,
    )?;
    let parent_pid = std::process::id().to_string();
    let current_arg = current.to_string_lossy().into_owned();
    let staged_arg = staged.to_string_lossy().into_owned();
    let script_arg = script.to_string_lossy().into_owned();
    std::process::Command::new("powershell.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_arg)
        .arg(&parent_pid)
        .arg(&current_arg)
        .arg(&staged_arg)
        .arg(&script_arg)
        .spawn()
        .context("could not start the Windows updater helper")?;
    println!(
        "  Companion shim binaries are staged with it; if you use PATH shims from a shim directory, rerun `creg setup-shims` after the update to refresh those copies."
    );
    println!(
        "{} Update verified and staged; the helper will replace the binary after this process exits.",
        "✓".green().bold()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_manifest_accepts_unix_and_windows_forms() {
        let digest = "ab".repeat(32);
        let unix = format!("{digest}  chain-registry-v0.4.2-linux-amd64.tar.gz\n");
        let windows = format!("{digest} *chain-registry-v0.4.2-windows-amd64.zip\n");
        assert_eq!(
            checksum_for_asset(unix.as_bytes(), "chain-registry-v0.4.2-linux-amd64.tar.gz")
                .unwrap(),
            digest
        );
        assert_eq!(
            checksum_for_asset(
                windows.as_bytes(),
                "chain-registry-v0.4.2-windows-amd64.zip"
            )
            .unwrap(),
            digest
        );
    }

    #[test]
    fn extract_binaries_pulls_creg_and_shims_only() {
        use std::io::Write as _;
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, body) in [
                ("creg", "cli-bytes"),
                ("npm", "shim-bytes"),
                ("cargo-shim", "shim-bytes"),
                ("testnet/chain-spec.json", "{}"),
                ("README.txt", "ignore me"),
            ] {
                let file_name = if name.contains('/') {
                    name.to_string()
                } else {
                    binary_file_name(name)
                };
                zip.start_file(file_name, opts).unwrap();
                zip.write_all(body.as_bytes()).unwrap();
            }
            zip.finish().unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let staged = extract_binaries("creg.zip", buf.get_ref(), dir.path()).unwrap();
        assert_eq!(staged[0], binary_file_name("creg"), "creg stays first");
        assert!(staged.contains(&binary_file_name("npm")), "{staged:?}");
        assert!(
            staged.contains(&binary_file_name("cargo-shim")),
            "{staged:?}"
        );
        assert_eq!(staged.len(), 3, "only creg + present shims: {staged:?}");
        assert_eq!(
            std::fs::read_to_string(dir.path().join(binary_file_name("npm"))).unwrap(),
            "shim-bytes"
        );
    }

    #[test]
    fn extract_binaries_requires_creg() {
        use std::io::Write as _;
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            zip.start_file(
                binary_file_name("npm"),
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(b"shim only").unwrap();
            zip.finish().unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(extract_binaries("creg.zip", buf.get_ref(), dir.path()).is_err());
    }

    #[test]
    fn invalid_checksums_are_rejected() {
        assert!(canonical_sha256("not-a-digest").is_err());
        assert!(checksum_for_asset(b"deadbeef  other.zip\n", "creg.zip").is_err());
    }

    fn release(tag: &str, assets: &[&str]) -> GithubRelease {
        GithubRelease {
            tag_name: tag.into(),
            draft: false,
            assets: assets
                .iter()
                .map(|name| GithubAsset {
                    name: (*name).into(),
                    browser_download_url: format!("https://example.invalid/{name}"),
                    digest: None,
                })
                .collect(),
        }
    }

    fn creg_assets(tag: &str) -> Vec<String> {
        [
            "linux-amd64.tar.gz",
            "macos-amd64.tar.gz",
            "windows-amd64.zip",
        ]
        .iter()
        .map(|suffix| format!("chain-registry-{tag}-{suffix}"))
        .collect()
    }

    #[test]
    fn pick_release_skips_newest_without_creg_archive() {
        // Mirrors the live repo: newest semver is desktop-only (F-16).
        let v49_owned = creg_assets("v0.4.9-testnet");
        let v49: Vec<&str> = v49_owned.iter().map(String::as_str).collect();
        let releases = vec![
            release("v0.4.9-testnet", &v49),
            release("v0.4.10-testnet", &["creg-validator-console.zip"]),
            release("testnet-r29", &["explorer.tar.gz"]),
        ];
        let (picked, asset) = pick_release_with_asset(releases, false).unwrap();
        assert_eq!(picked.tag_name, "v0.4.9-testnet");
        assert!(asset.name.contains("v0.4.9-testnet"), "{}", asset.name);
    }

    #[test]
    fn pick_release_explicit_tag_without_archive_is_an_error() {
        let releases = vec![release("v0.4.10-testnet", &["console.zip"])];
        let err = pick_release_with_asset(releases, true).unwrap_err();
        assert!(err.to_string().contains("0.4.10"), "{err:#}");
    }

    #[test]
    fn pick_release_errors_when_none_ship_an_archive() {
        let releases = vec![release("v1.0.0", &["notes.txt"])];
        assert!(pick_release_with_asset(releases, false).is_err());
        assert!(pick_release_with_asset(Vec::new(), false).is_err());
    }

    #[test]
    fn tags_normalize_to_semver() {
        assert_eq!(
            normalize_tag("v0.4.2-testnet").unwrap().to_string(),
            "0.4.2-testnet"
        );
    }
}
