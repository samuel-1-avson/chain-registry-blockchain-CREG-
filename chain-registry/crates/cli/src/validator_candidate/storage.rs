//! Profile storage. Never accept the plaintext compatibility path used by legacy keygen.
use crate::keygen;
use anyhow::{ensure, Context, Result};
use std::{
    fs,
    io::{Read, Write},
    path::{Component, Path},
};
use zeroize::Zeroizing;

// Check the original argument, before Windows can remove parent components.
pub(super) fn input_path(path: &Path) -> Result<std::path::PathBuf> {
    ensure!(
        !path.as_os_str().is_empty() && !path.components().any(|p| p == Component::ParentDir),
        "Invalid candidate file path"
    );
    Ok(std::path::absolute(path)?)
}

pub(super) fn validate_path(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && !path.components().any(|p| p == Component::ParentDir),
        "Invalid candidate file path"
    );
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                ensure!(!meta.is_symlink(), "Candidate paths must not use links");
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    ensure!(
                        meta.file_attributes() & 0x400 == 0,
                        "Candidate paths must not use reparse points"
                    );
                }
                ensure!(
                    !meta.is_dir() || !ancestor.join(".git").try_exists()?,
                    "Candidate storage must be outside Git worktrees"
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => anyhow::bail!("Cannot inspect candidate path"),
        }
    }
    Ok(())
}

// Run a fixed ACL operation, never interpolate a path or secret into shell code.
#[cfg(windows)]
fn windows_acl(path: &Path, initialize: bool) -> Result<()> {
    let system = std::env::var_os("SystemRoot").context("Windows system directory unavailable")?;
    let shell = Path::new(&system).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let output = std::process::Command::new(shell)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent().User
$file = $env:CREG_ACL_TARGET
if ($env:CREG_ACL_CREATE -eq '1') {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    [IO.Directory]::SetAccessControl($file, $acl)
}
$acl = [IO.File]::GetAccessControl($file)
if ($acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $id) {exit 1}
$rules = $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
$found = $false
foreach ($rule in $rules) {
    if ($rule.AccessControlType -ne 'Allow') {continue}
    if ($rule.IdentityReference -eq $id) { $found = $true }
    elseif ($rule.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544') {exit 1}
}
if (!$found) {exit 1}
"#,
        ])
        .env("CREG_ACL_TARGET", path)
        .env("CREG_ACL_CREATE", if initialize { "1" } else { "0" })
        .output()
        .context("Cannot check candidate ACL")?;
    ensure!(output.status.success(), "Owner-only candidate ACL required");
    Ok(())
}

pub(super) fn check_private(path: &Path, directory: bool) -> Result<()> {
    validate_path(path)?;
    let meta = fs::symlink_metadata(path).context("Candidate file unavailable")?;
    ensure!(
        if directory {
            meta.is_dir()
        } else {
            meta.is_file()
        },
        "Unexpected candidate file type"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o077 == 0
                && (directory || meta.nlink() == 1),
            "Owner-only candidate permissions required"
        );
    }
    #[cfg(windows)]
    windows_acl(path, false)?;
    Ok(())
}

pub(super) fn private_dir(path: &Path) -> Result<()> {
    validate_path(path)?;
    if path.try_exists()? {
        return check_private(path, true);
    }
    let parent = path.parent().context("Missing parent directory")?;
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(path)?;
    #[cfg(windows)]
    windows_acl(path, true)?;
    check_private(path, true)
}

pub(super) fn private_write(path: &Path, text: &str) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.create_new(true).write(true).open(path)?;
    check_private(path, false)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn read_input(path: &Path) -> Result<Zeroizing<String>> {
    check_private(path, false)?;
    ai_config::read_secret_file_zeroized(path)
        .map_err(|_| anyhow::anyhow!("Invalid or empty credential file"))
}

pub(super) fn bounded_read(path: &Path, max: u64) -> Result<Vec<u8>> {
    ensure!(fs::metadata(path)?.is_file(), "Expected a regular file");
    let mut data = Vec::new();
    fs::File::open(path)?.take(max + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= max, "File exceeds size limit");
    Ok(data)
}

pub(super) fn write_encrypted(path: &Path, text: &str, pass: &str) -> Result<()> {
    ensure!(!pass.trim().is_empty(), "Empty profile passphrase");
    private_write(path, &keygen::encrypt_key_pub(text, pass)?)
}

pub(super) fn read_encrypted(path: &Path, pass: &str) -> Result<Zeroizing<String>> {
    check_private(path, false)?;
    let bytes = bounded_read(path, 64 * 1024)?;
    let encrypted = std::str::from_utf8(&bytes)?;
    keygen::decrypt_encrypted(encrypted, pass)
        .map(Zeroizing::new)
        .map_err(|_| anyhow::anyhow!("Invalid encrypted candidate file or wrong passphrase"))
}
