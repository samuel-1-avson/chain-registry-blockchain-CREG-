// crates/cli/src/intercept.rs
// Manages the PATH shims that transparently intercept package manager calls.
//
// The shims are dedicated binaries built next to `creg` (`npm`, `pip`,
// `cargo-shim`, `gem`, `mvn` in `crates/cli/Cargo.toml`). Setup copies
// those binaries into the shim directory under the intercepted names
// (`~/.local/bin` on Unix, `%LOCALAPPDATA%\creg\bin` on Windows).
//
// It never generates wrappers that call `creg <tool> …` (no such
// subcommands exist — that was the old, broken Windows behaviour,
// F-06), and never substitutes the `creg` binary itself for a missing
// shim binary: a missing sibling is a loud error, not a silent dud.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

const SHIM_TARGETS: &[(&str, &str)] = &[
    ("npm", "npm"),
    ("pip", "pip"),
    ("pip3", "pip"),
    ("cargo", "cargo-shim"),
    ("gem", "gem"),
    ("mvn", "mvn"),
];

/// File name of a built shim binary next to `creg` (`cargo-shim.exe`
/// on Windows, `cargo-shim` elsewhere).
fn shim_binary_file_name(bin_name: &str) -> String {
    if cfg!(windows) {
        format!("{bin_name}.exe")
    } else {
        bin_name.to_string()
    }
}

/// File name an intercepted tool is installed under in the shim dir.
fn shim_dest_file_name(shim_name: &str) -> String {
    shim_binary_file_name(shim_name)
}

/// Locate the built shim binary for `bin_name` next to the running
/// executable. There is deliberately no fallback to the `creg` binary
/// itself — `creg` has no argv[0] dispatch, so a copy under the name
/// `npm` could never work (F-06).
fn locate_shim_binary(current_exe: &Path, bin_name: &str) -> Result<PathBuf> {
    let exe_dir = current_exe.parent().unwrap_or(Path::new("."));
    let candidate = exe_dir.join(shim_binary_file_name(bin_name));
    if candidate.is_file() {
        Ok(candidate)
    } else {
        bail!(
            "shim binary {} not found next to {} — install a release archive that \
             ships the shim binaries alongside creg, or build them with \
             `cargo build -p chain-registry-cli` (all [[bin]] targets)",
            candidate.display(),
            current_exe.display()
        );
    }
}

/// Install shim binaries into `shim_dir` (defaults to ~/.local/bin on Unix,
/// %LOCALAPPDATA%\creg\bin on Windows). The user PATH is only modified
/// (Windows registry) when the default directory is used; a custom
/// `--shim-dir` never touches PATH.
pub fn setup_shims(shim_dir: Option<&Path>) -> Result<()> {
    let using_default_dir = shim_dir.is_none();
    let dir = shim_dir.map(PathBuf::from).unwrap_or_else(default_shim_dir);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("Cannot create shim dir: {}", dir.display()))?;

    let current_exe = std::env::current_exe()?;

    // Resolve every source first so a missing binary fails before
    // anything is copied or PATH is touched.
    let mut installs = Vec::new();
    for (shim_name, bin_name) in SHIM_TARGETS {
        installs.push((
            locate_shim_binary(&current_exe, bin_name)?,
            dir.join(shim_dest_file_name(shim_name)),
        ));
    }
    for (source, dest) in &installs {
        std::fs::copy(source, dest)
            .with_context(|| format!("Failed to copy shim to {}", dest.display()))?;
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(dest)?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(dest, perms)?;
        }
        println!("  ✓ Installed shim: {}", dest.display());
    }

    #[cfg(windows)]
    if using_default_dir {
        try_register_windows_path(&dir);
    }

    println!("\n  Shim directory: {}", dir.display());
    print_path_instructions(&dir, using_default_dir);
    Ok(())
}

/// Remove shims from `shim_dir` (default: the standard shim directory).
/// Also deletes legacy `.cmd`/`.ps1` wrappers from older installs, and
/// removes the default directory from the user PATH (Windows) when the
/// default directory is being cleaned.
pub fn remove_shims(shim_dir: Option<&Path>) -> Result<()> {
    let using_default_dir = shim_dir.is_none();
    let dir = shim_dir.map(PathBuf::from).unwrap_or_else(default_shim_dir);
    for (shim_name, _) in SHIM_TARGETS {
        let mut candidates = vec![dir.join(shim_dest_file_name(shim_name))];
        #[cfg(windows)]
        {
            candidates.push(dir.join(format!("{shim_name}.cmd")));
            candidates.push(dir.join(format!("{shim_name}.ps1")));
        }
        for path in candidates {
            if path.exists() {
                std::fs::remove_file(&path)?;
                println!("  ✓ Removed shim: {}", path.display());
            }
        }
    }
    #[cfg(windows)]
    if using_default_dir {
        try_unregister_windows_path(&dir);
    }
    Ok(())
}

/// Attempt to prepend `dir` to the user-level PATH via PowerShell.
/// This is a best-effort helper — failure is non-fatal.
#[cfg(windows)]
fn try_register_windows_path(dir: &Path) {
    let dir_str = dir.display().to_string();

    // Build the PowerShell snippet that prepends the shim dir to User PATH.
    let ps_script = format!(
        r#"$target = [System.EnvironmentVariableTarget]::User; \
$current = [Environment]::GetEnvironmentVariable('PATH', $target); \
if ($current -notlike '*{dir}*') {{ \
    [Environment]::SetEnvironmentVariable('PATH', '{dir};' + $current, $target); \
    Write-Host 'PATH updated successfully.' \
}} else {{ \
    Write-Host 'PATH already contains shim directory.' \
}}"#,
        dir = dir_str
    );

    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_script])
        .status();

    match status {
        Ok(s) if s.success() => println!("  ✓ Added shim directory to user PATH via registry."),
        _ => {
            eprintln!(
                "  ⚠ Could not update PATH automatically. Run this in PowerShell:\n\
                 $p=[System.EnvironmentVariableTarget]::User;\
                 [Environment]::SetEnvironmentVariable('PATH','{};'+[Environment]::GetEnvironmentVariable('PATH',$p),$p)",
                dir_str
            );
        }
    }
}

/// Best-effort inverse of [`try_register_windows_path`]: remove the
/// exact shim-dir entry from the user PATH.
#[cfg(windows)]
fn try_unregister_windows_path(dir: &Path) {
    let dir_str = dir.display().to_string();
    let ps_script = format!(
        r#"$target = [System.EnvironmentVariableTarget]::User; \
$current = [Environment]::GetEnvironmentVariable('PATH', $target); \
$parts = $current -split ';' | Where-Object {{ $_ -ne '' -and $_ -ne '{dir}' }}; \
$newPath = $parts -join ';'; \
if ($newPath -ne $current) {{ \
    [Environment]::SetEnvironmentVariable('PATH', $newPath, $target); \
    Write-Host 'PATH entry removed.' \
}} else {{ \
    Write-Host 'PATH did not contain the shim directory.' \
}}"#,
        dir = dir_str
    );

    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_script])
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("  ✓ Removed shim directory from user PATH (restart your terminal).")
        }
        _ => {
            eprintln!(
                "  ⚠ Could not update PATH automatically. Remove '{}' from your user PATH manually.",
                dir_str
            );
        }
    }
}

// ── Shared ───────────────────────────────────────────────────────────────────

fn print_path_instructions(dir: &Path, using_default_dir: bool) {
    #[cfg(windows)]
    {
        if using_default_dir {
            println!(
                "  Restart your terminal (or open a new one) for PATH changes to take effect."
            );
        } else {
            println!(
                "  Custom shim directory: PATH was not modified. Prepend it yourself:\n    \
                 $env:PATH = '{};' + $env:PATH",
                dir.display()
            );
        }
    }

    #[cfg(not(windows))]
    {
        let _ = using_default_dir;
        println!("  Add to your shell profile to persist:");
        println!("    export PATH=\"{}:$PATH\"", dir.display());
    }
}

pub(crate) fn default_shim_dir() -> PathBuf {
    #[cfg(windows)]
    {
        // %LOCALAPPDATA%\creg\bin  (e.g. C:\Users\Alice\AppData\Local\creg\bin)
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("C:\\creg"))
            .join("creg")
            .join("bin")
    }
    #[cfg(not(windows))]
    {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join(".local")
            .join("bin")
    }
}

/// True when `path` is a binary sitting in the CREG shim directory.
pub(crate) fn path_is_in_shim_dir(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    match (parent.canonicalize(), default_shim_dir().canonicalize()) {
        (Ok(parent), Ok(shim)) => parent == shim,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_shim_dir_is_under_creg_or_local_bin() {
        let dir = default_shim_dir();
        let rendered = dir.to_string_lossy().replace('\\', "/").to_lowercase();
        assert!(
            rendered.contains("/creg/bin") || rendered.ends_with("/.local/bin"),
            "unexpected shim dir {rendered}"
        );
    }

    #[test]
    fn shim_file_names_match_built_binaries() {
        // Dest names are the intercepted tool names; sources are the
        // [[bin]] names from crates/cli/Cargo.toml.
        for (shim_name, bin_name) in SHIM_TARGETS {
            let dest = shim_dest_file_name(shim_name);
            let source = shim_binary_file_name(bin_name);
            if cfg!(windows) {
                assert_eq!(dest, format!("{shim_name}.exe"));
                assert_eq!(source, format!("{bin_name}.exe"));
            } else {
                assert_eq!(dest, *shim_name);
                assert_eq!(source, *bin_name);
            }
        }
        assert_eq!(shim_binary_file_name("cargo-shim"), {
            if cfg!(windows) {
                "cargo-shim.exe"
            } else {
                "cargo-shim"
            }
        });
    }

    #[test]
    fn missing_shim_binary_is_a_loud_error_not_a_fallback() {
        let exe = std::env::temp_dir().join("creg-no-such-dir").join("creg");
        let err = locate_shim_binary(&exe, "npm").unwrap_err().to_string();
        assert!(err.contains("not found next to"), "{err}");
    }

    #[test]
    fn path_outside_shim_dir_is_not_filtered() {
        let outsider = std::env::temp_dir().join("not-a-creg-shim").join("npm");
        assert!(!path_is_in_shim_dir(&outsider));
    }
}
