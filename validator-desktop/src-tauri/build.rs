use std::process::Command;

// Generated together with the ACL permissions (WP-6.1): one list drives the
// build-time manifest, the capability file and the drift test in lib.rs.
include!("src/commands.rs");

/// Embed build identity so the console can show exactly which build it is
/// (Validator Desktop audit finding 1). Release builds set the values through
/// the environment; local builds fall back to git and rustc.
fn main() {
    let git = |args: &[&str]| -> Option<String> {
        let out = Command::new("git").args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let revision = std::env::var("CREG_BUILD_REVISION")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| git(&["rev-parse", "HEAD"]))
        .unwrap_or_else(|| "unknown".to_string());
    // Empty `git status` output means clean, so this does not use `git()`,
    // which treats empty output as "unavailable".
    let dirty = std::env::var("CREG_BUILD_DIRTY").ok().unwrap_or_else(|| {
        Command::new("git")
            .args(["status", "--porcelain", "--untracked-files=no", "--", "."])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map_or("unknown".to_string(), |out| {
                (!out.stdout.iter().all(u8::is_ascii_whitespace)).to_string()
            })
    });
    let release_version = std::env::var("CREG_RELEASE_VERSION")
        .ok()
        .map(|v| v.trim().trim_start_matches('v').to_string())
        .filter(|v| !v.is_empty());
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let rustc_version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    println!("cargo:rustc-env=CREG_DESKTOP_GIT_REVISION={revision}");
    println!("cargo:rustc-env=CREG_DESKTOP_GIT_DIRTY={dirty}");
    println!(
        "cargo:rustc-env=CREG_DESKTOP_RELEASE_VERSION={}",
        release_version.unwrap_or_default()
    );
    println!("cargo:rustc-env=CREG_DESKTOP_RUSTC_VERSION={rustc_version}");
    println!(
        "cargo:rustc-env=CREG_DESKTOP_TARGET={}",
        std::env::var("TARGET").unwrap_or_default()
    );
    println!(
        "cargo:rustc-env=CREG_DESKTOP_PROFILE={}",
        std::env::var("PROFILE").unwrap_or_default()
    );
    for var in [
        "CREG_BUILD_REVISION",
        "CREG_BUILD_DIRTY",
        "CREG_RELEASE_VERSION",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    // Re-embed the revision after a commit or checkout in local builds.
    if let Some(head) = git(&["rev-parse", "--git-path", "HEAD"]) {
        println!("cargo:rerun-if-changed={head}");
        if let Some(reference) = git(&["symbolic-ref", "-q", "HEAD"]) {
            if let Some(path) = git(&["rev-parse", "--git-path", &reference]) {
                println!("cargo:rerun-if-changed={path}");
            }
        }
    }

    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS));
    tauri_build::try_build(attributes).expect("failed to run tauri-build");
}
