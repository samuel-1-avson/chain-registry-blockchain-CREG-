//! P2-02 per-ecosystem phase plan (SBX-06).
//!
//! A package is unpacked **on the host** into a bounded scratch directory, then
//! each phase is a separate nsjail invocation sharing that directory. Exit codes,
//! timeouts and the phase list are recorded by the host, so a package cannot
//! spoof a phase result. Artifact type is detected from the archive bytes, not
//! from the file name.

use anyhow::{Context, Result};
use common::PackageId;
use creg_unpack::unpack_tarball;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::path::Path;

pub const GUEST_PHASE_DIR: &str = "/phase";
pub const GUEST_PKG_DIR: &str = "/work/pkg";
pub const GUEST_CARGO_OUT_DIR: &str = "/work/out";
pub const GUEST_PY_SITE_DIR: &str = "/work/site";
pub const GUEST_CARGO_BUILD_SCRIPT: &str = "/tmp/creg-build-script";
/// Upper bound on metadata members read while planning (WHEEL, gem metadata).
/// Archives are untrusted; do not let a compressed member grow host memory.
const MAX_METADATA_BYTES: usize = 1024 * 1024;

/// Artifact kinds whose execution path is implemented by P2-02.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactType {
    NpmTarball,
    PyPiSdist,
    PyPiWheel,
    CargoCrate,
    RubyGem,
    MavenJar,
    Unknown,
}

impl ArtifactType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NpmTarball => "npm_tarball",
            Self::PyPiSdist => "pypi_sdist",
            Self::PyPiWheel => "pypi_wheel",
            Self::CargoCrate => "cargo_crate",
            Self::RubyGem => "ruby_gem",
            Self::MavenJar => "maven_jar",
            Self::Unknown => "unknown",
        }
    }

    /// True when P2-02 can execute at least the install/import phase for it.
    pub fn is_supported(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// One host-directed phase. `command` is a trusted shell command authored here,
/// not bytes supplied by the package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseSpec {
    pub name: &'static str,
    pub command: String,
    /// True when the phase is expected to execute package-controlled code (and
    /// therefore can count as coverage); false for host tooling phases such as
    /// installing a wheel that has already been built.
    pub executes_package_code: bool,
    /// P3-06: per-phase environment for CI/developer trigger profiles.
    pub env: BTreeMap<String, String>,
    /// P3-06: clock offset for the runtime time-shift shims.
    pub clock_offset_secs: i64,
}

impl PhaseSpec {
    fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }

    fn with_clock(mut self, offset_secs: i64) -> Self {
        self.clock_offset_secs = offset_secs;
        self
    }
}

/// A trusted auxiliary file copied read-only to `/phase` (for example the npm
/// lifecycle helper). The package can read these files but cannot modify them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseAsset {
    pub name: &'static str,
    pub content: &'static str,
    pub executable: bool,
}

/// Host-side preparation required before the first phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPayload {
    /// Unpack a tar archive and strip a single top-level directory.
    TarToPkg,
    /// Unpack a `.gem` outer tar, then its `data.tar.gz` payload.
    GemToPkg,
    /// Copy the original archive compactly to `/work/<name>`.
    CopyArchive(String),
    /// Nothing to prepare (coverage gap/unknown).
    None,
}

#[derive(Debug, Clone)]
pub struct PhasePlan {
    pub artifact_type: ArtifactType,
    pub phases: Vec<PhaseSpec>,
    pub assets: Vec<PhaseAsset>,
    pub payload: HostPayload,
    /// Non-empty when the plan cannot cover the artifact (for example a Cargo
    /// crate with build-dependencies before the P5-05 mirror).
    pub coverage_gap: Option<String>,
}

impl PhasePlan {
    pub fn phase_names(&self) -> Vec<&'static str> {
        self.phases.iter().map(|p| p.name).collect()
    }
}

const NPM_LIFECYCLE_HELPER: &str = r#"import fs from "node:fs";
import { spawnSync } from "node:child_process";

const lifecycle = process.argv[2] || "";
const pkg = JSON.parse(fs.readFileSync("/work/pkg/package.json", "utf8"));
const scripts = pkg.scripts || {};
const visiting = new Set();

function run(name) {
  if (visiting.has(name) || !scripts[name]) {
    return 0;
  }
  const script = scripts[name];
  // A lifecycle script that only forwards to another npm script must not call
  // the npm CLI (Node 24's npm process does not exit under the jail). Resolve
  // the common `npm run <name>` form in this trusted helper instead.
  const forwarded = String(script).match(/^\s*npm\s+(?:run|run-script)\s+([A-Za-z0-9:_-]+)\s*$/);
  if (forwarded) {
    visiting.add(name);
    const status = run(forwarded[1]);
    visiting.delete(name);
    return status;
  }
  visiting.add(name);
  const result = spawnSync("/bin/sh", ["-c", String(script)], {
    cwd: "/work/pkg",
    stdio: "inherit",
    env: process.env,
  });
  visiting.delete(name);
  if (result.error) {
    console.error(result.error);
    return 1;
  }
  return result.status === null ? 1 : result.status;
}

process.exit(run(lifecycle));
"#;

const PY_IMPORT_HELPER: &str = r#"import glob
import os
import sys

site = "/work/site"
sys.path.insert(0, site)
names = set()
for top_level in glob.glob(os.path.join(site, "*.dist-info", "top_level.txt")):
    with open(top_level, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if line:
                names.add(line.split(".")[0])
if not names:
    for entry in os.listdir(site):
        path = os.path.join(site, entry)
        if os.path.isdir(path) and not entry.endswith((".dist-info", ".data", "__pycache__")):
            names.add(entry)
if not names:
    print("CREG-PY-IMPORT: no top-level modules discovered")
    sys.exit(3)
failed = []
for name in sorted(names):
    try:
        __import__(name)
        print(f"CREG-PY-IMPORT: imported {name}")
    except BaseException as exc:
        failed.append(name)
        print(f"CREG-PY-IMPORT: failed {name}: {exc}", file=sys.stderr)
if failed and len(failed) == len(names):
    sys.exit(1)
"#;

const JAR_LOADER_SOURCE: &str = r#"import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.Enumeration;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public final class JarLoader {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: JarLoader <jar>");
            System.exit(2);
        }
        int loaded = 0;
        int failed = 0;
        try (JarFile jar = new JarFile(args[0])) {
            URLClassLoader loader = new URLClassLoader(
                new URL[] { new File(args[0]).toURI().toURL() },
                JarLoader.class.getClassLoader()
            );
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                String entry = entries.nextElement().getName();
                if (!entry.endsWith(".class")
                    || entry.startsWith("META-INF/versions/")
                    || entry.equals("module-info.class")) {
                    continue;
                }
                String class_name = entry.substring(0, entry.length() - 6).replace('/', '.');
                try {
                    Class.forName(class_name, true, loader);
                    System.out.println("CREG-JAR-LOADED: " + class_name);
                    loaded++;
                } catch (Throwable failure) {
                    System.err.println("CREG-JAR-FAILED: " + class_name + ": " + failure);
                    failed++;
                }
            }
        }
        System.out.println("CREG-JAR-SUMMARY: loaded=" + loaded + " failed=" + failed);
        if (loaded == 0) {
            System.exit(3);
        }
    }
}
"#;

const TIME_SHIFT_JS: &str = r#"// P3-06 runtime clock shim (loaded via NODE_OPTIONS).
const RealDate = Date;
const offset = Number(process.env.CLOCK_OFFSET_SECS || "0") * 1000;
if (Number.isFinite(offset) && offset !== 0) {
  class ShiftedDate extends RealDate {
    constructor(...args) {
      if (args.length === 0) super(RealDate.now() + offset);
      else super(...args);
    }
    static now() { return RealDate.now() + offset; }
  }
  global.Date = ShiftedDate;
}
"#;

const TIME_SHIFT_PY: &str = r#"# P3-06 runtime clock shim (loaded via PYTHONPATH=/phase).
import os
import time as _time
_real_time = _time.time
_real_time_ns = getattr(_time, "time_ns", None)
_offset = float(os.environ.get("CLOCK_OFFSET_SECS", "0") or "0")
if _offset:
    _time.time = lambda: _real_time() + _offset
    if _real_time_ns is not None:
        _time.time_ns = lambda: _real_time_ns() + int(_offset * 1_000_000_000)
"#;

const TIME_SHIFT_RB: &str = r#"# P3-06 runtime clock shim (loaded via RUBYOPT=-r/phase/time-shift.rb).
offset = ENV.fetch("CLOCK_OFFSET_SECS", "0").to_f
if offset != 0.0
  class << Time
    alias_method :creg_real_now, :now unless method_defined?(:creg_real_now)
    def now
      creg_real_now + offset
    end
  end
end
"#;

fn phase(name: &'static str, command: impl Into<String>) -> PhaseSpec {
    PhaseSpec {
        name,
        command: command.into(),
        executes_package_code: true,
        env: BTreeMap::new(),
        clock_offset_secs: 0,
    }
}

fn host_phase(name: &'static str, command: impl Into<String>) -> PhaseSpec {
    PhaseSpec {
        name,
        command: command.into(),
        executes_package_code: false,
        env: BTreeMap::new(),
        clock_offset_secs: 0,
    }
}

const TRIGGER_CLOCK_OFFSET_SECS: i64 = 5 * 365 * 24 * 60 * 60;

fn ci_trigger_env() -> BTreeMap<String, String> {
    [
        ("CI", "true"),
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_WORKFLOW", "creg-sandbox"),
        ("GITHUB_RUN_ID", "1"),
        ("GITHUB_SHA", "0000000000000000000000000000000000000000"),
        ("RUNNER_OS", "Linux"),
        ("RUNNER_ARCH", "X64"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn time_shift_env() -> BTreeMap<String, String> {
    [
        ("CLOCK_OFFSET_SECS", TRIGGER_CLOCK_OFFSET_SECS.to_string()),
        ("SANDBOX_CLOCK_MECHANISM", "runtime-shim".to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn npm_bin_paths(tarball_bytes: &[u8]) -> Vec<String> {
    let Ok(archive) = unpack_tarball(tarball_bytes) else {
        return Vec::new();
    };
    let Some(package_json) = archive
        .files
        .iter()
        .find(|file| file.path.ends_with("package.json"))
    else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&package_json.text_lossy()) else {
        return Vec::new();
    };
    let Some(bin) = value.get("bin") else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    if let Some(path) = bin.as_str() {
        paths.push(path.to_string());
    }
    if let Some(map) = bin.as_object() {
        for path in map.values().filter_map(|v| v.as_str()) {
            paths.push(path.to_string());
        }
    }
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .filter(|path| {
            !path.is_empty()
                && !path.starts_with('/')
                && !path.split('/').any(|part| part == ".." || part == ".")
                && path
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
        })
        .collect()
}

fn npm_script_names(tarball_bytes: &[u8]) -> BTreeSet<String> {
    let Ok(archive) = unpack_tarball(tarball_bytes) else {
        return BTreeSet::new();
    };
    let Some(package_json) = archive
        .files
        .iter()
        .find(|file| file.path.ends_with("package.json"))
    else {
        return BTreeSet::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&package_json.text_lossy()) else {
        return BTreeSet::new();
    };
    value
        .get("scripts")
        .and_then(|scripts| scripts.as_object())
        .map(|scripts| scripts.keys().cloned().collect())
        .unwrap_or_default()
}

fn npm_phases(scripts: &BTreeSet<String>, bin_paths: &[String]) -> Vec<PhaseSpec> {
    let mut phases: Vec<PhaseSpec> = ["preinstall", "install", "postinstall", "prepare"]
        .into_iter()
        .filter(|lifecycle| scripts.contains(*lifecycle))
        .map(|lifecycle| {
            phase(
                lifecycle,
                format!("exec /usr/local/bin/node /phase/npm-lifecycle.mjs {lifecycle}"),
            )
        })
        .chain(std::iter::once(phase(
            "import",
            "exec /usr/local/bin/node -e 'require(\"/work/pkg\")'",
        )))
        .collect();
    // P3-06: replay the lifecycle that is most likely to contain install-time
    // payloads under CI and under a future clock. The same trusted helper is
    // used, so package bytes still cannot forge phase results.
    if let Some(lifecycle) = ["postinstall", "install", "preinstall", "prepare"]
        .into_iter()
        .find(|name| scripts.contains(*name))
    {
        let command = format!("exec /usr/local/bin/node /phase/npm-lifecycle.mjs {lifecycle}");
        phases.push(phase("install-ci", command.clone()).with_env(ci_trigger_env()));
        phases.push(
            phase(
                "install-time-shift",
                format!("export NODE_OPTIONS='--require /phase/time-shift.js'; {command}"),
            )
            .with_env(time_shift_env())
            .with_clock(TRIGGER_CLOCK_OFFSET_SECS),
        );
    }
    if !bin_paths.is_empty() {
        let mut command = String::from("set -eu; ");
        for path in bin_paths {
            command.push_str(&format!(
                "/usr/local/bin/node {} --help >/dev/null 2>&1 || true; ",
                path
            ));
        }
        phases.push(phase("bin-help", command));
    }
    phases
}

fn pypi_sdist_phases() -> Vec<PhaseSpec> {
    vec![
        phase(
            "build-wheel",
            "/usr/local/bin/python3 -m pip wheel --no-deps --no-index --no-build-isolation /work/pkg -w /work/dist",
        ),
        host_phase(
            "install-wheel",
            "/bin/sh -c 'set -eu; set -- /work/dist/*.whl; test -f \"$1\"; /usr/local/bin/python3 -m pip install --no-deps --no-index --target /work/site \"$1\"'",
        ),
        phase("import", "/usr/local/bin/python3 /phase/py-import.py"),
        phase(
            "import-time-shift",
            "PYTHONPATH=/phase /usr/local/bin/python3 /phase/py-import.py",
        )
        .with_env(time_shift_env())
        .with_clock(TRIGGER_CLOCK_OFFSET_SECS),
    ]
}

fn pypi_wheel_phases(wheel_name: &str) -> Vec<PhaseSpec> {
    vec![
        host_phase(
            "install-wheel",
            format!(
                "/usr/local/bin/python3 -m pip install --no-deps --no-index --target /work/site /work/{wheel_name}"
            ),
        ),
        phase("import", "/usr/local/bin/python3 /phase/py-import.py"),
        phase(
            "import-time-shift",
            "PYTHONPATH=/phase /usr/local/bin/python3 /phase/py-import.py",
        )
        .with_env(time_shift_env())
        .with_clock(TRIGGER_CLOCK_OFFSET_SECS),
    ]
}

fn cargo_build_script_phase(pkg_name: &str, pkg_version: &str) -> PhaseSpec {
    let major = pkg_version.split('.').next().unwrap_or("0");
    let minor = pkg_version.split('.').nth(1).unwrap_or("0");
    let patch = pkg_version.split('.').nth(2).unwrap_or("0");
    phase(
        "cargo-build-script",
        format!(
            "set -eu; \
             export OUT_DIR={out}; mkdir -p \"$OUT_DIR\"; \
             export RUSTUP_HOME=/usr/local/rustup; \
             export CARGO_HOME=/usr/local/cargo; \
             export CARGO_MANIFEST_DIR=/work/pkg; \
             export CARGO_MANIFEST_PATH=/work/pkg/Cargo.toml; \
             export CARGO=/usr/local/cargo/bin/cargo; \
             export RUSTC=/usr/local/cargo/bin/rustc; \
             export RUSTDOC=/usr/local/cargo/bin/rustdoc; \
             export TARGET=x86_64-unknown-linux-musl; \
             export HOST=x86_64-unknown-linux-musl; \
             export PROFILE=debug; \
             export OPT_LEVEL=0; \
             export DEBUG=true; \
             export NUM_JOBS=1; \
             export CARGO_PKG_NAME={name}; \
             export CARGO_PKG_VERSION={version}; \
             export CARGO_PKG_VERSION_MAJOR={major}; \
             export CARGO_PKG_VERSION_MINOR={minor}; \
             export CARGO_PKG_VERSION_PATCH={patch}; \
             export CARGO_PKG_VERSION_PRE=; \
             export CARGO_CFG_TARGET_OS=linux; \
             export CARGO_CFG_TARGET_ARCH=x86_64; \
             export CARGO_CFG_TARGET_FAMILY=unix; \
             export CARGO_CFG_TARGET_ENV=musl; \
             export CARGO_CFG_TARGET_VENDOR=unknown; \
             export CARGO_CFG_TARGET_POINTER_WIDTH=64; \
             export CARGO_CFG_TARGET_ENDIAN=little; \
             /usr/local/cargo/bin/rustc --edition=2021 /work/pkg/build.rs -o {script}; \
             exec {script}",
            out = GUEST_CARGO_OUT_DIR,
            script = GUEST_CARGO_BUILD_SCRIPT,
            name = pkg_name,
            version = pkg_version,
            major = major,
            minor = minor,
            patch = patch,
        ),
    )
}

fn ruby_phases(pkg_name: &str) -> Vec<PhaseSpec> {
    let escaped = pkg_name.replace('\\', "\\\\").replace('\'', "'\\''");
    vec![
        phase(
            "extconf",
            "set -eu; \
             for extconf in $(find /work/pkg -name extconf.rb -type f); do \
               (cd \"$(dirname \"$extconf\")\" && /usr/local/bin/ruby ./extconf.rb); \
             done",
        ),
        phase(
            "import",
            format!(
                "/usr/local/bin/ruby -I/work/pkg/lib -e 'begin; require ARGV.fetch(0); rescue LoadError => e; warn e.message; exit 1; end' '{escaped}'"
            ),
        )
        .with_clock(0),
        phase(
            "import-time-shift",
            format!(
                "RUBYOPT=-r/phase/time-shift.rb /usr/local/bin/ruby -I/work/pkg/lib -e 'begin; require ARGV.fetch(0); rescue LoadError => e; warn e.message; exit 1; end' '{escaped}'"
            ),
        )
        .with_env(time_shift_env())
        .with_clock(TRIGGER_CLOCK_OFFSET_SECS),
    ]
}

fn maven_phases() -> Vec<PhaseSpec> {
    vec![
        phase(
            "load-classes",
            "set -eu; \
             JAVAC=/opt/java/openjdk/bin/javac; JAVA=/opt/java/openjdk/bin/java; \
             test -x \"$JAVAC\" -a -x \"$JAVA\" || { echo 'maven: java/javac missing' >&2; exit 2; }; \
             test -r /phase/JarLoader.java || { echo 'maven: loader source missing' >&2; exit 3; }; \
             mkdir -p /work/loader; \
             \"$JAVAC\" -d /work/loader /phase/JarLoader.java; \
             exec \"$JAVA\" -cp /work/loader:/work/pkg.jar JarLoader /work/pkg.jar",
        ),
    ]
}

fn tar_paths(tarball_bytes: &[u8]) -> Option<Vec<String>> {
    let archive = unpack_tarball(tarball_bytes).ok()?;
    Some(archive.files.into_iter().map(|f| f.path).collect())
}

/// A `.gem` is an uncompressed tar with `metadata.gz` / `data.tar.gz` members.
/// Read only the tar directory entries; no member is decompressed or executed.
fn raw_tar_paths(tarball_bytes: &[u8]) -> Option<Vec<String>> {
    let mut archive = tar::Archive::new(Cursor::new(tarball_bytes));
    let mut paths = Vec::new();
    for entry in archive.entries().ok()? {
        let entry = entry.ok()?;
        let path = entry.path().ok()?.to_string_lossy().to_string();
        paths.push(path);
    }
    Some(paths)
}

fn zip_paths(tarball_bytes: &[u8]) -> Option<Vec<String>> {
    let mut archive = zip::ZipArchive::new(Cursor::new(tarball_bytes)).ok()?;
    let mut paths = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let file = archive.by_index(index).ok()?;
        paths.push(file.name().ok()?.to_string());
    }
    Some(paths)
}

fn any_ends_with(paths: &[String], suffix: &str) -> bool {
    paths.iter().any(|path| path.ends_with(suffix))
}

fn any_contains(paths: &[String], needle: &str) -> bool {
    paths.iter().any(|path| path.contains(needle))
}

fn zip_entry_text(tarball_bytes: &[u8], suffix: &str) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(tarball_bytes)).ok()?;
    let name = archive
        .file_names()
        .filter_map(|name| name.ok())
        .find(|name| name.ends_with(suffix))?
        .to_string();
    let mut file = archive.by_name(&name).ok()?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_METADATA_BYTES as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// PEP 427 wheel name/tag components are restricted; reject anything that could
/// escape the work directory or turn into shell syntax in a phase command.
fn safe_wheel_component(value: &str) -> bool {
    !value.is_empty()
        && !value.contains("..")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Derive a valid wheel filename (`{name}-{version}-{tag}.whl`) because pip
/// rejects the production bind name `package.tar.gz`/`pkg.whl` as malformed.
fn wheel_filename(tarball_bytes: &[u8]) -> Option<String> {
    let paths = zip_paths(tarball_bytes)?;
    let dist_info = paths
        .iter()
        .find(|path| path.ends_with(".dist-info/WHEEL"))?
        .trim_end_matches("/WHEEL")
        .trim_end_matches(".dist-info");
    if !safe_wheel_component(dist_info) {
        return None;
    }
    let wheel_text = zip_entry_text(tarball_bytes, ".dist-info/WHEEL")?;
    let tag = wheel_text
        .lines()
        .find_map(|line| line.strip_prefix("Tag: ").map(str::trim))
        .unwrap_or("py3-none-any");
    if !safe_wheel_component(tag) {
        return None;
    }
    Some(format!("{dist_info}-{tag}.whl"))
}

/// Detect the artifact kind from the archive bytes, not the caller's filename.
pub fn detect_artifact_type(ecosystem: &str, tarball_bytes: &[u8]) -> ArtifactType {
    let eco = ecosystem.trim().to_ascii_lowercase();
    let is_gzip = tarball_bytes.starts_with(&[0x1f, 0x8b]);
    let is_zip = tarball_bytes.starts_with(b"PK\x03\x04");
    if is_gzip {
        let Some(paths) = tar_paths(tarball_bytes) else {
            return ArtifactType::Unknown;
        };
        return match eco.as_str() {
            "npm" if any_ends_with(&paths, "package.json") => ArtifactType::NpmTarball,
            "pip" | "pypi"
                if any_ends_with(&paths, "PKG-INFO")
                    || any_ends_with(&paths, "setup.py")
                    || any_ends_with(&paths, "pyproject.toml") =>
            {
                ArtifactType::PyPiSdist
            }
            "cargo" if any_ends_with(&paths, "Cargo.toml") => ArtifactType::CargoCrate,
            "rubygems" | "gem"
                if any_ends_with(&paths, "metadata.gz") && any_ends_with(&paths, "data.tar.gz") =>
            {
                ArtifactType::RubyGem
            }
            _ => ArtifactType::Unknown,
        };
    }
    if is_zip {
        let Some(paths) = zip_paths(tarball_bytes) else {
            return ArtifactType::Unknown;
        };
        return match eco.as_str() {
            "pip" | "pypi"
                if any_ends_with(&paths, "WHEEL") && any_contains(&paths, ".dist-info/") =>
            {
                ArtifactType::PyPiWheel
            }
            "maven" if any_ends_with(&paths, ".class") => ArtifactType::MavenJar,
            _ => ArtifactType::Unknown,
        };
    }
    if matches!(eco.as_str(), "rubygems" | "gem") {
        if let Some(paths) = raw_tar_paths(tarball_bytes) {
            if any_ends_with(&paths, "metadata.gz") && any_ends_with(&paths, "data.tar.gz") {
                return ArtifactType::RubyGem;
            }
        }
    }
    ArtifactType::Unknown
}

fn cargo_manifest_has_build_dependencies(toml_text: &str) -> bool {
    let Ok(value) = toml::from_str::<toml::Value>(toml_text) else {
        return true;
    };
    value
        .get("build-dependencies")
        .and_then(|v| v.as_table())
        .map(|t| !t.is_empty())
        .unwrap_or(false)
}

fn cargo_manifest_package_name(toml_text: &str, fallback: &str) -> String {
    toml::from_str::<toml::Value>(toml_text)
        .ok()
        .and_then(|v| v.get("package")?.get("name")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| fallback.to_string())
}

fn cargo_manifest_version(toml_text: &str, fallback: &str) -> String {
    toml::from_str::<toml::Value>(toml_text)
        .ok()
        .and_then(|v| {
            v.get("package")?
                .get("version")?
                .as_str()
                .map(str::to_owned)
        })
        .unwrap_or_else(|| fallback.to_string())
}

/// Values exported into the Cargo phase are package-manifest data. Keep them
/// to Cargo's token alphabet so a crafted manifest cannot add shell syntax to
/// the host-authored phase command.
fn safe_cargo_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

/// Read the gem name from the outer `.gem` `metadata.gz` member.
fn gem_metadata_name(tarball_bytes: &[u8]) -> Option<String> {
    let mut archive = tar::Archive::new(Cursor::new(tarball_bytes));
    for entry in archive.entries().ok()? {
        let mut entry = entry.ok()?;
        if entry.path().ok()?.to_string_lossy() != "metadata.gz" {
            continue;
        }
        let mut decoder = flate2::read::GzDecoder::new(&mut entry).take(MAX_METADATA_BYTES as u64);
        let mut text = String::new();
        decoder.read_to_string(&mut text).ok()?;
        return text.lines().find_map(|line| {
            line.strip_prefix("name: ")
                .map(|name| name.trim().to_string())
        });
    }
    None
}

/// Build the phase plan for a package. A `Unknown` plan is returned rather than
/// an error so the caller can fall back to the legacy single install command.
pub fn build_phase_plan(pkg_id: &PackageId, tarball_bytes: &[u8]) -> Result<PhasePlan> {
    let artifact_type = detect_artifact_type(&pkg_id.ecosystem, tarball_bytes);
    let mut assets = Vec::new();
    let payload;
    let phases;
    let mut coverage_gap = None;

    match artifact_type {
        ArtifactType::NpmTarball => {
            assets.push(PhaseAsset {
                name: "npm-lifecycle.mjs",
                content: NPM_LIFECYCLE_HELPER,
                executable: false,
            });
            payload = HostPayload::TarToPkg;
            phases = npm_phases(
                &npm_script_names(tarball_bytes),
                &npm_bin_paths(tarball_bytes),
            );
        }
        ArtifactType::PyPiSdist => {
            assets.push(PhaseAsset {
                name: "py-import.py",
                content: PY_IMPORT_HELPER,
                executable: false,
            });
            payload = HostPayload::TarToPkg;
            phases = pypi_sdist_phases();
        }
        ArtifactType::PyPiWheel => {
            assets.push(PhaseAsset {
                name: "py-import.py",
                content: PY_IMPORT_HELPER,
                executable: false,
            });
            let wheel_name = wheel_filename(tarball_bytes).unwrap_or_else(|| "pkg.whl".into());
            payload = HostPayload::CopyArchive(wheel_name.clone());
            phases = pypi_wheel_phases(&wheel_name);
        }
        ArtifactType::CargoCrate => {
            payload = HostPayload::TarToPkg;
            let archive = unpack_tarball(tarball_bytes)
                .map_err(|e| anyhow::anyhow!("cannot inspect cargo crate: {e}"))?;
            let manifest = archive
                .files
                .iter()
                .find(|f| f.path.ends_with("Cargo.toml"))
                .ok_or_else(|| anyhow::anyhow!("cargo crate has no Cargo.toml"))?;
            let manifest_text = manifest.text_lossy();
            let has_build_rs = archive.files.iter().any(|f| f.path.ends_with("build.rs"));
            if !has_build_rs {
                phases = Vec::new();
                coverage_gap =
                    Some("cargo crate has no build.rs; import build is a P5-05 gap".into());
            } else if cargo_manifest_has_build_dependencies(&manifest_text) {
                phases = Vec::new();
                coverage_gap = Some(
                    "cargo build.rs has build-dependencies; dependency mirror arrives in P5-05"
                        .into(),
                );
            } else {
                let name = cargo_manifest_package_name(&manifest_text, &pkg_id.name);
                let name = if safe_cargo_value(&name) {
                    name
                } else {
                    pkg_id
                        .name
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                        .collect::<String>()
                };
                let version = cargo_manifest_version(&manifest_text, &pkg_id.version);
                let version = if safe_cargo_value(&version) {
                    version
                } else {
                    "0.0.0".into()
                };
                phases = vec![cargo_build_script_phase(&name, &version)];
            }
        }
        ArtifactType::RubyGem => {
            payload = HostPayload::GemToPkg;
            let name = gem_metadata_name(tarball_bytes).unwrap_or_else(|| pkg_id.name.clone());
            phases = ruby_phases(&name);
        }
        ArtifactType::MavenJar => {
            assets.push(PhaseAsset {
                name: "JarLoader.java",
                content: JAR_LOADER_SOURCE,
                executable: false,
            });
            payload = HostPayload::CopyArchive("pkg.jar".into());
            phases = maven_phases();
        }
        ArtifactType::Unknown => {
            payload = HostPayload::None;
            phases = Vec::new();
            coverage_gap = Some("unsupported artifact type for this ecosystem".into());
        }
    }

    assets.push(PhaseAsset {
        name: "time-shift.js",
        content: TIME_SHIFT_JS,
        executable: false,
    });
    assets.push(PhaseAsset {
        name: "time-shift.py",
        content: TIME_SHIFT_PY,
        executable: false,
    });
    assets.push(PhaseAsset {
        name: "time-shift.rb",
        content: TIME_SHIFT_RB,
        executable: false,
    });

    Ok(PhasePlan {
        artifact_type,
        phases,
        assets,
        payload,
        coverage_gap,
    })
}

fn strip_single_root(paths: &[String]) -> Option<String> {
    let mut root: Option<String> = None;
    for path in paths {
        let first = path.split('/').next()?.to_string();
        if first.is_empty() || first == "." || first == ".." {
            return None;
        }
        match &root {
            Some(existing) if existing != &first => return None,
            Some(_) => {}
            None => root = Some(first),
        }
    }
    root
}

fn write_unpacked_pkg(tarball_bytes: &[u8], work_dir: &Path) -> Result<()> {
    let archive =
        unpack_tarball(tarball_bytes).map_err(|e| anyhow::anyhow!("P2-02 unpack failed: {e}"))?;
    write_unpacked_archive(&archive, work_dir, true)
}

fn write_unpacked_archive(
    archive: &creg_unpack::UnpackedArchive,
    work_dir: &Path,
    strip_root: bool,
) -> Result<()> {
    let pkg_dir = work_dir.join("pkg");
    std::fs::create_dir_all(&pkg_dir).context("create /work/pkg")?;
    let paths: Vec<String> = archive.files.iter().map(|f| f.path.clone()).collect();
    let root = if strip_root {
        strip_single_root(&paths)
    } else {
        None
    };
    for file in &archive.files {
        let rel = match &root {
            Some(root) => file
                .path
                .strip_prefix(&format!("{root}/"))
                .unwrap_or(&file.path),
            None => file.path.as_str(),
        };
        if rel.is_empty() {
            continue;
        }
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::Prefix(_)
                )
            })
        {
            anyhow::bail!("unsafe unpacked path '{rel}'");
        }
        let destination = pkg_dir.join(rel_path);
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        std::fs::write(&destination, &file.raw_bytes)
            .with_context(|| format!("write {}", destination.display()))?;
    }
    Ok(())
}

/// `.gem` is an uncompressed tar containing `data.tar.gz`; unpack the nested
/// payload on the host so the jail only runs `extconf.rb` and the import probe.
fn unpack_gem(tarball_bytes: &[u8], work_dir: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(Cursor::new(tarball_bytes));
    let mut data_tgz = None;
    for entry in archive
        .entries()
        .map_err(|e| anyhow::anyhow!("read .gem tar: {e}"))?
    {
        let mut entry = entry.map_err(|e| anyhow::anyhow!("read .gem entry: {e}"))?;
        let path = entry
            .path()
            .map_err(|e| anyhow::anyhow!("read .gem entry path: {e}"))?
            .to_string_lossy()
            .to_string();
        if path == "data.tar.gz" {
            let mut bytes = Vec::new();
            entry
                .read_to_end(&mut bytes)
                .map_err(|e| anyhow::anyhow!("read data.tar.gz: {e}"))?;
            data_tgz = Some(bytes);
            break;
        }
    }
    let data_tgz = data_tgz.ok_or_else(|| anyhow::anyhow!(".gem has no data.tar.gz"))?;
    let archive =
        unpack_tarball(&data_tgz).map_err(|e| anyhow::anyhow!("unpack gem data.tar.gz: {e}"))?;
    write_unpacked_archive(&archive, work_dir, false)
}

/// The package tree is scratch space owned by the host user but consumed by
/// UID 99999. Walk it once and open directory/file permissions so build tools
/// can create outputs regardless of the host umask.
fn make_work_tree_writable(root: &Path) -> Result<()> {
    #[cfg(not(unix))]
    let _ = root;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777))
                .with_context(|| format!("chmod work dir {}", dir.display()))?;
            for entry in std::fs::read_dir(&dir)
                .with_context(|| format!("read work dir {}", dir.display()))?
            {
                let entry = entry.context("read work entry")?;
                let file_type = entry.file_type().context("stat work entry")?;
                if file_type.is_dir() {
                    pending.push(entry.path());
                } else if file_type.is_file() {
                    std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o666))
                        .with_context(|| format!("chmod work file {}", entry.path().display()))?;
                }
            }
        }
    }
    Ok(())
}

/// Prepare the host-side work tree and `/phase` files. Both directories are
/// passed read-write (`/work`) or read-only (`/phase`) into every phase jail.
pub fn prepare_host_dirs(
    plan: &PhasePlan,
    tarball_bytes: &[u8],
    work_dir: &Path,
    phase_dir: &Path,
) -> Result<()> {
    std::fs::create_dir_all(work_dir).context("create phase work dir")?;
    std::fs::create_dir_all(phase_dir).context("create phase asset dir")?;
    for dir in ["pkg", "dist", "site", "gems", "bin", "out", "loader"] {
        std::fs::create_dir_all(work_dir.join(dir))
            .with_context(|| format!("create work subdir {dir}"))?;
    }
    match &plan.payload {
        HostPayload::TarToPkg => write_unpacked_pkg(tarball_bytes, work_dir)?,
        HostPayload::GemToPkg => unpack_gem(tarball_bytes, work_dir)?,
        HostPayload::CopyArchive(name) => {
            let mut components = Path::new(name).components();
            if !matches!(components.next(), Some(std::path::Component::Normal(_)))
                || components.next().is_some()
            {
                anyhow::bail!("unsafe copy destination '{name}'");
            }
            let destination = work_dir.join(name);
            std::fs::write(&destination, tarball_bytes)
                .with_context(|| format!("write {}", destination.display()))?;
        }
        HostPayload::None => {}
    }

    // The phase processes run as UID 99999, not as the host user that created
    // this tree. Make the package scratch writable, otherwise install/build
    // phases fail with EACCES on hosts whose umask is not permissive.
    make_work_tree_writable(work_dir)?;

    for asset in &plan.assets {
        let path = phase_dir.join(asset.name);
        std::fs::write(&path, asset.content)
            .with_context(|| format!("write phase asset {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if asset.executable { 0o555 } else { 0o444 };
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("chmod phase asset {}", path.display()))?;
        }
    }
    for phase in &plan.phases {
        let path = phase_dir.join(format!("{}.sh", phase.name));
        let script = format!(
            "#!/bin/sh\nexport PATH=/usr/local/sbin:/usr/local/bin:/usr/local/cargo/bin:/opt/java/openjdk/bin:/usr/sbin:/usr/bin:/sbin:/bin\nset -eu\n{}\n",
            phase.command
        );
        std::fs::write(&path, script)
            .with_context(|| format!("write phase script {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o555))
                .with_context(|| format!("chmod phase script {}", path.display()))?;
        }
    }
    Ok(())
}

/// Path inside the jail for a phase script. The caller's canary wrapper adds
/// the leading `exec`; do not put `exec` here or the wrapper becomes `exec exec`.
pub fn guest_phase_command(phase_name: &str) -> String {
    format!("/bin/sh {GUEST_PHASE_DIR}/{phase_name}.sh")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sandbox_corpus::{build_artifact, load_cases};
    use std::path::PathBuf;

    fn corpus_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sandbox-corpus")
    }

    fn corpus_case(id: &str) -> (common::PackageId, Vec<u8>) {
        let (case, dir) = load_cases(&corpus_root())
            .into_iter()
            .find(|(case, _)| case.id == id)
            .unwrap_or_else(|| panic!("missing corpus case {id}"));
        let bytes = build_artifact(&case, &dir);
        (
            common::PackageId::new(&case.ecosystem, &case.id, "0.1.0"),
            bytes,
        )
    }

    #[test]
    fn detects_npm_tarball_and_plans_lifecycle_phases() {
        let (pkg, bytes) = corpus_case("c2-cache-writer");
        assert_eq!(
            detect_artifact_type(&pkg.ecosystem, &bytes),
            ArtifactType::NpmTarball
        );
        let plan = build_phase_plan(&pkg, &bytes).unwrap();
        assert_eq!(
            plan.phase_names(),
            vec!["postinstall", "import", "install-ci", "install-time-shift"]
        );
        assert!(plan.assets.iter().any(|a| a.name == "npm-lifecycle.mjs"));
        assert_eq!(plan.payload, HostPayload::TarToPkg);
    }

    #[test]
    fn detects_pypi_sdist_and_wheel_from_bytes() {
        let (sdist_pkg, sdist) = corpus_case("m13a-pip-sdist-exfil");
        assert_eq!(
            detect_artifact_type(&sdist_pkg.ecosystem, &sdist),
            ArtifactType::PyPiSdist
        );
        let sdist_plan = build_phase_plan(&sdist_pkg, &sdist).unwrap();
        assert_eq!(
            sdist_plan.phase_names(),
            vec![
                "build-wheel",
                "install-wheel",
                "import",
                "import-time-shift"
            ]
        );

        let (wheel_pkg, wheel) = corpus_case("m13b-pip-wheel-import");
        assert_eq!(
            detect_artifact_type(&wheel_pkg.ecosystem, &wheel),
            ArtifactType::PyPiWheel
        );
        let wheel_plan = build_phase_plan(&wheel_pkg, &wheel).unwrap();
        assert_eq!(
            wheel_plan.phase_names(),
            vec!["install-wheel", "import", "import-time-shift"]
        );
        assert!(matches!(
            &wheel_plan.payload,
            HostPayload::CopyArchive(name) if name.ends_with(".whl") && name.contains("m13b")
        ));
    }

    #[test]
    fn detects_cargo_build_script_and_gem() {
        let (cargo_pkg, cargo) = corpus_case("m14-cargo-buildrs");
        assert_eq!(
            detect_artifact_type(&cargo_pkg.ecosystem, &cargo),
            ArtifactType::CargoCrate
        );
        let cargo_plan = build_phase_plan(&cargo_pkg, &cargo).unwrap();
        assert_eq!(cargo_plan.phase_names(), vec!["cargo-build-script"]);

        let (gem_pkg, gem) = corpus_case("m15-gem-extconf");
        assert_eq!(
            detect_artifact_type(&gem_pkg.ecosystem, &gem),
            ArtifactType::RubyGem
        );
        let gem_plan = build_phase_plan(&gem_pkg, &gem).unwrap();
        assert_eq!(
            gem_plan.phase_names(),
            vec!["extconf", "import", "import-time-shift"]
        );
        assert_eq!(gem_plan.payload, HostPayload::GemToPkg);
    }

    #[test]
    fn wheel_filename_rejects_path_traversal() {
        use std::io::Write;

        let mut bytes = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(Cursor::new(&mut bytes));
            writer
                .start_file(
                    "../evil-1.0.dist-info/WHEEL",
                    zip::write::SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(b"Tag: py3-none-any\n").unwrap();
            writer.finish().unwrap();
        }
        assert_eq!(wheel_filename(&bytes), None);
        assert!(safe_wheel_component("m13b-1.0"));
        assert!(!safe_wheel_component("../evil"));
    }

    #[test]
    fn gem_data_does_not_strip_its_only_top_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = creg_unpack::UnpackedArchive {
            tarball_sha256: "00".into(),
            compressed_bytes: 0,
            total_uncompressed_bytes: 2,
            files: vec![creg_unpack::UnpackedFile {
                path: "lib/example.rb".into(),
                raw_bytes: bytes::Bytes::from_static(b"ok"),
                sha256: "00".into(),
                is_valid_utf8: true,
                non_utf8_offset: None,
                is_declared_source: true,
                is_declared_config: false,
            }],
        };
        write_unpacked_archive(&archive, tmp.path(), false).unwrap();
        assert!(tmp.path().join("pkg/lib/example.rb").is_file());
    }

    #[test]
    fn unknown_bytes_do_not_masquerade_as_a_phase_plan() {
        let pkg = common::PackageId::new("npm", "not-a-package", "0.0.0");
        let plan = build_phase_plan(&pkg, b"not an archive").unwrap();
        assert_eq!(plan.artifact_type, ArtifactType::Unknown);
        assert!(plan.phases.is_empty());
        assert!(plan.coverage_gap.is_some());
    }
}
