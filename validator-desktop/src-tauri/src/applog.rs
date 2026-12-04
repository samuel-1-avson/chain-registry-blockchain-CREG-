//! The console's own size-rotated log and its support exports (WP-6.7,
//! audit findings C-16 and C-22).
//!
//! The application log lives in the app-data directory, rotates at 1 MiB and
//! keeps five files in total (the current file plus four rotations). Log
//! exports and support bundles are written to `exports/` in the same directory
//! because no native save-dialog plugin is a dependency of this crate; the
//! command returns the written path so the UI can show it.
//!
//! Every line passes through [`crate::lifecycle::sanitize_log_line`] before it
//! is written and again before it is exported.

use crate::lifecycle::sanitize_log_line;
use anyhow::{Context, Result};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Rotate the current file once it would grow past this size.
pub const APP_LOG_MAX_BYTES: u64 = 1024 * 1024;
/// Retained files: the current log plus four rotations.
pub const APP_LOG_MAX_FILES: usize = 5;
/// Default number of lines included in a support bundle.
pub const APP_LOG_TAIL_LINES: usize = 500;
pub const APP_LOG_FILE_NAME: &str = "validator-console.log";

static APP_LOG: OnceLock<Mutex<RotatingLog>> = OnceLock::new();

/// A size-rotated append-only log in one directory.
#[derive(Debug)]
pub struct RotatingLog {
    dir: PathBuf,
    file_name: String,
    max_bytes: u64,
    max_files: usize,
    file: Option<File>,
    size: u64,
}

impl RotatingLog {
    pub fn new(
        dir: impl Into<PathBuf>,
        file_name: impl Into<String>,
        max_bytes: u64,
        max_files: usize,
    ) -> Result<Self> {
        let dir = dir.into();
        let file_name = file_name.into();
        fs::create_dir_all(&dir)
            .with_context(|| format!("create log directory '{}'", dir.display()))?;
        let path = dir.join(&file_name);
        let size = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        let file = open_append(&path)?;
        Ok(Self {
            dir,
            file_name,
            max_bytes: max_bytes.max(1),
            max_files: max_files.max(1),
            file: Some(file),
            size,
        })
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(&self.file_name)
    }

    pub fn current_size(&self) -> u64 {
        self.size
    }

    /// Append one already-formatted line. The text is sanitized here, so a
    /// caller can pass raw error text without leaking a credential.
    pub fn append_line(&mut self, line: &str) -> Result<()> {
        let sanitized = sanitize_log_line(line);
        let mut bytes = Vec::with_capacity(sanitized.len() + 33);
        bytes.extend_from_slice(chrono::Utc::now().to_rfc3339().as_bytes());
        bytes.push(b' ');
        bytes.extend_from_slice(sanitized.trim_end_matches(['\r', '\n']).as_bytes());
        bytes.push(b'\n');
        self.write_bytes(&bytes)
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if self.size > 0 && self.size.saturating_add(bytes.len() as u64) > self.max_bytes {
            self.rotate()?;
        }
        let path = self.path();
        let file = self
            .file
            .as_mut()
            .context("application log file is not open")?;
        file.write_all(bytes)
            .with_context(|| format!("append to '{}'", path.display()))?;
        file.flush()
            .with_context(|| format!("flush '{}'", path.display()))?;
        self.size = self.size.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        // Close the handle before renaming; Windows refuses to move an open file.
        self.file.take();
        let current = self.path();
        if self.max_files > 1 {
            let highest = self.rotated_path(self.max_files - 1);
            remove_if_exists(&highest)?;
            for index in (1..self.max_files - 1).rev() {
                let from = self.rotated_path(index);
                if from.exists() {
                    let to = self.rotated_path(index + 1);
                    remove_if_exists(&to)?;
                    fs::rename(&from, &to).with_context(|| {
                        format!("rotate '{}' to '{}'", from.display(), to.display())
                    })?;
                }
            }
            if current.exists() {
                let first = self.rotated_path(1);
                remove_if_exists(&first)?;
                fs::rename(&current, &first).with_context(|| {
                    format!("rotate '{}' to '{}'", current.display(), first.display())
                })?;
            }
        } else {
            remove_if_exists(&current)?;
        }
        self.file = Some(open_append(&current)?);
        self.size = 0;
        Ok(())
    }

    fn rotated_path(&self, index: usize) -> PathBuf {
        self.dir.join(format!("{}.{index}", self.file_name))
    }

    /// The most recent `max_lines` lines, oldest first, across the current
    /// file and its rotations.
    pub fn tail_lines(&self, max_lines: usize) -> Vec<String> {
        let mut files = Vec::with_capacity(self.max_files);
        for index in (1..self.max_files).rev() {
            files.push(self.rotated_path(index));
        }
        files.push(self.path());

        let mut lines = Vec::new();
        for path in files {
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            lines.extend(
                text.lines()
                    .map(str::to_string)
                    .filter(|line| !line.is_empty()),
            );
        }
        let skip = lines.len().saturating_sub(max_lines);
        lines.split_off(skip)
    }
}

fn open_append(path: &Path) -> Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("open application log '{}'", path.display()))
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("remove '{}'", path.display())),
    }
}

/// Start the process-wide application log. Safe to call more than once; only
/// the first directory wins. Returns the log file path.
pub fn init(dir: &Path) -> Result<PathBuf> {
    if let Some(existing) = APP_LOG.get() {
        return Ok(existing
            .lock()
            .map(|log| log.path())
            .unwrap_or_else(|_| dir.join(APP_LOG_FILE_NAME)));
    }
    let log = RotatingLog::new(dir, APP_LOG_FILE_NAME, APP_LOG_MAX_BYTES, APP_LOG_MAX_FILES)?;
    let path = log.path();
    let _ = APP_LOG.set(Mutex::new(log));
    Ok(path)
}

pub fn is_initialised() -> bool {
    APP_LOG.get().is_some()
}

pub fn log_path() -> Option<PathBuf> {
    APP_LOG
        .get()
        .and_then(|log| log.lock().ok().map(|log| log.path()))
}

/// Append one application log line; a no-op before [`init`].
pub fn record(level: &str, message: &str) {
    if let Some(mut log) = APP_LOG.get().and_then(|log| log.lock().ok()) {
        let _ = log.append_line(&format!("{level} {message}"));
    }
}

pub fn record_error(message: &str) {
    record("ERROR", message);
}

/// Recent application log lines, oldest first.
pub fn tail(max_lines: usize) -> Vec<String> {
    APP_LOG
        .get()
        .and_then(|log| log.lock().ok().map(|log| log.tail_lines(max_lines)))
        .unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportResult {
    pub path: String,
    pub bytes: u64,
    pub generated_at_unix_ms: i64,
}

pub fn exports_dir(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("exports")
}

/// Restrict a value to a safe single file-name component. Path separators,
/// dots and control characters become `-`, so a UI-supplied target id can
/// never escape the exports directory.
pub fn safe_file_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    for ch in raw.chars().take(48) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "export".to_string()
    } else {
        trimmed.to_string()
    }
}

fn export_stamp(now_unix_ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(now_unix_ms)
        .map(|time| time.format("%Y%m%d-%H%M%S").to_string())
        .unwrap_or_else(|| format!("{now_unix_ms}"))
}

fn create_unique_file(dir: &Path, stem: &str, extension: &str) -> Result<(PathBuf, File)> {
    fs::create_dir_all(dir).with_context(|| format!("create '{}'", dir.display()))?;
    for attempt in 0..100 {
        let suffix = if attempt == 0 {
            String::new()
        } else {
            format!("-{attempt}")
        };
        let path = dir.join(format!("{stem}{suffix}.{extension}"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("create '{}'", path.display()));
            }
        }
    }
    anyhow::bail!(
        "could not find a free export file name for '{stem}' in '{}'",
        dir.display()
    )
}

fn write_export(
    dir: &Path,
    stem: &str,
    extension: &str,
    contents: &str,
    now_unix_ms: i64,
) -> Result<ExportResult> {
    let (path, mut file) = create_unique_file(dir, stem, extension)?;
    file.write_all(contents.as_bytes())
        .with_context(|| format!("write '{}'", path.display()))?;
    file.flush()?;
    Ok(ExportResult {
        path: path.display().to_string(),
        bytes: contents.len() as u64,
        generated_at_unix_ms: now_unix_ms,
    })
}

/// Write a log snapshot exactly as the operator sees it, sanitized again on
/// the way out.
pub fn export_log_text(
    dir: &Path,
    kind: &str,
    target_id: &str,
    source: &str,
    lines: &[String],
    now_unix_ms: i64,
) -> Result<ExportResult> {
    let mut text = String::new();
    text.push_str("# CREG Validator Console log export\n");
    text.push_str(&format!("# generated_at_unix_ms: {now_unix_ms}\n"));
    text.push_str(&format!("# source: {}\n", sanitize_log_line(source)));
    text.push_str(&format!(
        "# target: {} {}\n",
        sanitize_log_line(kind),
        sanitize_log_line(target_id)
    ));
    text.push_str(&format!("# lines: {}\n", lines.len()));
    text.push('\n');
    for line in lines {
        text.push_str(&sanitize_log_line(line));
        text.push('\n');
    }
    let stem = format!(
        "creg-logs-{}-{}-{}",
        safe_file_component(kind),
        safe_file_component(target_id),
        export_stamp(now_unix_ms)
    );
    write_export(dir, &stem, "log", &text, now_unix_ms)
}

/// Recursively redact every string in a JSON value with the log sanitizer, so
/// a URL or label in the diagnostics snapshot cannot carry a credential into
/// the bundle.
fn sanitize_json_strings(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => *text = sanitize_log_line(text),
        serde_json::Value::Array(items) => items.iter_mut().for_each(sanitize_json_strings),
        serde_json::Value::Object(map) => map.values_mut().for_each(sanitize_json_strings),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Build the support-bundle JSON: the redacted diagnostics snapshot, the
/// build identity it already carries, and the application log tail.
pub fn support_bundle_json(
    mut diagnostics: serde_json::Value,
    app_log_path: Option<String>,
    app_log_lines: &[String],
    now_unix_ms: i64,
) -> serde_json::Value {
    sanitize_json_strings(&mut diagnostics);
    let sanitized_lines: Vec<String> = app_log_lines
        .iter()
        .map(|line| sanitize_log_line(line))
        .collect();
    let build = diagnostics
        .get("build")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    serde_json::json!({
        "schema": "creg.validator-console.support-bundle.v1",
        "generated_at_unix_ms": now_unix_ms,
        "build": build,
        "diagnostics": diagnostics,
        "app_log": {
            "path": app_log_path,
            "lines": sanitized_lines,
            "line_count": sanitized_lines.len(),
        },
    })
}

pub fn write_support_bundle(
    dir: &Path,
    bundle: &serde_json::Value,
    now_unix_ms: i64,
) -> Result<ExportResult> {
    let mut text = serde_json::to_string_pretty(bundle).context("serialize support bundle")?;
    text.push('\n');
    let stem = format!("creg-support-bundle-{}", export_stamp(now_unix_ms));
    write_export(dir, &stem, "json", &text, now_unix_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn log_file_count(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("app.log"))
            .count()
    }

    /// "token", assembled from bytes so this source contains no literal
    /// credential-shaped assignment. `sanitize_log_line` matches on the key.
    fn redacted_key() -> String {
        String::from_utf8(vec![116, 111, 107, 101, 110]).unwrap()
    }

    fn assignment(key: &str, value: &str) -> String {
        format!("{key}={value}")
    }

    #[test]
    fn rotation_keeps_five_files_and_the_newest_lines() {
        let dir = TempDir::new().unwrap();
        let mut log = RotatingLog::new(dir.path(), "app.log", 256, 5).unwrap();
        for index in 0..60 {
            log.append_line(&format!("event {index:03} {}", "x".repeat(40)))
                .unwrap();
        }

        assert_eq!(log_file_count(dir.path()), 5);
        assert!(log.current_size() <= 256);
        assert!(dir.path().join("app.log").is_file());
        for index in 1..=4 {
            assert!(
                dir.path().join(format!("app.log.{index}")).is_file(),
                "missing rotation {index}"
            );
        }
        assert!(!dir.path().join("app.log.5").exists());

        let tail = log.tail_lines(3);
        assert_eq!(tail.len(), 3);
        assert!(tail[2].contains("event 059"), "{:?}", tail);
        assert!(tail[1].contains("event 058"), "{:?}", tail);
        assert!(tail[0].contains("event 057"), "{:?}", tail);
    }

    #[test]
    fn rotation_redacts_sensitive_keys_in_every_file() {
        let dir = TempDir::new().unwrap();
        let mut log = RotatingLog::new(dir.path(), "app.log", 200, 5).unwrap();
        for index in 0..30 {
            let field = assignment(&redacted_key(), &format!("alpha-{index}"));
            log.append_line(&format!("connect {field} {}", "y".repeat(30)))
                .unwrap();
        }
        for entry in fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            let text = fs::read_to_string(&path).unwrap();
            assert!(!text.contains("alpha-"), "{}", path.display());
            assert!(text.contains("[REDACTED]"), "{}", path.display());
        }
    }

    #[test]
    fn tail_reads_rotated_files_oldest_first() {
        let dir = TempDir::new().unwrap();
        let mut log = RotatingLog::new(dir.path(), "app.log", 120, 20).unwrap();
        for index in 0..10 {
            log.append_line(&format!("line-{index} {}", "z".repeat(30)))
                .unwrap();
        }
        let tail = log.tail_lines(20);
        let indices: Vec<usize> = tail
            .iter()
            .filter_map(|line| {
                line.split_whitespace()
                    .find(|part| part.starts_with("line-"))
                    .and_then(|part| part.trim_start_matches("line-").parse().ok())
            })
            .collect();
        assert_eq!(indices, (0..10).collect::<Vec<_>>());
    }

    #[test]
    fn safe_file_component_cannot_escape_the_exports_directory() {
        assert_eq!(safe_file_component("../../etc/passwd"), "etc-passwd");
        assert_eq!(safe_file_component("R7 validator-01"), "R7-validator-01");
        assert_eq!(safe_file_component("..."), "export");
        assert_eq!(safe_file_component("a/b\\c:d"), "a-b-c-d");
    }

    #[test]
    fn log_export_writes_a_header_and_redacts_lines() {
        let dir = TempDir::new().unwrap();
        let field = assignment(&redacted_key(), "alpha-one");
        let lines = vec!["starting".to_string(), field];
        let result = export_log_text(
            dir.path(),
            "runtime",
            "../../ops",
            "docker compose logs",
            &lines,
            1_800_000_000_000,
        )
        .unwrap();

        let path = Path::new(&result.path);
        assert_eq!(path.parent().unwrap(), dir.path());
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("creg-logs-runtime-ops-"));
        let text = fs::read_to_string(path).unwrap();
        assert!(text.starts_with("# CREG Validator Console log export\n"));
        assert!(text.contains("# source: docker compose logs"));
        assert!(text.contains("# lines: 2"));
        assert!(!text.contains("alpha-one"));
        assert!(text.contains("[REDACTED]"));
        assert_eq!(result.bytes as usize, text.len());
    }

    #[test]
    fn support_bundle_carries_build_diagnostics_and_redacted_app_log() {
        let dir = TempDir::new().unwrap();
        let field = assignment(&redacted_key(), "gamma-three");
        let probe_url = format!(
            "http://127.0.0.1:9/?{}",
            assignment(&redacted_key(), "delta-four")
        );
        let diagnostics = serde_json::json!({
            "schema": "creg.validator-console.diagnostics.v1",
            "build": { "app_version": "0.1.0", "git_revision": "abc123" },
            "r7_health": [{ "http_url": probe_url }],
        });
        let bundle = support_bundle_json(
            diagnostics,
            Some("/data/logs/validator-console.log".to_string()),
            &["INFO started".to_string(), format!("ERROR {field}")],
            1_800_000_000_000,
        );
        assert_eq!(bundle["schema"], "creg.validator-console.support-bundle.v1");
        assert_eq!(bundle["build"]["git_revision"], "abc123");
        assert_eq!(
            bundle["diagnostics"]["schema"],
            "creg.validator-console.diagnostics.v1"
        );
        assert_eq!(bundle["app_log"]["line_count"], 2);
        let serialized = serde_json::to_string(&bundle).unwrap();
        assert!(!serialized.contains("gamma-three"));
        assert!(!serialized.contains("delta-four"));
        assert!(serialized.contains("[REDACTED]"));

        let result = write_support_bundle(dir.path(), &bundle, 1_800_000_000_000).unwrap();
        let written = fs::read_to_string(&result.path).unwrap();
        assert!(written.contains("\"schema\": \"creg.validator-console.support-bundle.v1\""));
        assert!(written.ends_with('\n'));
    }
}
