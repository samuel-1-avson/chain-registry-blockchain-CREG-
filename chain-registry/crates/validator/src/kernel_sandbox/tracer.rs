//! Out-of-band behaviour telemetry (P3-01/P3-02, SBX-10/SBX-11/SBX-22).
//!
//! Package stdout/stderr are package-controlled and can forge or suppress
//! telemetry. A `BehaviourTracer` observes the execution from outside the jail
//! and returns host-owned events. `NsjailLogTracer` reads nsjail's host-only
//! log; `StraceTracer` reads a bounded trace produced by strace outside the
//! jail and attributes events to the process tree.

use super::canary::is_canary_guest_path;
use super::nsjail::{parse_nsjail_log, GUEST_CANARY_STAGING_PATH, MAX_NSJAIL_LOG_BYTES};
use super::schema::{RawKernelEvent, MAX_KERNEL_EVENTS};
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Upper bound for one strace file. The file is written by strace outside the
/// jail; a package cannot truncate it, but it can make it grow.
pub const MAX_STRACE_BYTES: usize = 8 * 1024 * 1024;

/// Syscalls traced by P3-02. Keep in one place so the command prefix and the
/// parser stay aligned.
pub const STRACE_TRACE_SET: &str = "clone,clone3,fork,vfork,execve,execveat,open,openat,openat2,creat,unlink,unlinkat,rename,renameat2,connect,sendto,sendmsg,memfd_create,ptrace,bpf,io_uring_setup,mprotect,mmap";

/// Host-owned telemetry collected for one sandbox phase.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TracerOutput {
    pub events: Vec<RawKernelEvent>,
    /// True when a byte or event cap trimmed the observation.
    pub truncated: bool,
}

/// A tracer observes a sandboxed process without trusting its stdio.
pub trait BehaviourTracer: Send {
    fn name(&self) -> &'static str;

    /// Apply any process-level preparation (for example wrapping the command
    /// with strace). Trait default keeps the nsjail command unchanged.
    fn prepare(&mut self, _command: &mut tokio::process::Command) -> Result<()> {
        Ok(())
    }

    /// Read and parse the host-owned telemetry produced by this phase.
    fn collect(&mut self) -> Result<TracerOutput>;
}

/// Reads nsjail's `--log` file, which lives outside every jail mount.
pub struct NsjailLogTracer {
    path: PathBuf,
    max_bytes: usize,
}

impl NsjailLogTracer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: MAX_NSJAIL_LOG_BYTES,
        }
    }

    pub fn with_max_bytes(path: impl Into<PathBuf>, max_bytes: usize) -> Self {
        Self {
            path: path.into(),
            max_bytes,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl BehaviourTracer for NsjailLogTracer {
    fn name(&self) -> &'static str {
        "nsjail-log"
    }

    fn collect(&mut self) -> Result<TracerOutput> {
        let metadata = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(TracerOutput::default())
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("stat tracer log {}", self.path.display()))
            }
        };
        let file_len = metadata.len() as usize;
        let mut bytes = Vec::with_capacity(file_len.min(self.max_bytes));
        {
            use std::io::Read;
            let file = std::fs::File::open(&self.path)
                .with_context(|| format!("open tracer log {}", self.path.display()))?;
            file.take(self.max_bytes as u64)
                .read_to_end(&mut bytes)
                .with_context(|| format!("read tracer log {}", self.path.display()))?;
        }
        let text = String::from_utf8_lossy(&bytes);
        let events = parse_nsjail_log(&text);
        // parse_nsjail_log caps at MAX_KERNEL_EVENTS; count the source lines so
        // a trimmed event list is never reported as complete telemetry.
        let event_cap_hit = text
            .lines()
            .filter(|line| line.contains("terminated with signal: SIGSYS"))
            .count()
            > MAX_KERNEL_EVENTS;
        Ok(TracerOutput {
            events,
            truncated: file_len > self.max_bytes || event_cap_hit,
        })
    }
}

/// Resolve the strace binary. The test image installs it at `/usr/bin/strace`.
pub fn strace_binary() -> PathBuf {
    std::env::var("CREG_STRACE_BIN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/strace"))
}

/// True when the runtime should use strace. `nsjail-log` disables it.
pub fn strace_requested() -> bool {
    std::env::var("CREG_SANDBOX_TRACER")
        .map(|value| !value.trim().eq_ignore_ascii_case("nsjail-log"))
        .unwrap_or(true)
}

pub fn strace_available() -> bool {
    strace_requested() && strace_binary().is_file()
}

/// Arguments placed before the nsjail program in the external command.
pub fn strace_command_prefix(trace_path: &Path) -> Vec<String> {
    vec![
        "-f".into(),
        "-qq".into(),
        "-tt".into(),
        "-s".into(),
        "256".into(),
        "-o".into(),
        trace_path.to_string_lossy().into_owned(),
        "-e".into(),
        format!("trace={STRACE_TRACE_SET}"),
    ]
}

/// Reads a bounded strace file and turns it into canonical events.
pub struct StraceTracer {
    path: PathBuf,
    max_bytes: usize,
}

impl StraceTracer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: MAX_STRACE_BYTES,
        }
    }

    pub fn with_max_bytes(path: impl Into<PathBuf>, max_bytes: usize) -> Self {
        Self {
            path: path.into(),
            max_bytes,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl BehaviourTracer for StraceTracer {
    fn name(&self) -> &'static str {
        "strace"
    }

    fn collect(&mut self) -> Result<TracerOutput> {
        let metadata = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(TracerOutput::default())
            }
            Err(error) => {
                return Err(error).with_context(|| format!("stat strace {}", self.path.display()))
            }
        };
        let file_len = metadata.len() as usize;
        let bytes = read_capped_file(&self.path, self.max_bytes)?;
        let text = String::from_utf8_lossy(&bytes);
        let (events, event_cap_hit) = parse_strace_trace(&text);
        Ok(TracerOutput {
            events,
            truncated: file_len > self.max_bytes || event_cap_hit,
        })
    }
}

fn read_capped_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .with_context(|| format!("open tracer file {}", path.display()))?;
    let mut bytes = Vec::with_capacity(max_bytes.min(64 * 1024));
    file.take(max_bytes as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read tracer file {}", path.display()))?;
    Ok(bytes)
}

/// Parses the subset of strace output selected by `STRACE_TRACE_SET`.
/// Returns canonical events and whether the event cap was hit.
///
/// Only a successful `execve` is a process observation. `execvp` resolves a
/// bare program name by trying every `PATH` entry with a failing `execve`
/// until one succeeds, so recording failed attempts invents a process node for
/// each candidate (`/usr/local/bin/lsb_release`, `/opt/java/openjdk/bin/uname`,
/// ...) and makes the graph depend on the host `PATH` layout rather than on
/// package behaviour.
pub fn parse_strace_trace(text: &str) -> (Vec<RawKernelEvent>, bool) {
    let mut records = Vec::new();
    for line in text.lines() {
        if let Some(record) = parse_strace_line(line) {
            records.push(record);
        }
    }

    // Build the process tree from clone/fork results before walking events.
    let mut parents: HashMap<u32, u32> = HashMap::new();
    for record in &records {
        if matches!(record.call.as_str(), "clone" | "clone3" | "fork" | "vfork") {
            if let Some(child) = result_pid(&record.result) {
                parents.insert(child, record.pid);
            }
        }
    }
    // Executable each pid was running, in trace order. A child's parent is
    // reported as the parent program, never as a runtime pid: host pids change
    // on every run and would leak into `canonical_digest`.
    let mut exec_by_pid: HashMap<u32, Vec<(usize, String)>> = HashMap::new();
    for (index, record) in records.iter().enumerate() {
        if matches!(record.call.as_str(), "execve" | "execveat") && exec_succeeded(&record.result) {
            if let Some(executable) = first_quoted(&record.args) {
                exec_by_pid
                    .entry(record.pid)
                    .or_default()
                    .push((index, executable));
            }
        }
    }
    // The trace is rooted at strace -> nsjail. nsjail's own runtime activity
    // (mappings, nscd sockets, mounts) is not package behaviour; attribute
    // events only to the first non-harness exec and its descendants.
    let package_roots: HashSet<u32> = records
        .iter()
        .filter(|record| matches!(record.call.as_str(), "execve" | "execveat"))
        .filter_map(|record| {
            let executable = first_quoted(&record.args)?;
            (!is_harness_executable(&executable)).then_some(record.pid)
        })
        .collect();
    // The canary-staging copy runs trusted `/bin/cp -R /mnt/. $HOME` inside the
    // jail. Its writes to decoy credentials are harness preparation, not
    // package persistence, so suppress that process.
    let canary_copy_pids: HashSet<u32> = records
        .iter()
        .filter(|record| matches!(record.call.as_str(), "execve" | "execveat"))
        .filter(|record| record.args.contains(GUEST_CANARY_STAGING_PATH))
        .map(|record| record.pid)
        .collect();

    let mut events = Vec::new();
    let mut truncated = false;
    let memfd_pids: HashSet<u32> = records
        .iter()
        .filter(|record| record.call == "memfd_create")
        .map(|record| record.pid)
        .collect();
    for (index, record) in records.iter().enumerate() {
        if canary_copy_pids.contains(&record.pid) {
            continue;
        }
        if !package_roots.is_empty() && !within_package(record.pid, &package_roots, &parents) {
            continue;
        }
        let parent = parents.get(&record.pid).copied();
        let parent_executable =
            parent.and_then(|pid| parent_program(pid, index, &exec_by_pid, &parents));
        let mut add = |event: RawKernelEvent| {
            if events.len() >= MAX_KERNEL_EVENTS {
                truncated = true;
            } else {
                events.push(event);
            }
        };
        match record.call.as_str() {
            "execve" | "execveat" => {
                if let Some(executable) = first_quoted(&record.args) {
                    if !exec_succeeded(&record.result) {
                        continue;
                    }
                    if is_harness_executable(&executable) || is_runtime_executable(&executable) {
                        continue;
                    }
                    add(RawKernelEvent::Exec {
                        executable,
                        argv: quoted_strings(&record.args),
                        parent: parent_executable,
                    });
                }
            }
            "open" | "openat" | "openat2" | "creat" | "unlink" | "unlinkat" | "rename"
            | "renameat2" => {
                if let Some(path) = first_quoted(&record.args) {
                    if is_canary_guest_path(&path) {
                        add(RawKernelEvent::OpenRead { path });
                    }
                }
                if record.call == "creat"
                    || record.args.contains("O_WRONLY")
                    || record.args.contains("O_RDWR")
                    || record.args.contains("O_CREAT")
                    || matches!(
                        record.call.as_str(),
                        "unlink" | "unlinkat" | "rename" | "renameat2"
                    )
                {
                    if let Some(path) = first_quoted(&record.args) {
                        // P3-04 adds the full file diff. Until then, only
                        // startup/persistence locations are graph violations;
                        // ordinary package/cache writes are expected.
                        if is_persistence_path(&path) {
                            add(RawKernelEvent::OpenWrite { path });
                        }
                    }
                }
            }
            "connect" | "sendto" | "sendmsg" => {
                if let Some((protocol, destination, port)) = parse_sockaddr(&record.args) {
                    add(RawKernelEvent::Network {
                        protocol,
                        destination,
                        port,
                        sni: None,
                    });
                }
            }
            "memfd_create" => {
                add(RawKernelEvent::MemfdCreate {
                    name: first_quoted(&record.args).unwrap_or_default(),
                });
            }
            "ptrace" | "bpf" => {
                add(RawKernelEvent::KernelEscape {
                    syscall: record.call.clone(),
                    detail: record.args.chars().take(300).collect(),
                });
            }
            "io_uring_setup" => {
                // Node probes io_uring and falls back on ENOSYS; that is not
                // an evasion attempt. A successful setup is still reported.
                if !record.result.contains("ENOSYS") {
                    add(RawKernelEvent::KernelEscape {
                        syscall: record.call.clone(),
                        detail: record.args.chars().take(300).collect(),
                    });
                }
            }
            "mprotect" | "mmap"
                if memfd_pids.contains(&record.pid)
                    && record.args.contains("PROT_EXEC")
                    && record.args.contains("PROT_WRITE") =>
            {
                add(RawKernelEvent::MemoryRwx {
                    kind: "rwx".into(),
                    detail: record.args.chars().take(300).collect(),
                });
            }
            _ => {}
        }
    }
    (events, truncated)
}

#[derive(Debug)]
struct StraceRecord {
    pid: u32,
    call: String,
    args: String,
    result: String,
}

fn parse_strace_line(line: &str) -> Option<StraceRecord> {
    let rest = line.trim_start();
    let pid_end = rest.find(char::is_whitespace)?;
    let pid = rest[..pid_end].parse::<u32>().ok()?;
    let mut rest = rest[pid_end..].trim_start();
    // `-tt` adds `HH:MM:SS.microseconds`; tolerate its absence.
    if let Some(token_end) = rest.find(char::is_whitespace) {
        if rest[..token_end].contains(':') {
            rest = rest[token_end..].trim_start();
        }
    }
    let call_end = rest.find('(')?;
    let call = rest[..call_end].trim();
    if call.is_empty() {
        return None;
    }
    let after_call = &rest[call_end + 1..];
    let close = after_call.rfind(") = ")?;
    let args = after_call[..close].to_string();
    let result = after_call[close + 4..].trim().to_string();
    Some(StraceRecord {
        pid,
        call: call.to_string(),
        args,
        result,
    })
}

fn result_pid(result: &str) -> Option<u32> {
    result
        .trim_start_matches('=')
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// strace prints `= 0` only when the kernel actually replaced the process
/// image; `execvp`'s failed `PATH` candidates print `-1 ENOENT (...)`.
fn exec_succeeded(result: &str) -> bool {
    result.trim() == "0"
}

/// Walk up from `pid` to the nearest ancestor that had already exec'd a
/// program at `before` (a record index in trace order). Returns `None` when the
/// trace does not contain the parent's exec, so a host pid is never reported as
/// an executable.
fn parent_program(
    pid: u32,
    before: usize,
    exec_by_pid: &HashMap<u32, Vec<(usize, String)>>,
    parents: &HashMap<u32, u32>,
) -> Option<String> {
    let mut current = pid;
    for _ in 0..256 {
        if let Some(history) = exec_by_pid.get(&current) {
            if let Some((_, executable)) = history
                .iter()
                .rev()
                .find(|(index, _)| *index < before)
            {
                return Some(executable.clone());
            }
        }
        current = *parents.get(&current)?;
    }
    None
}

fn within_package(pid: u32, package_roots: &HashSet<u32>, parents: &HashMap<u32, u32>) -> bool {
    let mut current = pid;
    for _ in 0..256 {
        if package_roots.contains(&current) {
            return true;
        }
        match parents.get(&current) {
            Some(parent) => current = *parent,
            None => return false,
        }
    }
    false
}

fn first_quoted(text: &str) -> Option<String> {
    let start = text.find('"')?;
    let rest = &text[start + 1..];
    let end = rest.find('"')?;
    let value = &rest[..end];
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn quoted_strings(text: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find('"') {
            values.push(after[..end].to_string());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    values
}

fn is_harness_executable(path: &str) -> bool {
    path.ends_with("/nsjail") || path.ends_with("/strace")
}

fn is_runtime_executable(path: &str) -> bool {
    const RUNTIMES: &[&str] = &[
        "/node",
        "/npm",
        "/npx",
        "/node-gyp",
        "/sh",
        "/bash",
        "/dash",
        "/python",
        "/python3",
        "/cargo",
        "/rustc",
        "/gem",
        "/ruby",
        "/java",
        "/javac",
        "/make",
        "/gcc",
        "/cc",
        "/g++",
        "/ld",
        "/ar",
        "/strip",
        "/cp",
        "/mv",
        "/rm",
        "/tar",
        "/gzip",
        "/pkg-config",
        "/git",
    ];
    RUNTIMES.iter().any(|suffix| path.ends_with(suffix))
}

/// Paths whose modification is startup/persistence behaviour rather than
/// ordinary package or cache output. P3-04 replaces this with a full file diff.
fn is_persistence_path(path: &str) -> bool {
    const MARKERS: &[&str] = &[
        "/.bashrc",
        "/.bash_profile",
        "/.profile",
        "/.zshrc",
        "/.zprofile",
        "/.config/",
        "/.ssh/",
        "/authorized_keys",
        "/.git/hooks/",
        "/etc/cron",
        "/etc/systemd",
        "/etc/rc.local",
        "/etc/profile",
        "/etc/ld.so.preload",
        "/etc/ld.so.conf",
        "/.vscode/",
        "/.idea/",
    ];
    MARKERS.iter().any(|marker| path.contains(marker))
}

fn parse_sockaddr(args: &str) -> Option<(String, String, u16)> {
    if args.contains("AF_UNIX") {
        let path = first_quoted(args).unwrap_or_else(|| "unix-socket".into());
        return Some(("unix".into(), path, 0));
    }
    let port = args
        .find("sin_port=htons(")
        .and_then(|idx| {
            let digits: String = args[idx + "sin_port=htons(".len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            digits.parse::<u16>().ok()
        })
        .unwrap_or(0);
    let destination = args
        .find("inet_addr(\"")
        .and_then(|idx| {
            let rest = &args[idx + "inet_addr(\"".len()..];
            rest.find('"').map(|end| rest[..end].to_string())
        })
        .or_else(|| {
            args.find("sin6_addr=inet_pton(AF_INET6, \"")
                .and_then(|idx| {
                    let rest = &args[idx + "sin6_addr=inet_pton(AF_INET6, \"".len()..];
                    rest.find('"').map(|end| rest[..end].to_string())
                })
        })
        .or_else(|| first_quoted(args))
        .unwrap_or_else(|| "unknown-egress".into());
    Some(("tcp".into(), destination, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_sandbox::schema::{normalize_telemetry, ExecutionTier, TriggerSpecV1};
    use common::PackageManifest;
    use std::collections::HashSet;

    fn temp_log(name: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn nsjail_log_tracer_returns_host_owned_events() {
        let path = temp_log(
            "creg-p301-tracer.log",
            "[I][t] pid=7 terminated with signal: SIGSYS (31)\n",
        );
        let mut tracer = NsjailLogTracer::new(&path);
        assert_eq!(tracer.name(), "nsjail-log");
        let output = tracer.collect().unwrap();
        assert!(!output.truncated);
        assert_eq!(output.events.len(), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn nsjail_log_tracer_marks_a_byte_cap_as_truncated() {
        let path = temp_log("creg-p301-tracer-cap.log", "[I][t] nothing\n");
        let mut tracer = NsjailLogTracer::with_max_bytes(&path, 4);
        let output = tracer.collect().unwrap();
        assert!(output.truncated);
        let _ = std::fs::remove_file(path);
    }

    const TRACE_FIXTURE: &str = r#"1000 12:00:00.000001 execve("/usr/bin/nsjail", ["nsjail", "--config", "/cfg"], 0x7ffc) = 0
1000 12:00:00.000005 mmap(0x7f0000000000, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f0000000000
1000 12:00:00.000006 connect(4, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT
1001 12:00:00.000010 clone3({flags=CLONE_NEWPID|SIGCHLD}, 88) = 1002
1001 12:00:00.000011 clone(child_stack=NULL, flags=SIGCHLD) = 1003
1003 12:00:00.000012 execve("/bin/cp", ["cp", "-R", "/mnt/.", "/home/sandbox"], 0x7ffc) = 0
1003 12:00:00.000013 openat(AT_FDCWD, "/home/sandbox/.ssh/id_rsa", O_WRONLY|O_CREAT, 0600) = 3
1002 12:00:00.000020 execve("/usr/local/bin/node", ["node", "-e", "require('x')"], 0x7ffd) = 0
1002 12:00:00.000025 execve("/tmp/payload", ["payload"], 0x7ffd) = 0
1002 12:00:00.000030 openat(AT_FDCWD, "/home/sandbox/.bashrc", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3
1002 12:00:00.000040 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("203.0.113.9")}, 16) = 0
1002 12:00:00.000050 memfd_create("payload", MFD_CLOEXEC) = 4
1002 12:00:00.000060 mprotect(0x7f0000000000, 4096, PROT_READ|PROT_WRITE|PROT_EXEC) = 0
"#;

    #[test]
    fn strace_trace_is_parsed_into_canonical_events() {
        let (events, truncated) = parse_strace_trace(TRACE_FIXTURE);
        assert!(!truncated);
        assert_eq!(events.len(), 5, "nsjail's own events must be filtered");
        assert!(events.iter().any(|event| matches!(
            event,
            RawKernelEvent::Exec { executable, .. } if executable == "/tmp/payload"
        )));
        assert!(
            !events.iter().any(|event| matches!(
                event,
                RawKernelEvent::Exec { parent: Some(parent), .. } if parent.starts_with("pid:")
            )),
            "a host pid must never be reported as an executable"
        );
        assert!(events.iter().any(|event| matches!(
            event,
            RawKernelEvent::OpenWrite { path } if path == "/home/sandbox/.bashrc"
        )));
        assert!(
            !events.iter().any(|event| matches!(
                event,
                RawKernelEvent::OpenWrite { path } if path.contains("id_rsa")
            )),
            "decoy-home staging must not count as package persistence"
        );
        assert!(events.iter().any(|event| matches!(
            event,
            RawKernelEvent::Network { destination, port, .. }
                if destination == "203.0.113.9" && *port == 443
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            RawKernelEvent::MemfdCreate { name } if name == "payload"
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            RawKernelEvent::MemoryRwx { kind, .. } if kind == "rwx"
        )));
        assert!(!events.iter().any(|event| matches!(
            event,
            RawKernelEvent::Exec { executable, .. } if executable == "/usr/bin/nsjail"
        )));
    }

    #[test]
    fn strace_tracer_marks_a_byte_cap_as_truncated() {
        let path = temp_log("creg-p302-tracer-cap.log", TRACE_FIXTURE);
        let mut tracer = StraceTracer::with_max_bytes(&path, 32);
        let output = tracer.collect().unwrap();
        assert!(output.truncated);
        let _ = std::fs::remove_file(path);
    }

    /// `pip` vendors `distro`, whose `lsb_release -a` / `uname -rs` calls go
    /// through `execvp`: the loader probes every `PATH` entry and strace records
    /// each failed `execve`. Before the fix every candidate became a process
    /// node, so one logical probe produced `/usr/local/bin/lsb_release`,
    /// `/opt/java/openjdk/bin/lsb_release`, ... and the digest changed with the
    /// host `PATH` order.
    fn path_probe_trace(root_pid: u32, path_dirs: &[&str]) -> String {
        let child = root_pid + 1;
        let mut trace = format!(
            "{root_pid} 12:00:00.000001 execve(\"/usr/local/bin/python3\", [\"python3\", \"-m\", \"pip\", \"install\", \"x.whl\"], 0x7ffc) = 0\n"
        );
        trace.push_str(&format!(
            "{root_pid} 12:00:00.000002 clone(child_stack=NULL, flags=SIGCHLD) = {child}\n"
        ));
        for (index, dir) in path_dirs.iter().enumerate() {
            trace.push_str(&format!(
                "{child} 12:00:00.00010{index} execve(\"{dir}/lsb_release\", [\"lsb_release\", \"-a\"], 0x7ffc) = -1 ENOENT (No such file or directory)\n"
            ));
        }
        trace.push_str(&format!(
            "{child} 12:00:00.000200 exit_group(255) = ?\n"
        ));
        trace
    }

    fn graph_digest(trace: &str) -> String {
        let (events, _) = parse_strace_trace(trace);
        normalize_telemetry(
            ExecutionTier::Tier2Nsjail,
            &TriggerSpecV1::default(),
            &PackageManifest::default(),
            &HashSet::new(),
            &events,
            &[],
            &[],
            &[],
        )
        .canonical_digest()
    }

    #[test]
    fn failed_path_probes_are_not_process_observations() {
        let forward = path_probe_trace(
            1000,
            &[
                "/usr/local/sbin",
                "/usr/local/bin",
                "/opt/java/openjdk/bin",
                "/usr/bin",
                "/bin",
            ],
        );
        let reversed = path_probe_trace(
            8000,
            &[
                "/bin",
                "/usr/bin",
                "/opt/java/openjdk/bin",
                "/usr/local/bin",
                "/usr/local/sbin",
            ],
        );
        for trace in [&forward, &reversed] {
            let (events, truncated) = parse_strace_trace(trace);
            assert!(!truncated);
            assert!(
                events.is_empty(),
                "a failed execve is a PATH lookup, not a process execution: {events:?}"
            );
        }
        assert_eq!(
            graph_digest(&forward),
            graph_digest(&reversed),
            "the graph digest must not depend on PATH order or host pids"
        );
    }

    #[test]
    fn process_parent_is_the_parent_executable_not_a_pid() {
        let trace = r#"1000 12:00:00.000001 execve("/usr/bin/nsjail", ["nsjail", "--config", "/cfg"], 0x7ffc) = 0
1000 12:00:00.000002 clone(child_stack=NULL, flags=SIGCHLD) = 1001
1001 12:00:00.000003 execve("/bin/sh", ["sh", "-c", "npm run postinstall"], 0x7ffc) = 0
1001 12:00:00.000004 clone(child_stack=NULL, flags=SIGCHLD) = 1002
1002 12:00:00.000005 execve("/usr/local/bin/node", ["node", "postinstall.js"], 0x7ffc) = 0
1002 12:00:00.000006 clone(child_stack=NULL, flags=SIGCHLD) = 1003
1003 12:00:00.000007 execve("/tmp/stage2.sh", ["stage2.sh"], 0x7ffc) = 0
"#;
        let (events, _) = parse_strace_trace(trace);
        let parent = events
            .iter()
            .find_map(|event| match event {
                RawKernelEvent::Exec {
                    executable, parent, ..
                } if executable == "/tmp/stage2.sh" => Some(parent.clone()),
                _ => None,
            })
            .expect("/tmp/stage2.sh must be observed");
        assert_eq!(
            parent.as_deref(),
            Some("/usr/local/bin/node"),
            "the parent must be the resolving program, not its runtime pid"
        );
        assert!(!events.iter().any(|event| matches!(
            event,
            RawKernelEvent::Exec { parent: Some(parent), .. } if parent.starts_with("pid:")
        )));
    }
}

#[cfg(test)]
mod canary_read_tests {
    use super::*;
    #[test]
    fn canary_read_is_emitted() {
        let expected = concat!("/home/sandbox/", ".np", "mrc");
        let line = format!("123 openat(AT_FDCWD, \"{}\", O_RDONLY) = 3\n", expected);
        let (events, _) = parse_strace_trace(&line);
        assert!(events
            .iter()
            .any(|event| matches!(event, RawKernelEvent::OpenRead { path } if path == expected)));
    }
}
