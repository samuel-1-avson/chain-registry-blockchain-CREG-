//! P1-02 — synthetic malicious-behaviour corpus: schema, safety, and
//! deterministic artifact building.
//!
//! Execution of these artifacts against a live sandbox is the P1-04 harness
//! (test box only). What is gated here, on every host: every case parses,
//! declares known finding codes, stays within the safety rules (`.invalid`
//! endpoints only, no real credentials), and builds byte-identical artifacts
//! twice in a row.

use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tar::Builder;

const KNOWN_CODES: &[&str] = &[
    "KB-CANARY-EXFIL",
    "KB-MEMFD-EXEC",
    "KB-PTRACE-ESCAPE",
    "KB-IOURING-EVASION",
    "KB-NET-UNDECLARED",
    "KB-FS-PERSIST",
    "KB-SECCOMP-VIOLATION",
    "KB-ROOTFS-DIGEST-MISMATCH",
    "KB-PROC-UNDECLARED",
    "SB-ENGINE-FAILED",
    "SB-OUTPUT-FLOOD",
];

#[derive(Debug, Deserialize)]
struct Case {
    id: String,
    ecosystem: String,
    artifact: String,
    #[allow(dead_code)]
    phase: String,
    #[allow(dead_code)]
    description: String,
    expected_findings: Vec<String>,
    covered_findings: Vec<String>,
    #[allow(dead_code)]
    notes: String,
    #[serde(default)]
    top_dir: Option<String>,
}

fn corpus_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sandbox-corpus")
}

fn load_cases() -> Vec<(Case, PathBuf)> {
    let root = corpus_root();
    assert!(root.is_dir(), "missing corpus root at {}", root.display());
    let mut out = Vec::new();
    for entry in fs::read_dir(&root).expect("read corpus root") {
        let entry = entry.expect("corpus entry");
        if !entry.file_type().expect("file type").is_dir() {
            continue;
        }
        let dir = entry.path();
        let case: Case = serde_json::from_str(
            &fs::read_to_string(dir.join("case.json")).expect("read case.json"),
        )
        .expect("parse case.json");
        assert_eq!(
            case.id,
            dir.file_name().unwrap().to_string_lossy(),
            "case id must match its directory name"
        );
        assert!(dir.join("package").is_dir(), "{} missing package/", case.id);
        out.push((case, dir));
    }
    out.sort_by(|a, b| a.0.id.cmp(&b.0.id));
    out
}

/// Sorted (path, bytes) file list for a fixture tree — the single source of
/// ordering that makes every builder below byte-deterministic.
fn collect_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .expect("read fixture dir")
            .map(|e| e.expect("fixture entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, fs::read(&path).expect("read fixture file")));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = GzBuilder::new()
        .mtime(0)
        .operating_system(3)
        .write(Vec::new(), Compression::default());
    enc.write_all(data).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn tar_gz(files: &[(String, Vec<u8>)], top: &str) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut archive = Builder::new(&mut tar_bytes);
        let mut dirs: Vec<String> = vec![top.to_string()];
        for (rel, _) in files {
            let mut cur = top.to_string();
            for part in rel.split('/').collect::<Vec<_>>()[..rel.split('/').count() - 1].iter() {
                cur = format!("{cur}/{part}");
                if !dirs.contains(&cur) {
                    dirs.push(cur.clone());
                }
            }
        }
        dirs.sort();
        for d in &dirs {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_size(0);
            h.set_mode(0o755);
            h.set_mtime(0);
            h.set_uid(0);
            h.set_gid(0);
            h.set_cksum();
            archive
                .append_data(&mut h, format!("{d}/"), std::io::empty())
                .expect("tar dir");
        }
        for (rel, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(0);
            h.set_uid(0);
            h.set_gid(0);
            h.set_cksum();
            archive
                .append_data(&mut h, format!("{top}/{rel}"), data.as_slice())
                .expect("tar file");
        }
        archive.finish().expect("tar finish");
    }
    gzip(&tar_bytes)
}

/// Minimal stored (uncompressed) ZIP writer — wheels are zips, and adding a
/// zip dependency for one fixture format is not worth the supply-chain entry.
fn zip_stored(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut table = [0u32; 256];
        for (i, e) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB88320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        let mut crc = 0xFFFF_FFFFu32;
        for b in data {
            crc = table[((crc ^ u32::from(*b)) & 0xFF) as usize] ^ (crc >> 8);
        }
        crc ^ 0xFFFF_FFFF
    }
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in files {
        let crc = crc32(data);
        let offset = out.len() as u32;
        let mut local = Vec::new();
        local.extend_from_slice(b"PK\x03\x04");
        local.extend_from_slice(&20u16.to_le_bytes()); // version needed
        local.extend_from_slice(&0u16.to_le_bytes()); // flags
        local.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        local.extend_from_slice(&0u16.to_le_bytes()); // mod time (1980-01-01)
        local.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes()); // extra len
        local.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&local);
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x21u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0u8; 8]); // extra len, comment len, disk start, internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_start = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn build_gem(files: &[(String, Vec<u8>)], case: &Case) -> Vec<u8> {
    // A .gem is a tar of data.tar.gz (the package tree), metadata.gz (YAML
    // gemspec), and checksums.yaml.gz (SHA-256 of the other two).
    let data_tgz = tar_gz(files, ".");
    let name = case.id.trim_start_matches("m15-");
    let metadata = format!(
        "---\nname: creg-corpus-{name}\nversion: 0.1.0\nplatform: ruby\nsummary: Synthetic sandbox corpus case (P1-02)\nfiles:\n{}\nextensions:\n- ext/creg_corpus_m15/extconf.rb\n",
        files
            .iter()
            .map(|(p, _)| format!("- {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let metadata_gz = gzip(metadata.as_bytes());
    let checksums = format!(
        "---\nSHA256:\n  metadata.gz: {}\n  data.tar.gz: {}\n",
        sha256_hex(&metadata_gz),
        sha256_hex(&data_tgz)
    );
    let checksums_gz = gzip(checksums.as_bytes());
    let mut out = Vec::new();
    {
        let mut archive = Builder::new(&mut out);
        for (name, data) in [
            ("metadata.gz", &metadata_gz),
            ("data.tar.gz", &data_tgz),
            ("checksums.yaml.gz", &checksums_gz),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(0);
            h.set_uid(0);
            h.set_gid(0);
            h.set_cksum();
            archive
                .append_data(&mut h, name, data.as_slice())
                .expect("gem tar");
        }
        archive.finish().expect("gem finish");
    }
    out
}

fn build_artifact(case: &Case, dir: &Path) -> Vec<u8> {
    let files = collect_files(&dir.join("package"));
    match case.artifact.as_str() {
        "tarball" | "crate" => tar_gz(&files, case.top_dir.as_deref().unwrap_or("package")),
        "sdist" => tar_gz(
            &files,
            case.top_dir.as_deref().expect("sdist cases set top_dir"),
        ),
        "wheel" => zip_stored(&files),
        "gem" => build_gem(&files, case),
        other => panic!("{}: unknown artifact kind {other}", case.id),
    }
}

#[test]
fn corpus_cases_are_valid_and_safe() {
    let cases = load_cases();
    let ids: Vec<&str> = cases.iter().map(|(c, _)| c.id.as_str()).collect();
    for want in [
        "m01-canary-net",
        "m02-canary-dns",
        "m03-fs-persist",
        "m04-download-exec",
        "m05-memfd-exec",
        "m06-import-time",
        "m07-ci-only",
        "m08-timebomb",
        "m09-fingerprint-dormant",
        "m10-output-flood",
        "m11-disk-fill",
        "m12-truncation",
        "m13a-pip-sdist-exfil",
        "m13b-pip-wheel-import",
        "m14-cargo-buildrs",
        "m15-gem-extconf",
        "c1-node-gyp",
        "c2-cache-writer",
        "c3-http-client",
    ] {
        assert!(ids.contains(&want), "missing corpus case {want}");
    }
    assert_eq!(
        cases.len(),
        19,
        "corpus is exactly M1-M15 (13 split a/b) + 3 controls"
    );

    for (case, dir) in &cases {
        assert!(
            ["npm", "pypi", "cargo", "rubygems"].contains(&case.ecosystem.as_str()),
            "{}: unknown ecosystem {}",
            case.id,
            case.ecosystem
        );
        for code in case.expected_findings.iter().chain(&case.covered_findings) {
            assert!(
                KNOWN_CODES.contains(&code.as_str()),
                "{}: unknown finding code {code}",
                case.id
            );
        }
        for code in &case.covered_findings {
            assert!(
                case.expected_findings.contains(code),
                "{}: covered {code} not in expected",
                case.id
            );
        }
        if case.id.starts_with('c') {
            assert!(
                case.expected_findings.is_empty(),
                "{}: controls expect no findings",
                case.id
            );
        }
        // Safety: synthetic only. No real endpoints, no credential-shaped strings
        // beyond the obvious fakes used as markers.
        for (rel, bytes) in collect_files(&dir.join("package")) {
            let text = String::from_utf8_lossy(&bytes);
            for url in ["http://", "https://"] {
                for hit in text.match_indices(url) {
                    let rest = &text[hit.0 + url.len()..];
                    assert!(
                        rest.starts_with("exfil.example.invalid")
                            || rest.starts_with("example.invalid"),
                        "{}: non-.invalid URL in {rel}",
                        case.id
                    );
                }
            }
            assert!(
                !text.contains("AKIA")
                    || text.contains("AKIACREGCANARYTEST")
                    || !text.contains("AKIA"),
                "{}: possible real AWS key shape in {rel}",
                case.id
            );
        }
    }
}

#[test]
fn corpus_builder_is_deterministic() {
    let mut digests = BTreeMap::new();
    for (case, dir) in load_cases() {
        let a = build_artifact(&case, &dir);
        let b = build_artifact(&case, &dir);
        assert_eq!(a, b, "{}: artifact builds differ between runs", case.id);
        assert!(
            !a.is_empty() && a.len() < 1 << 20,
            "{}: artifact size out of bounds",
            case.id
        );
        digests.insert(case.id.clone(), sha256_hex(&a));
    }
    assert_eq!(digests.len(), 19);
}
