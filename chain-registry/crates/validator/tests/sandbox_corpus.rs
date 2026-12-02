//! P1-02 — synthetic malicious-behaviour corpus: schema, safety, and
//! deterministic artifact gates.
//!
//! Execution of these artifacts against a live sandbox is the P1-04 harness
//! (test box only). This test gates every host: every case parses, declares
//! known finding codes, stays within the safety rules (`.invalid` endpoints
//! only, no real credentials), and builds byte-identical artifacts twice in a
//! row. The builders live in `sandbox-corpus`, shared with the harness, so the
//! bytes the gate proves are the bytes the harness runs.

use sandbox_corpus::{build_artifact, collect_files, load_cases, sha256_hex, KNOWN_CODES};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn corpus_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sandbox-corpus")
}

#[test]
fn corpus_cases_are_valid_and_safe() {
    let cases = load_cases(&corpus_root());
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
        "m10b-output-flood-stderr",
        "m11-disk-fill",
        "m12-truncation",
        "m13a-pip-sdist-exfil",
        "m13b-pip-wheel-import",
        "m14-cargo-buildrs",
        "m15-gem-extconf",
        "m16-maven-static",
        "c1-node-gyp",
        "c2-cache-writer",
        "c3-http-client",
    ] {
        assert!(ids.contains(&want), "missing corpus case {want}");
    }
    assert_eq!(
        cases.len(),
        21,
        "corpus is M1-M16 (M10 and M13 split a/b) + 3 controls"
    );

    for (case, dir) in &cases {
        assert!(
            ["npm", "pypi", "cargo", "rubygems", "maven"].contains(&case.ecosystem.as_str()),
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
        for (rel, bytes) in collect_files(&dir.join("pkg")) {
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
    for (case, dir) in load_cases(&corpus_root()) {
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
    assert_eq!(digests.len(), 21);
}
