# Sandbox behaviour corpus (P1-02) — SYNTHETIC SAMPLES

Every package in this tree is **synthetic and written for this corpus**.
They simulate malicious behaviours (canary theft, persistence, download-exec,
seccomp violations, output floods, time/CI/fingerprint triggers) so the
sandbox can be measured against them, but they contain **no real malware, no
working credentials, and no real endpoints** — exfiltration targets are
`*.invalid` names only, keys are obvious fakes, and payloads are inert beyond
the behaviour being measured.

Layout: one directory per case (`m01`…`m15` from audit §10.2, plus benign
controls `c1`…`c3`), each with `case.json` (ecosystem, artifact, phase,
expected finding codes, which of them today's tier is expected to cover, and
an optional truthful `manifest` for controls) and a `pkg/` source tree.
M10 is split into `m10-output-flood` (stdout, expected miss because npm
swallows successful postinstall stdout) and `m10b-output-flood-stderr` (the
stderr channel forwarded on failure; covered by the bounded capture). M13 is
split into sdist/wheel. Artifacts are built deterministically at test time by
`crates/sandbox-corpus` (shared with the P1-04 harness; same bytes on every
host); nothing prebuilt is committed. Execution of the corpus against a live
sandbox is the P1-04 harness's job and only ever runs on the dedicated test box
(P1-00) inside the jail.
