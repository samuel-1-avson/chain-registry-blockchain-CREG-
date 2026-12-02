# Sandbox probe kit (P1-01)

Live probes for the audit's section 10.1 questions (the 🔶 findings). Runs
**only on the dedicated test box** (P1-00) inside one disposable privileged
container built from the fleet `node-runtime` image — no keys, no Docker
socket, no network.

```bash
sudo bash run-probes.sh [IMAGE] [OUT_DIR]
```

Outputs `probe-report.json`, `probe-summary.md`, and raw per-probe logs under
`OUT_DIR/raw/`. Verdicts: `pass` / `partial` / `fail` / `measured` (a fact was
established either way) / `na` (not measurable here, deferred with a reason).

| ID | Probe | Findings |
|---|---|---|
| p1 | benign npm postinstall writes markers | SBX-06 (npm), SBX-08 |
| p2 | `strace -f -c` census of the same install (chroot, no seccomp) diffed vs the allowlist | SBX-07 |
| p3 | grandchild (shell) and direct-child SIGSYS visibility | SBX-07, SBX-10 |
| p4 | pip sdist + wheel, cargo, gem/mvn presence | SBX-06 |
| p5 | jail hostname / uid / cpus / proc fingerprint surface | SBX-16 |
| p6 | `node` under `--rlimit_as 512`; java presence | SBX-09 |
| p7 | unprivileged-userns viability + sandboxd binary presence | SBX-05 |
| p8 | wasmtime CLI reachability | SBX-14 |

Fixtures are synthetic and benign apart from the deliberate `mount` attempt in
`fixtures/npm-grandchild` (dies by SIGSYS under the policy). Nothing here is
real malware; the malicious corpus is P1-02.
