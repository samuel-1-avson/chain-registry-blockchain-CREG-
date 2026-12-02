# creg-sandbox-bench (P1-04)

Live corpus harness for the validator sandbox. It runs the P1-02 synthetic
malicious corpus and the P1-03 benign corpus through the real Stage 2
`SandboxBackend` (in-process today; Zone 3 IPC after M4), records per-case
evidence, and aggregates the S2–S6 gates.

It is intended for the dedicated test box (P1-00) only. Validators never run
it; it holds no keys and needs no production credentials.

## Layout

| Path | Role |
|---|---|
| `crates/sandbox-bench` | the binary (`creg-sandbox-bench`) |
| `crates/sandbox-corpus` | shared deterministic corpus builders (also used by the P1-02 gate) |
| `scripts/sandbox/bench/build-bench.sh` | build the Linux binary |
| `scripts/sandbox/bench/run-bench.sh` | run it in one disposable privileged container from the fleet node-runtime image |

The harness must run inside the fleet image (or any image with the same
`/app/config/sandbox/nsjail-seccomp.cfg` and digest-pinned npm/pip/cargo
rootfs), because Tier 2 executes through the image's nsjail and rootfs.

## Build (test box)

Ubuntu 24.04, Rust 1.98.1, and the builder prerequisites from the Dockerfile:

```bash
sudo apt-get install -y --no-install-recommends \
  ca-certificates curl pkg-config libssl-dev build-essential \
  clang-17 llvm-17 llvm-17-dev libclang-17-dev libclang1-17 \
  cmake libopenblas-dev protobuf-compiler libprotobuf-dev git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --default-toolchain 1.98.1
export PATH="$HOME/.cargo/bin:$PATH"
bash scripts/sandbox/bench/build-bench.sh
```

The build honours `CARGO_TARGET_DIR` (default `~/creg-bench-target`),
`CARGO_BUILD_JOBS`, and the `LIBCLANG_PATH` / `LLVM_CONFIG_PATH` / `CLANG_PATH`
variables set by the script.

## Run

```bash
sudo CREG_BENIGN_LOCK="$HOME/p103/benign-corpus.lock.json" \
  bash scripts/sandbox/bench/run-bench.sh \
  us-central1-docker.pkg.dev/.../creg-node:r7-p002-nosock-20261201 \
  "$HOME/creg-bench-target/release/creg-sandbox-bench" \
  "$HOME/p104-out" \
  --baseline
```

`run-bench.sh` starts one `--privileged --network none` container, mounts the
corpus / benign artifacts / lockfile read-only, mounts the output directory
writable, and makes the bench binary `/app/creg-sandbox-bench` so
`SandboxConfig::default()` finds `/app/config/sandbox`. The container gets no
keys and no Docker socket.

Useful bench flags (full list: `creg-sandbox-bench --help`):

| Flag | Meaning |
|---|---|
| `--cases m01-canary-net,m10-output-flood` | run only selected malicious cases |
| `--benign-limit N` | first N benign packages (0 = all) |
| `--benign-ecosystems pypi,crates` | restrict the benign run to selected ecosystems |
| `--repeat K` | run each case K times and compare graph digests (S6) |
| `--jobs N` | concurrent sandbox runs; RSS/disk attribution is only reported with `N=1` |
| `--timeout/--memory-mb/--network` | sandbox limits for the run |
| `--baseline` | report-only: exit 0 even when a gate fails |
| `--skip-wasm` / `--skip-malicious` / `--skip-benign` | scope the run |

Without `--baseline`, the process exits 1 when a measurable gate fails (S3, S4,
S5 or S6). S2 is reported as `not_evaluated` until P2-03 adds
`ExecutionCoverageV1`; the harness does not invent a coverage number.

## Report

`--out` gets the final JSON (`creg-sandbox-bench/v1`); `--jsonl` gets one line
per case as it completes (default `<out>.jsonl`), so a long run survives a
disconnect. Per case:

- engine/tier, exit code, sandbox wall time, harness duration
- findings (id, severity, title, description)
- expected / covered / detected / missing codes
- canonical graph digest (when a kernel graph exists)
- repeats with their digests (determinism)
- harness RSS (VmHWM/VmRSS), sampled jail descendant RSS, minimum free disk
- phase expected (from `case.json`) and observed (what the current tier runs)
- status: `pass` / `miss` / `expected-miss` / `clean` / `finding` / `error`

Gates:

| Gate | Meaning here |
|---|---|
| S2 | `not_evaluated` until the graph carries per-phase coverage (P2-03) |
| S3 | zero Critical/High findings across benign and control cases |
| S4 | every malicious case whose `covered_findings` is non-empty is detected |
| S5 | m10b output flood bounded + `SB-OUTPUT-FLOOD`; m11 disk-fill keeps free space > 1 GiB |
| S6 | with `--repeat K>1`, identical graph digests across repeats |

The WASM section runs four tiny modules through
`validator::wasm_sandbox` (there is no standalone wasmtime CLI in the image):
a legacy `main: () -> i32` (expected accepted), a WASI `_start: () -> ()`
(SBX-14: expected rejected today), a reactor `_initialize` and an unsupported
import. It reports the verdict; it is not part of S2–S6.

## Known limits (baseline honesty)

- Maven and RubyGems have no rootfs in the production image, so those benign
  packages fail before execution; the report records the error rather than a
  clean result.
- pip sdists/wheels and cargo crates are blocked by the SBX-06 command/name
  paths; those malicious cases show as expected misses until M2.
- The current Tier 2 has no file/network/process telemetry, so M3/M4/M5/M12
  style cases are expected misses; `covered_findings` in each `case.json`
  records what today's tier claims.
- `output_bytes` is not exposed by `SandboxMetrics` today; it is `null`.
- Jail RSS is sampled from `/proc` descendants every 50 ms and is only
  attributed when `--jobs 1`.
- The benign corpus runs with a permissive synthetic manifest (writes under
  `/`, spawns allowed, `.invalid` hosts declared) so S3 measures sandbox false
  positives rather than manifest-policy mismatches. Network policy is inert
  until the M3 sinkhole.
