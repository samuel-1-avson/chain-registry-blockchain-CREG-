# Local gate runner

`run-gates-windows.cmd` (Windows) and `run-linux-gates.sh` run the project's gates the way CI would,
so a change can still be checked while GitHub Actions is unavailable.

## Quick start

Windows, from anywhere:

```
chain-registry\scripts\gates\run-gates-windows.cmd
```

Linux, or inside the test container:

```
bash chain-registry/scripts/gates/run-linux-gates.sh
```

The Windows wrapper derives the repository root from its own location, runs the Linux gates inside
`creg-node-test:1.98.1` with the workspace mounted read-only (`-j 2`, `--memory 3g`,
`CARGO_BUILD_JOBS=2`), then runs the desktop and contract gates on the host. It writes a summary to
`%USERPROFILE%\.cargo-targets\phase0-logs\gates-summary.log`; the full logs sit beside it.

## Gate set

| Area | Gate | Where |
|---|---|---|
| Security freeze | `bash scripts/check-security-freeze.sh` | container |
| Any Rust under `chain-registry/` | `cargo fmt --all -- --check` | container |
| Any Rust under `chain-registry/` | `cargo clippy --workspace --all-targets --locked --keep-going -- -D warnings` | container |
| `crates/node` | `cargo clippy --locked -p chain-registry-node --features phase-c-real-fleet --all-targets -- -D warnings` | container |
| Workspace tests | `cargo test --workspace --locked --no-fail-fast` | container |
| `crates/node` production tests | `cargo test --locked -p chain-registry-node --features phase-c-real-fleet -- --test-threads=1` | container |
| Dependency policy | `cargo deny --workspace check advisories bans sources` | container, `SKIP` if not installed |
| `validator-desktop/src-tauri` | `cargo fmt --check`, `cargo test --offline --all-targets` | Windows |
| `validator-desktop` | `npm run build`, `npm run lint`, `npm test` | Windows |
| `contracts` | `forge test --offline` | Windows |
| Docs only | links resolve, Mermaid renders | manual |

## Differences from CI

- `rust-ci.yml` `rust` job: clippy adds `--keep-going --locked`; the runner mirrors those flags.
- CI runs `cargo test --workspace --locked`; the runner adds `--no-fail-fast` so one failing suite
  does not hide the later ones.
- `phase-c-recovery` also runs `cargo check --bins`, the `pbft_safety` subset, the consensus golden
  vectors and the relayer tests. The runner's production gate runs the whole `chain-registry-node`
  package with the production feature, which covers that package but does not repeat
  `cargo check --bins` or the other packages' extra steps.
- `dependency-audit` installs `cargo-deny` on the fly; the runner only uses one already on `PATH`
  and prints `SKIP` otherwise.
- CI installs with `npm ci`; the runner uses the existing `validator-desktop/node_modules` and builds
  the frontend before the Rust tests because Tauri embeds `frontendDist` at compile time.
- Forge runs with `--offline` so a gate run never fetches solc; solc 0.8.24 must already be cached.

## Prerequisites

- Docker with the `creg-node-test:1.98.1` image and the `creg-test-cargo-registry` /
  `creg-test-target` volumes.
- Windows: Rust 1.98.1 with rustfmt, Node 24, npm, Foundry (`forge`), a cached solc 0.8.24, and
  `validator-desktop/node_modules` (`npm ci` once).
- Linux: Rust 1.98.1 with clippy and rustfmt plus the packages the CI job installs (`protoc`,
  clang/llvm, `libssl-dev`, `cmake`, `libopenblas-dev`).

## Output and exit codes

Each gate prints `GATE <name> PASS|FAIL|SKIP`. The run ends with `SUMMARY: PASS` or
`SUMMARY: FAIL (N gate(s) failed)` and exits non-zero when any gate failed. The Windows wrapper
appends the same lines to the summary log.

## Known baseline (2026-11-30)

The runner is green on `main` after the test fixes in PR #108: `cargo-deny` is the only `SKIP`
(not installed in the image). Earlier in the day five tests failed; the causes were a tar harness
that wrote sparse headers, missing `node`/`anvil` binaries in the container, a PQ-rotation timeout
under load, and a legacy reconciliation test that production builds invalidate - all recorded in the
implementation WORKLOG and fixed there.

## Staged secret guard (R-03)

`check-staged-secrets.sh` (and the `.cmd` twin) fail when the index contains key material:

* a staged path ending in `.key` or `.pem`, or named `node.env`, `.env`, `operator-ipc-keys*.json`,
  or anything under a `secrets/` directory (`.example` files are allowed);
* a staged file with a 64-hex value assigned to a name containing `PRIVATE`, `PRIVKEY`, `SECRET`,
  `SEED` or `MNEMONIC`.

It prints paths, line numbers and variable names only - never a matched value. Install it as an
opt-in pre-commit hook (it is not installed automatically):

```
# Git Bash / Linux
ln -sf ../../scripts/gates/check-staged-secrets.sh .git/hooks/pre-commit

# Windows, Git for Windows
copy /Y chain-registry\scripts\gates\check-staged-secrets.cmd .git\hooks\pre-commit
```

Exit codes: `0` clean, `1` something was found, `2` not a git repository.
