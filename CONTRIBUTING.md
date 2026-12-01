# Contributing to Chain Registry (CREG)

All contributions — code, docs, tests, reports — are welcome. By contributing
you agree to the [CODE OF CONDUCT](CODE_OF_CONDUCT.md) and the [MIT License](LICENSE).

## Where things live

| Area | Path |
|------|------|
| Rust workspace (node, consensus, validators, CLI) | [chain-registry/](chain-registry/) |
| ZK circuits (Circom / Groth16) | [circuits/](circuits/) |
| Documentation index | [docs/README.md](docs/README.md) |
| Whitepaper | [docs/WHITEPAPER.md](docs/WHITEPAPER.md) |
| Architecture and issue registry | [chain-registry/DEEP_DIVE_ANALYSIS.md](chain-registry/DEEP_DIVE_ANALYSIS.md) |
| Maintainer progress brief | [docs/PROTOCOL_PROGRESS.md](docs/PROTOCOL_PROGRESS.md) |

The Contribution Arena (`CREG-Contribution-Arena/`, `contribute.cregnet.dev`)
is a separate educational product — file those issues against that subtree,
not the protocol.

## Getting set up

```bash
# Build the Rust workspace
cd chain-registry
cargo build --release -p chain-registry-cli

# Run the public testnet API against your local build
export CREG_NODE_URL=https://api.testnet.cregnet.dev
creg doctor
```

**Windows prerequisites.** The CLI (`creg`) needs the MSVC toolchain: install
Visual Studio Build Tools with the C++ workload and build from a shell where
`vcvars64.bat` has run (`"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"`),
otherwise the first build fails with ``linker `link.exe` not found``. The node
(`creg-node`, via `librocksdb-sys`/bindgen) additionally needs LLVM/libclang:
install LLVM and set `LIBCLANG_PATH` to its `bin` directory. The CLI does not
need libclang.

Windows helpers:

```powershell
.\chain-registry\scripts\install-creg.ps1 -Version v0.4.8-testnet
```

For validator/operator flows, see
[docs/VALIDATOR_ONBOARDING_CHECKLIST.md](docs/VALIDATOR_ONBOARDING_CHECKLIST.md)
and [chain-registry/testnet/QUICKSTART.md](chain-registry/testnet/QUICKSTART.md).
Note the current network is a public alpha run by the maintainer — running a
validator requires coordination with the maintainer first.

## Workflow

1. **Fork** the repo and create a branch: `git checkout -b <type>/<short-desc>`
   (e.g. `fix/rpc-pruned-history`, `docs/faucet-policy`).
2. **Make the change.** One pull request per change: keep it small, focused
   and reviewable. Do not mix a refactor with a behaviour change.
3. **Test it** and run the local gates (below) *before* you open the PR. Add
   or update tests for behaviour changes. While GitHub Actions is unavailable
   no CI will catch a failing gate, so a PR whose gates were not run locally
   is not ready for review.
4. **Open a PR.** Reference the relevant issue ID from
   [chain-registry/DEEP_DIVE_ANALYSIS.md](chain-registry/DEEP_DIVE_ANALYSIS.md)
   when there is one. Describe what changed, why, and how you tested it.
5. **Respond to review.** Address feedback; a maintainer will merge.

Open an issue first for anything larger than a small fix — scope and design
are easier to settle before code exists.

## Build, test, and lint

Run from `chain-registry/` unless noted:

```bash
cargo test --workspace
cd contracts && forge test
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

`cargo deny check` also runs in CI (`deny.toml`). If you add a dependency,
make sure it passes the supply-chain policy in
[chain-registry/config/supply-chain/policy.toml](chain-registry/config/supply-chain/policy.toml).

### Running the full gate set locally

When GitHub Actions is unavailable, one command runs every gate and prints a summary:

* Windows: `chain-registry\scripts\gates\run-gates-windows.cmd`
* Linux or inside the test container: `bash chain-registry/scripts/gates/run-linux-gates.sh`

Each gate prints `GATE <name> PASS|FAIL|SKIP`; the run ends with `SUMMARY: PASS` or
`SUMMARY: FAIL (...)`, exits non-zero on failure, and the Windows wrapper records the summary under
`%USERPROFILE%\.cargo-targets\phase0-logs`. Gate list, prerequisites and the differences from CI:
[chain-registry/scripts/gates/README.md](chain-registry/scripts/gates/README.md).

## Conventions

* **Rust:** `cargo fmt` and Clippy with `-D warnings` must pass. Follow the
  existing crate layout (`crates/<name>/`); don't add a new crate without
  discussion.
* **Solidity:** tests via `forge test`; keep contracts under
  [chain-registry/contracts/](chain-registry/contracts/).
* **Circuits:** see [circuits/README.md](circuits/README.md) for build and
  verification.
* **Docs:** link from an index (e.g. [docs/README.md](docs/README.md)) so new
  pages stay discoverable. One fact, one home — link, don't duplicate.
* **Commits:** short imperative subject, e.g. `docs(testnet): record ...`
  or `fix(consensus): ...`.
* **Secrets:** never commit key material or credentials — no `*.key`,
  `node.env`, signing seeds, API tokens or `.env` files. Test fixtures use
  throwaway keys only. If a secret reaches a commit, report it privately
  (below); do not try to scrub history yourself.
* **Sign-off:** a DCO (`Signed-off-by`) rule is under consideration but is
  not enforced today. Check the latest maintainer instruction on your PR
  before adding or omitting the trailer.

## Reporting bugs and security issues

* **Bugs / proposals:** open a GitHub issue with steps to reproduce,
  expected vs actual behavior, and your environment. For network behavior,
  include the chain spec / height observed.
* **Security vulnerabilities:** do **not** open a public issue. Report
  privately through a GitHub private security advisory on this repo so
  disclosures can be coordinated. See
  [docs/SECURITY_OPS_RUNBOOK.md](docs/SECURITY_OPS_RUNBOOK.md).

## Reporting a violation

For Code of Conduct concerns, send a private report via GitHub (DM a
maintainer or use a private advisory). All reports are treated confidentially
and reviewed promptly; see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
