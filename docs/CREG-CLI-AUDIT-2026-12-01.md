# CREG CLI Audit — Full Command Report (2026-12-01)

**Scope:** every command-line surface in this repository: `creg` (42 top-level commands, 70 leaf commands), `creg-dev` (5 leaf commands), the five PATH shim binaries (`npm`, `pip`, `cargo-shim`, `gem`, `mvn`), `creg-node` and its side binaries, the zone daemons, and the service binaries (`faucet`, `creg-gateway`, `creg-indexer`, `creg-relayer`).

**Method (all findings below are first-hand evidence unless marked _inferred_):**

1. Read the full clap surface in `chain-registry/crates/cli/src/main.rs` (2,096 lines) and `chain-registry/crates/dev-cli/src/main.rs`, plus every handler module and the node's route table (`chain-registry/crates/node/src/api/mod.rs`, `chain-registry/crates/node/src/public_v4.rs`).
2. Built from source at HEAD `09f2aff` (`cargo build -p chain-registry-cli -p creg-dev`, MSVC) and ran ~90 live invocations (help surface, offline commands, live public API at `https://api.testnet.cregnet.dev`, dead-node exit-code probes). Harness: `%TEMP%\creg-audit-smoke.ps1`, full log `%TEMP%\creg-audit-run\smoke-log.txt`.
3. Rebuilt the CLI the way `.github/workflows/release-binaries.yml` does (`CREG_SPEC_SIGNING_PUBKEY=3fe87833…`, `--features common/phase-c-canonical-transactions`) and re-tested the core flow against the live chain (finalized height 23, 11 packages: 3 verified, 8 revoked).
4. Ran the test suites: `cargo test -p chain-registry-cli -p creg-dev` → **152 passed, 1 ignored** (CLI) + **5 passed** (dev-cli), shims **0 tests**; `cargo test -p resolver` → **76 passed**; `cargo clippy -p chain-registry-cli -p creg-dev --all-targets` → clean.
5. Cross-checked every CLI HTTP endpoint against the node's actual routes and the live deployment, and GitHub release assets against `creg update`'s expectations.

**Not executed (by design — would mutate user/live state, or needs hardware this audit must not touch):** `logout`, `profile clear`, `cache --clear`, `remove-shims`, `publish`/`submit-signed` happy path, `testnet drip` happy path, `update --yes`, `validator onboard`, `login` browser flow, `init` wizard, `console` TUI (interactive). These are assessed from source and marked as such. `creg-node` could not be built on this Windows machine (Finding F-17), so node-side binaries are source-assessed only.

> Environment note: this audit ran `creg setup-shims --shim-dir <temp>` once, which prepended that temp dir to the user PATH in the registry (itself Finding F-06). The PATH was restored byte-for-byte immediately after. No other user state was modified; all keygen/multisig/testnet writes went to `%TEMP%\creg-audit-run`.

---

## 1. Executive summary

The CLI is large and much of it genuinely works (chain queries, `doctor`, `blocks`, `info`, `validator status`, `sbom`, `supply-chain check`, veto of revoked packages). But **the flagship flow — verify and install a verified package — does not work on the live testnet today**, for three stacked reasons that mask each other, and several commands are fake, panic, or silently report success on failure.

| Verdict | `creg` leaf commands | Details |
|---|---|---|
| ✅ Works (proven live/offline) | 27 | §3 table |
| ⚠️ Degraded (works but wrong exits, misleading output, partial) | 16 | §3, §5 |
| ❌ Broken (fails its core job) | 13 | F-01…F-16 |
| 🎭 Fake / print-only | 3 | `testnet start`, `testnet stop`, `testnet reset` (F-07) |
| 🔒 Intentionally disabled | 3 | `multisig *` (legacy gate, F-21) |
| ⏸ Not verifiable in this audit | 8 | interactive/browser/node-bound |

Plus: **2 commands panic** (`recovery reconstruct` — always; `creg-dev osv-snapshot build` — always), **Windows shims installed by `setup-shims` are 100% non-functional**, and **a from-source build per the README produces a `creg` that cannot verify anything**.

### The five findings to fix first

1. **F-01 — Verified-package flow is dead on the live chain.** `creg verify`/`install` of a verified package fails with `proven tip block is stale (306510s old > max 3600s)` because the freshness bound (1 h) assumes continuous block production, but the live chain only produces blocks on transactions (last block 2026-11-27). Even a correctly built, correctly configured release binary cannot install any verified package right now except within 1 hour of a block.
2. **F-02 — Source builds are silently crippled.** `cargo build --release -p cli` (the README instruction) omits the build-time spec-signing pin and the `common/phase-c-canonical-transactions` feature, so `verify` hard-errors, `status` reports verified packages as `UNKNOWN — Package not found` (exit 0), and `chain-spec validate` rejects the live R7 spec.
3. **F-03 — `creg recovery reconstruct` always panics** (clap global `--output` collision, exit 101). Social recovery is unusable.
4. **F-04 — `status`/`batch verify` lie.** Proof/configuration failures are flattened to `UNKNOWN` with exit 0, including against a dead node. Any CI gate on these commands passes vacuously.
5. **F-05/F-06 — `setup-shims` on Windows installs wrappers that call `creg npm …`, a subcommand that does not exist** (proven: exit 2 `unrecognized subcommand 'npm'`), and mutates the user's registry PATH even when given a custom `--shim-dir`.

---

## 2. Binary inventory

| Binary | Source | CLI style | Audit result |
|---|---|---|---|
| `creg` | `crates/cli/src/main.rs` (`[[bin]]` in `crates/cli/Cargo.toml`) | clap derive, 42 top-level / 70 leaf | this report §3–§6 |
| `npm`, `pip`, `cargo-shim`, `gem`, `mvn` | `crates/cli/src/shims/*.rs` | hand-rolled `std::env::args` + gate via `resolver::install_gate` | F-06, F-15; 0 unit tests |
| `creg-dev` | `crates/dev-cli/src/main.rs` | clap derive, 5 leaf | F-13, F-14 |
| `creg-node` | `crates/node/src/main.rs` | `--help`/`--version` only; everything else env vars | unbuildable here (F-17); source-only |
| `dump-openapi` | `crates/node/src/bin/dump_openapi.rs` | no args, prints spec | source-only, trivially correct |
| `creg-consensusd`, `creg-node-supervisor` | `crates/node/src/bin/*.rs` | env-driven daemons, no arg parsing found | source-only |
| `creg-recovery-inspect` | `crates/node/src/bin/creg_recovery_inspect.rs` | 1 positional arg (data dir) | builds only via `src/bin` auto-discovery; no `[[bin]]` entry — easy to lose accidentally |
| `creg-sandboxd`, `creg-agent-runner` | `crates/validator/src/bin/*.rs` | zone-IPC daemons | source-only; probed indirectly via `validator doctor` (correct FAIL when absent) |
| `faucet`, `creg-gateway`, `creg-indexer`, `creg-relayer` | `crates/{faucet,gateway,indexer,relayer}/src/main.rs` | env-configured services, no subcommands | out of scope as "commands"; listed for completeness |

Shipped artifacts checked: `chain-registry/dist-bin/creg.exe` (2026-11-27, matches current surface but built **without** the spec pin — same failures as a source build) and `chain-registry/dist-bin/windows/creg.exe` (2026-09-19, stale surface: still has `advanced`/`osv-snapshot`/`relayer`, lacks `evidence`/`login`/`ai`/`validator`; its `verify` fails closed against today's validator set with `Validator set hash mismatch`). Both report version `0.1.0` because `CREG_RELEASE_VERSION` was unset at build time (`crates/cli/build.rs`). Neither file should be distributed as-is (F-18).

---

## 3. Command-by-command results (`creg`)

Legend: ✅ proven working · ⚠️ degraded · ❌ broken · 🎭 fake · 🔒 disabled-by-design · ⏸ not executable in this audit (source-assessed). "Live" = against `https://api.testnet.cregnet.dev` on 2026-12-01.

| Command | Verdict | Evidence (what actually happened) |
|---|---|---|
| `install` | ❌ | Verified pkg: blocked as `chain registry unreachable (proven tip block is stale …)` (F-01). Revoked pkg: correctly blocked with evidence panel ✅. `-e pip`/`-e gem` (the documented values): `Error: Unknown ecosystem: pip` **after** the trust gate (F-09). `-e pypi` pinned: delegates `pip install requests@2.31.0`, pip errors `Invalid URL '2.31.0'` (F-09). |
| `status` | ❌ | Verified live pkg → `UNKNOWN … Package not found`, **exit 0**, in every build flavour (F-04). Revoked pkg → correct `REVOKED` (exit 0). Dead node → `UNKNOWN`, exit 0. |
| `performance` | ⚠️ | Live `validator-1` works (score 500). Code prints HTTP errors to stderr but still exits 0 (`crates/cli/src/main.rs:1134`); dead host exits 1. Default URL `http://localhost:28180` ignores config file (F-10). |
| `chain-record` | ⚠️ | Live verified pkg works. 404 → stderr message, **exit 0** (proven live). Same `localhost:28180` default problem. |
| `publish` | ⏸ | Happy path not run (would submit to live network). Missing tarball errors correctly. Source: IPFS pin via `config_file::effective_ipfs_url` ✅, gRPC-first to derived `http://<host>:50051` with HTTP fallback (`crates/cli/src/publish.rs:406`, `:1301`). `--shield` hidden + env-gated ✅. |
| `submit-signed` | ⏸ | Missing file errors correctly; happy path not run. |
| `recovery split` | ✅ | Roundtrip file creation proven (3 shares written). |
| `recovery reconstruct` | ❌ | **Panics 100% of the time**, with and without `--output` (F-03). |
| `setup-shims` | ❌ | Windows wrappers invoke nonexistent `creg npm` subcommand (proven, exit 2). Mutates user PATH even with `--shim-dir` (proven; restored). Unix fallback copies the `creg` binary itself when shim siblings are absent — `creg` does not dispatch on argv[0], so those copies are equally broken (F-06). |
| `remove-shims` | ⚠️ | Source-only (not run against user's real dir): deletes `.cmd` but **leaves `.ps1` files**, never reverts the PATH registry edit, and takes no `--shim-dir` so it cannot undo a custom-dir install (`crates/cli/src/intercept.rs:40`). |
| `cache` | ✅ | List works. `--clear` not run (would wipe user's cache); code path is trivial. |
| `keygen` | ⚠️ | Always prompts via `dialoguer::Password::interact()` (`crates/cli/src/keygen.rs:299`) — **fails in any non-TTY context** (`Error: Failed to read passphrase`): unusable in CI/scripts, no env/flag alternative (F-11). Bad role/scheme errors are correct. `--scheme hybrid --rotate` cleanly refused ✅ (by design). |
| `lockfile` | ✅ | Show/diff on empty dir behave sanely. |
| `audit` | ⚠️ | Empty dir → proper exit 1 ✅. Full audit inherits the broken resolver verdicts (F-04); `--fix` not run. Zero tests in `batch.rs`/`install.rs` path it relies on. |
| `verify` | ❌ | Three stacked failures: unpinned build → `resolver has no binary-pinned CREG_SPEC_SIGNING_PUBKEY`; pinned build → `proof verification requires CREG_CHAIN_SPEC_URL or CREG_CHAIN_SPEC_PATH` (undocumented for consumers); with env set → stale-tip rejection (F-01/F-02). |
| `witness run` | ⏸ | Required-arg validation ✅; happy path needs a transparency-log identity this audit did not provision. 7 unit tests. |
| `evidence verify-witness` | ⏸ | Missing-file path errors properly; happy path needs a witness fixture. |
| `evidence verify-equivocation` | ⏸ | As above; also depends on live transition history when `--history` omitted. |
| `watch` | ✅ | Connects to `/v1/public/v4/events`, prints banner, streams (idle chain → no events in probe window). Reconnect + `Last-Event-ID` resume in source. |
| `stake` | ❌ | `--role superadmin` **silently stakes as Publisher**; without `--key-file` it prints `cast` instructions and **exits 0 having staked nothing**; default contracts are the retired network's (`0x30604Aa6…`, `0x167Ab975…` vs R7 `0x61c00EBe…`, `0xbC2a7210…`); depends on external `cast` and passes `--private-key` on argv (F-08). |
| `console` (+ aliases `dashboard`, `dashboard-enhanced`, `dashboard-interactive`, `explorer`) | ⏸ | Interactive TUI — not driven in this audit. 13 unit tests (1 ignored preview renderer). Operator endpoints it reads (`/v1/operator/*`, `/v1/pending`) are ACL-gated (F-12) — it does read `CREG_OPERATOR_API_KEY` (`crates/cli/src/explorer_tui/data.rs:13`), one of only two CLI places that do. |
| `blocks` | ✅ | Live: correct height/packages; dead node → exit 1 ✅. |
| `completions` | ✅ | bash + powershell generate; invalid shell rejected by clap ✅. |
| `config init` | ✅ | No-op when file exists (source-verified, not re-run against user file). |
| `config show` | ✅ | Prints effective config. |
| `config get` | ⚠️ | Only 4 keys exist (`node.url`, `node.timeout`, `ipfs.url`, `display.colors`); real file keys such as `display.format`, `ipfs.timeout`, `defaults.*` return `Unknown config key`. **There is no `config set`** — users must hand-edit TOML. |
| `batch verify` | ❌ | Verified pkg → `UNKNOWN`, **exit 0 unconditionally** — `main.rs:1710` discards the result vector (`batch::verify_packages(...) .await;`) (F-04). |
| `batch install` | ⚠️ | Inherits `install` failures; interactive `Confirm` prompt for unknown packages will error under non-TTY instead of failing closed with a clear message (_inferred_ from `dialoguer` usage, `crates/cli/src/batch.rs:115`). |
| `batch verify-deps` | ⚠️ | Summary printed but exit code never reflects failures. Pip dep parsing produces `name==1.2`-style strings that are then resolved as package names (`crates/cli/src/batch.rs:276`) — mismatched with the `name@version` convention _inferred_. |
| `doctor` | ✅ | Passes correctly on this maintainer machine (node, IPFS, identity, sandbox). One of only two commands that send `x-operator-key` (`crates/cli/src/doctor.rs:923`). `--testnet` mode not run (probes local services; drip probe would claim from a faucet). |
| `search` | ❌ | Live: renders `? [unknown]` for every hit — it reads `canonical`/`status`/`publisher` fields, but the node's `SearchMatch` returns `kind`/`href`/`title`/`subtitle` (`crates/node/src/api/public.rs:1421` vs `crates/cli/src/search.rs:164`). The 404 fallback hits ACL-gated `/v1/operator/pending` + `/v1/pending` without an operator key, then filters on slash-form `npm/…` while real canonicals are colon-form `npm:…` (`crates/cli/src/search.rs:151`) — fallback can never return results (F-12). |
| `info` | ✅ | Live verified pkg correct; unknown pkg exits 1 ✅. |
| `graph` | ⚠️ | Never errors: dead node/missing pkg → single `?` node, exit 0. Risk scores are invented constants per status (verified=10, pending=50, unknown=60, revoked=95, `crates/cli/src/graph.rs:137`) presented as data. Dependencies come only from `record.manifest.dependencies`, which the API record does not normally populate → effectively always a 1-node graph. |
| `diff` | ❌ | Documented form `creg diff express@4.17.0 express@4.18.2` → HTTP 404 (no canonicalization, no `--ecosystem` flag). Canonical form works **only** with `CREG_IPFS_URL` exported — it hardcodes `127.0.0.1:5001` and ignores `config.toml`'s `ipfs.url` (`crates/cli/src/diff.rs:74`). |
| `policy show` | ✅ | Correctly reports absence/presence of `~/.creg/policy.toml`. |
| `policy apply` | ✅ | Source + `--dry-run` path reviewed; writes `~/.creg/policy.toml`. Note the enforcement claim ("all future installs") is **fail-open**: a policy that fails to parse only logs a warning and install proceeds (`crates/cli/src/install.rs:153`). |
| `policy init` | ✅ | Prints template. |
| `sbom` | ✅ | Workspace mode (992-crate lockfile via `supply-chain`) and package mode both emit SPDX; honestly stamps `creg:completeness=incomplete`. |
| `supply-chain check` | ✅ | Passes against this repo's lockfile + policy. 10 unit tests. |
| `update` | ❌ | `--check` fails today: `release 0.4.10-testnet has no windows-x86_64 creg archive` — the newest semver release is desktop-only and the updater never falls back to `v0.4.9-testnet`, whose asset names **do** match (F-16). Also always probes the nonexistent node endpoint `/v1/releases/cli/latest` first (404 on live, noise). |
| `multisig init/sign/submit` | 🔒 | Hard-disabled by default with a clear, correct error (legacy signatures not chain-bound; use `publish --extra-key-file`). Help text does **not** mention the deprecation. |
| `init` (wizard) | ⏸ | Interactive; not run. |
| `testnet start` | 🎭 | **Starts nothing.** Writes `cluster.json` with fabricated PIDs (`std::process::id() + i`, `crates/cli/src/testnet.rs:493`) and prints "Cluster active!". No `creg-node` is ever spawned. |
| `testnet stop` | 🎭 | Deletes `cluster.json`, prints "✓ Terminated node" per entry. No process is signalled (there is none). |
| `testnet drip` | ⚠️ | Address validation ✅; happy path not run (live claim). Help says default faucet `http://localhost:8081` but code uses `doctor::default_faucet_url` (`127.0.0.1:8082`-family) — doc/behaviour drift. |
| `testnet status` | ⚠️ | Always exit 0, even fully offline. Faucet/explorer probes are hardcoded `localhost:8082/3007/3000` even when `--node-url` is remote, and the printed URL summary ignores `--node-url` (`crates/cli/src/testnet.rs:150`, `:204`). |
| `testnet stake-publisher` | ❌ | Same stale default contracts + `cast … --private-key <key>` argv exposure as `stake` (F-08). |
| `testnet stake-validator` | ❌ | As above. |
| `testnet docs` | ✅ | Static text — but it instructs users to run the fake `testnet start`. |
| `testnet reset` | 🎭 | Prints manual instructions and **deletes nothing** (proven: data dir intact after run). |
| `chain-spec validate` | ⚠️ | Passes on the R7 spec **only** in a `phase-c-canonical-transactions` build; default build: `signed consensus encoding Some("creg-sorted-json-v1") does not match this build None` (F-02). |
| `chain-spec sign-hybrid` | ⏸ | Needs ceremony key; not run. |
| `chain-spec compute-genesis-hash` | ✅ | Returns `0x1852b9a8…`, matches the R7 spec. |
| `chain-spec diff` | ❌ | Unfinished: reads `chain-spec.cached.json` — **nothing in the codebase ever writes that file** (single reference at `crates/cli/src/chain_spec.rs:149`) — then stops at `// TODO: fetch live spec and diff` (`:157`). Cannot ever succeed. |
| `chain-spec schedule-hybrid-activation` | ❌ | Fails against the live fleet: `GET /v1/public/consensus/hybrid-activation` → **404** on the deployed build (route exists in current source, fleet is older) (F-19). |
| `chain-spec publisher-sunset-readiness` | ❌ | Same 404 against live (`/v1/public/consensus/publisher-sunset`), error is a context-free `publisher sunset readiness request failed`. |
| `observer status` | ⚠️ | Reports `UNREACHABLE` correctly in text but **exits 0**. Defaults assume an LB at `localhost:8090` that is not part of any documented deployment here. |
| `observer probe` | ⚠️ | Errors against a dead LB (non-zero observed); happy path needs the observer pool, unavailable here. |
| `login` | ⏸ | Browser/headless flows not run end-to-end. Secret handling is good (file/ref only, argv refused without `CREG_ALLOW_ARGV_SECRETS=1`). |
| `logout` | ⏸ | Not run (would clear the maintainer's real profile). Trivial code path. |
| `profile` / `profile show` | ✅ | Shows the active profile correctly. |
| `profile clear` | ⏸ | Not run (destructive); same code as `logout`. |
| `ai check` | ✅ | PASS/report correct with no config and with `--json`. |
| `ai probe` | ✅ | Fails cleanly (exit 1) without IPC keys — correct behaviour on a non-validator host. |
| `validator onboard` | ⏸ | Browser + live staking flow; not run. Largest handler in the CLI (2,245 lines) with mocked-endpoint tests. |
| `validator status` | ✅ | Live JSON report correct (7 active validators, applicants). |
| `validator doctor` | ✅ | Correct structured FAIL + exit 1 without zone keys. |
| `validator concentration` | ✅ | Empty placement correctly rejected; missing file errors properly. Exit-code contract (0/1/2) documented in help ✅. |

Global flags: `--unverified`, `--node-url`, `--grpc-url`, `--no-color`, `--output`, `--require-v4-quorum`. ⚠️ `--output json` is **ignored** by `blocks`, `cache`, `lockfile`, `stake`, `testnet *`, `observer *`, `install`, `graph` (partially) and others — only commands explicitly threaded `json_out` in `crates/cli/src/main.rs` honour it. ⚠️ `--no-color` is parsed but most output still goes through `colored` unconditionally (_inferred_ from the absence of a global `colored::control::set_override` call — worth a grep-level confirmation in the fix phase). Every error ends with help text pointing at **`https://docs.creg.dev`, which does not resolve in DNS** (F-20).

## 4. `creg-dev` and shim results

| Command | Verdict | Evidence |
|---|---|---|
| `creg-dev advanced ml-verify` | ⚠️ | Missing tarball errors properly. Implementation runs `FeatureExtractor` over a **lossy UTF-8 string of the raw tarball bytes** (`crates/dev-cli/src/advanced.rs:28`) with a rule-based model — scores are indicative at best; help text ("ML-based threat detection") oversells it. |
| `creg-dev advanced wasm-validate` | ❌ | With no validator WASM configured (the normal case) it returns `success: true, exit_code: 0, findings: []` as a "safe default" (`crates/dev-cli/src/advanced.rs:98`) — **fail-open presented as a pass**. |
| `creg-dev advanced full-validate` | ⚠️ | Composition of the two above; inherits both caveats. Always prints `✓ Validation complete!` on the no-WASM path. |
| `creg-dev osv-snapshot build` | ❌ | **Panics always** (exit 101): `reqwest::blocking` runtime dropped inside the `#[tokio::main]` runtime (F-13). |
| `creg-dev stress` | ✅ | In-process benchmark runs; `--node-url` mode untested. |
| shims `npm`/`pip`/`cargo-shim`/`gem`/`mvn` (binaries) | ⚠️ | Gate logic is shared and fail-closed ✅, but real-PM discovery is `which_all(pm)` → *skip first hit, take second* (e.g. `crates/cli/src/shims/npm.rs:115`) — if the shim is invoked by absolute path or PATH order differs, it skips the real PM or executes itself. `creg install` uses the robust `path_is_in_shim_dir` filter; the shims do not (F-15). The `mvn` shim's hand-rolled line-based `pom.xml` parser misses multi-line/property-versioned deps (_inferred_). The `pip` shim flatly blocks `-r requirements.txt` (documented in its error, by design). **Zero tests in all five shim binaries.** |

---

## 5. Detailed findings

### F-01 (P0) — Freshness bound makes verified installs impossible on an idle chain

`resolver::light_client::DEFAULT_MAX_TIP_AGE_SECS = 3_600` (`crates/resolver/src/light_client.rs:27`); `VerifyOptions::from_env()` exposes **no env/flag override** (`:53`). The live chain produces blocks only on transactions (tip = height 23, 2026-11-27; the project's own README says "no blocks while idle"). Result, observed live with a release-configuration build: `proven tip block is stale (306510s old > max 3600s)`. `install` then mislabels this as `chain registry unreachable`, inviting the user to `--unverified` — the exact escape hatch the design tries to discourage. This is a design conflict, not a typo: either the chain needs heartbeat/empty blocks, or freshness must be measured differently (e.g. witnessed head recency via the transparency log/freshness journal, which already exists in `crates/resolver/src/freshness.rs`), or the bound must be operator-configurable with a safe default story. **Decision needed from maintainer — see fix plan Phase 0.**

### F-02 (P0) — Default builds cannot verify; failure is silent in `status`

Two build-time gates exist only in release automation: the spec-signing pin (`crates/resolver/build.rs`, env `CREG_SPEC_SIGNING_PUBKEY`, consumed at `crates/resolver/src/light_client.rs:95`) and the encoding feature (`.github/workflows/release-binaries.yml:116`, `--features common/phase-c-canonical-transactions`; `crates/common/src/consensus_encoding.rs:12`). The README's `cargo build --release -p cli` sets neither. Consequences observed: `verify` errors (good), `status`/`batch verify` map the same error to `UNKNOWN` + "Package not found" (bad), `chain-spec validate` rejects the production spec, and `crates/cli/Cargo.toml` declares no feature forwarding so users cannot fix it with `--features` on the CLI package alone — they must know to write `common/phase-c-canonical-transactions`. Additionally, runtime spec location (`CREG_CHAIN_SPEC_URL`/`CREG_CHAIN_SPEC_PATH`, `light_client.rs:102`) has **no default** and is absent from `docs/PUBLIC_TESTNET_QUICKSTART.md`'s consumer flow, so even official release binaries fail `verify` out of the box.

### F-03 (P0) — `recovery reconstruct` panics on every invocation

```
thread 'creg-main' panicked at crates\cli\src\main.rs:85:13:
Mismatch between definition and access of `output`. Could not downcast to creg::OutputFormat,
need to downcast to std::path::PathBuf      (exit 101)
```

Root cause: the global `output: OutputFormat` arg (`crates/cli/src/main.rs:83`, `global = true`) and `RecoveryAction::Reconstruct { output: PathBuf }` (`:1006`) share the clap value id `output` with different types. `creg-dev` already hit and fixed this exact collision by renaming to `--snapshot-output` (`crates/dev-cli/src/main.rs:117`); `creg` did not. No test parses `recovery reconstruct`, and there is no `Cli::command().debug_assert()` test anywhere in the CLI crates — that one test would have caught this at CI time.

### F-04 (P0) — Silent-success / exit-code violations (CI-dangerous)

| Command | Failure input | Observed | Root cause |
|---|---|---|---|
| `status` | verified pkg, any build | `UNKNOWN`, exit 0 | resolver error flattened to `Unknown` verdict; `status` never maps verdict → exit code |
| `status` | dead node (`127.0.0.1:1`) | `UNKNOWN`, exit 0 | same |
| `batch verify` | anything | exit 0 always | results discarded at `crates/cli/src/main.rs:1710` |
| `batch verify-deps` | unverified deps | exit 0 | summary only |
| `chain-record` | HTTP 404 | stderr msg, exit 0 | `eprintln!` branch at `main.rs:1204` |
| `performance` | HTTP error | stderr msg, exit 0 | same pattern, `main.rs:1134` |
| `graph` | dead node / 404 | `?` node, exit 0 | fetch errors → `None` → synthetic node (`crates/cli/src/graph.rs:120`) |
| `observer status` | LB unreachable | `UNREACHABLE`, exit 0 | report-only by construction |
| `testnet status` | everything offline | exit 0 | report-only by construction |
| `stake` (no `--key-file`) | any | prints instructions, exit 0, **stakes nothing** | print-and-succeed path in `crates/cli/src/stake.rs` |
| `search` fallback | ACL 401/503 | "No packages found", exit 0 | non-success swallowed (`crates/cli/src/search.rs:103`) |
| `wasm-validate` | no validator WASM | `success: true` | F-14 |

By contrast `verify`, `info`, `blocks`, `diff`, `sbom`, `audit`, `validator doctor`, `ai probe` all exit non-zero correctly — the codebase knows how; it is inconsistent.

### F-05 (merged into F-06)

### F-06 (P0) — `setup-shims` installs broken Windows shims and edits PATH unconditionally

`install_windows_shims` writes `"<creg.exe>" npm %*` etc. (`crates/cli/src/intercept.rs:94`). `creg` has no `npm`/`pip`/`cargo`/`gem`/`mvn` subcommands and no argv[0] dispatch, so every intercepted call dies with clap exit 2 (proven by executing the generated `npm.cmd`). The correct targets exist — the shim **binaries** are built next to `creg` — but the Windows path never copies or references them (the Unix path does, `intercept.rs:63`, with its own broken fallback to copying `creg` itself). Separately, `try_register_windows_path` runs even for `--shim-dir <custom>` (proven: user PATH modified, then restored by this audit). `remove-shims` cannot undo either the `.ps1` files or the PATH edit.

### F-07 (P1) — `testnet start/stop/reset` are theatre

`start_cluster` creates directories and a `cluster.json` whose `pid` fields are `std::process::id() + i` (`crates/cli/src/testnet.rs:493`); no child process is spawned anywhere in the function. `stop_cluster` prints "✓ Terminated node" without signalling anything. `reset` prints instructions. `testnet docs` presents this as the quick-start. Users following the docs believe they run a 4-validator cluster; they run nothing. Either implement real orchestration (spawn `creg-node` × N with generated env/spec, record real PIDs, health-wait, kill tree on stop) or relabel honestly as "print cluster plan" — the fix plan recommends implementing it, since `scripts/start-testnet.ps1` + `docker-compose.testnet.yml` already contain a real topology to drive.

### F-08 (P1) — Staking commands default to retired contracts and leak keys to argv

`crates/cli/src/stake.rs:61` and `crates/cli/src/testnet.rs:219` hardcode staking `0x30604Aa6f763fbde6aDCffbd8960af3031037331` / token `0x167Ab975dc95b79727Ed76BD8AAb70463F6499E2` (retired `creg-testnet-1`). The R7 spec (`chain-registry/testnet/phase-c/r7/chain-spec.json`) says staking `0x61c00EBe7C46f0bcE63942F7E15Bcc434DFC9B7C`, token `0xbC2a72107C6765364D0A822a88A6e6C61f30EAa6`. A user staking without env vars sends approve+stake to the **wrong contracts**. Both also shell out to Foundry `cast` with `--private-key <key>` — visible in process listings — while the rest of the CLI (`secret_input.rs`) correctly refuses argv secrets. `stake --role <anything-not-"validator">` silently means Publisher (`main.rs:1656`). Amount handling in top-level `stake` is `f64` (`stake.rs:21`) vs exact `u128` wei in `testnet stake-*` — two implementations of the same job with different safety properties.

### F-09 (P1) — Ecosystem vocabulary + PM delegation broken for pip/gem

Canonical ecosystems are `npm|pypi|cargo|rubygems|maven` (`crates/common/src/package.rs:37`), but `install --help` documents `npm | pip | cargo | gem` and nothing normalizes the aliases: `delegate_to_real_pm` matches only `pypi`/`rubygems` (`crates/cli/src/install.rs:297`), so the documented spellings fail **after** verification. `detect_ecosystem()` can also return `"unknown"`, same late failure. Independently, delegation passes the raw `name@version` spec to every PM: correct for npm/cargo, wrong for pip (`name @ version` = PEP 508 direct-reference → `Invalid URL`, proven live; needs `name==version`), wrong for gem (needs `-v version`), and `maven` ignores the package entirely (`dependency:resolve` with no coordinates, `install.rs:322`). Verified installs pass a local tarball path instead, so this bites exactly the unverified/fallback path.

### F-10 (P1) — Node-URL resolution is a patchwork

At least four strategies coexist: `config_file::effective_node_url` (flag > env > `~/.creg/config.toml` > `http://localhost:8080`); per-handler `env CREG_NODE_URL else http://localhost:8080` (search/graph/info/watch/policy/…); hardcoded `http://localhost:28180` (`performance`, `chain-record` — matches nothing else); hardcoded service ports (`testnet status` faucet/explorer, `observer` LB `8090`, `diff` IPFS `127.0.0.1:5001` ignoring `ipfs.url` config). On this maintainer machine everything worked only because `CREG_NODE_URL` is exported *and* `config.toml` points at the public API. A fresh user following the README gets `localhost:8080` connection-refused from nearly every command, despite a live public API. (`config.toml`'s own comment still says "No live public default is shipped yet", `crates/cli/src/config_file.rs:123` — stale since R7.)

### F-11 (P1) — Interactive-only commands fail cryptically when scripted

`keygen` (all modes) requires a TTY passphrase prompt with no `--passphrase-file`/env/stdin option; `keygen --restore` reads the mnemonic interactively; `batch install` prompts via `dialoguer::Confirm`; `chain-spec sign-hybrid` prompts unless `CREG_SPEC_SIGNER_PASSPHRASE` is set (the one good example to copy). Under automation the symptom is `Error: Failed to read passphrase` with the generic help footer. These commands need an explicit non-interactive mode (file/env per `secret_input.rs` conventions) and a TTY check that names the remedy.

### F-12 (P1) — CLI↔API contract drift and the operator ACL

Operator/internal routes (`/v1/operator/*`, legacy `/v1/pending`, `/v1/runtime/config`, `/v1/nodes`, `/v1/p2p/status`, …) sit behind `private_api_acl_middleware`, which returns **503** when `CREG_OPERATOR_API_KEY` is unset on the node and **401** without the `x-operator-key` header (`crates/node/src/api/mod.rs:704`). Only `doctor` and the console's data layer ever send that header. Commands that (sometimes) walk into the ACL without credentials: `search` fallback, console fallback chains, `doctor` (handled). Separately: `search` renders explorer-shaped `SearchMatch` JSON with package-shaped field names; `audit --fix` queries `/v1/packages/search`, which is not a route — it is captured by `/v1/packages/:canonical` with `canonical="search"` → 404 (proven against live); `update` expects `/v1/releases/cli/latest`, which no node serves (404 live); `chain-spec …` expects two `/v1/public/consensus/*` routes that exist in source but 404 on the deployed fleet (F-19).

### F-13 (P1) — `osv-snapshot build` panics; the false "safe in async" claim may bite elsewhere

`ml_validator::osv_client::query` uses `reqwest::blocking::Client` (`crates/ml-validator/src/osv_client.rs:158`) under a doc comment claiming async-safety (`:131`). `creg-dev` calls it synchronously inside `#[tokio::main]` (`crates/dev-cli/src/osv_snapshot.rs:71`) → runtime-drop panic, exit 101, proven live. **Before fixing, grep every `osv_client::query` caller** — any async caller (validator pipeline included) has the same landmine.

### F-14 (P1) — Fail-open "safe defaults" in validation commands

`wasm-validate` with no validator module returns success (F-14, §4). Policy enforcement at install time warns-and-continues on unparsable policy (`install.rs:153`). `graph` fabricates risk numbers. Each is individually small; together they mean several "security" commands can green-light without checking anything.

### F-15 (P2) — Shim real-PM discovery is position-based

See §4. Fix by reusing `intercept::path_is_in_shim_dir` (or current-exe comparison) in all five shims, and move the shared gate+delegation into `resolver` so shims and `creg install` cannot drift again (they already share `install_gate`; delegation is the duplicated part).

### F-16 (P1) — Self-update picks the wrong release and gives up

`fetch_github_release` sorts non-draft semver releases and takes the maximum (`crates/cli/src/update.rs:230`), then hard-fails if that release lacks a platform asset. Today the maximum is `v0.4.10-testnet` (Validator Console only), so **every** `creg update` fails even though `v0.4.9-testnet` is a valid target. Source builds also carry version `0.1.0`, so "update available" logic fires permanently. The node-metadata probe (`/v1/releases/cli/latest`) should be dropped or implemented server-side — currently pure noise on every run.

### F-17 (P2) — `creg-node` does not build on a stock Windows dev machine

`librocksdb-sys` bindgen requires libclang; no LLVM/libclang prerequisite is documented in `CONTRIBUTING.md`, `chain-registry/README.md`, or the quickstart (grep-proven). Docker fleet builds install `clang-17`, masking this. Windows contributors hit a bindgen panic with no pointer to the fix. (The CLI itself builds fine once MSVC's `vcvars64` env is loaded — also undocumented; the first `cargo build` in a fresh shell fails with `linker 'link.exe' not found`.)

### F-18 (P2) — Checked-in `dist-bin` binaries are stale/misbuilt

See §2. `dist-bin/windows/creg.exe` (Sep) predates the current command surface; `dist-bin/creg.exe` (Nov) lacks the release pin/feature. Both say `0.1.0`. Delete them from the repo or regenerate via the release workflow; a user who finds them gets a broken CLI with a plausible name.

### F-19 (P2) — Client/server version skew is invisible

Two `chain-spec` subcommands 404 against the live fleet with unhelpful errors. There is no version/capability handshake (e.g. reading `/v1/health` build provenance — which the node already exposes, `crates/node/src/api/mod.rs:767`) to say "this node is older than your CLI; X unavailable". `doctor` is the natural place to surface skew.

### F-20 (P2) — Error footer points at a dead domain; help/doc drift

`error_help.rs` sends every failing user to `https://docs.creg.dev` (NXDOMAIN, proven). Also: `testnet drip --help` documents the wrong default port; QUICKSTART shows `creg install npm:lodash@4.17.21` (canonical form happens to parse in `status`, but the consumer env `CREG_CHAIN_SPEC_URL` needed by `verify` is never mentioned); `multisig --help` doesn't disclose the disable gate; `install --help` lists ecosystems that fail (F-09); the `dashboard*` aliases' help lives only in `console`'s long text.

### F-21 (Info) — Intentionally-dead and dead code

- `multisig *`: disabled by design (good error) — consider hiding/deprecating in help rather than deleting; the 538-line implementation remains compiled.
- `crates/cli/src/config.rs` (199 lines) and `crates/cli/src/dashboard_enhanced.rs` (704 lines) are **not declared as modules** — never compiled. (`config.rs` even contains 2 tests that never run, inflating apparent coverage.)
- `crates/cli/src/registry_proxy.rs` (283 lines) and `lockfile_attestation.rs` (123 lines) are `pub mod` in a binary crate with **zero call sites** — unreachable features.
- Zero-test handler files: `batch.rs`, `blocks.rs`, `error_help.rs`, `graph.rs`, `install.rs`, `observer.rs`, `output.rs`, `retry.rs`, `testnet.rs`, `wizard.rs`, all five shims. Unsurprisingly, this set overlaps heavily with the broken set.

### Endpoint cross-check summary (CLI → node)

Routes verified present in source *and* live: `/v1/public/packages`, `/v1/packages/:canonical`, `/v1/packages/:canonical/proof`, `/v1/public/v4/packages/:name/:version/{status,proof-bundle,witnesses}`, `/v1/public/v4/{quarantine,events}`, `/v1/public/{health,chain/stats,blocks,search,validator-set-transitions,validator/admission-status,transparency/…}`, `/v1/{health,chain/stats,blocks,search,validators/:address,publishers/:pubkey}`, `/v1/publisher/packages`, `/v1/validator/{register,registrations}`.
Missing/404: `/v1/releases/cli/latest` (never implemented), `/v1/packages/search` (shadowed by `:canonical`), `/v1/public/consensus/{hybrid-activation,publisher-sunset}` (in source, **not on deployed fleet**).
ACL-gated (401/503 without `CREG_OPERATOR_API_KEY` on both sides): `/v1/operator/*`, `/v1/internal/*`, legacy `/v1/{pending,runtime/config,nodes,p2p/status,metrics/history,blocks/announce,appeals/…}`.

---

## 6. Implementation fix plan

Ordered so each phase leaves the tree releasable. Effort: S ≈ hours, M ≈ 1–3 days, L ≈ a week+. Every fix lands **with its test**; "done" means the acceptance check in the right column passes in CI (`.github/workflows/rust-ci.yml` already runs `cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace` — keep both green; never narrow a failing run).

### Phase 0 — Decisions only you (maintainer) can make [before code]

| # | Decision | Options | Recommendation |
|---|---|---|---|
| D-1 | F-01 freshness vs idle chain | (a) node heartbeat blocks, (b) freshness from witnessed/transparency head + local journal, (c) configurable `max_tip_age` (env/flag/config) with honest warning UX | (b)+(c): security property preserved, idle chains work; (a) alone wastes validator resources. Short-term unblock: ship (c) first with a loud warning, then (b). |
| D-2 | F-02 trust-root distribution | (a) embed R7 pin + spec URL as defaults in `resolver/build.rs`/`light_client.rs` (public key + URL are public data, already in workflows), overridable by env; (b) keep build-only pin, document loudly | (a). Build-only pins guarantee every third-party build is broken; that is how the current situation arose. |
| D-3 | F-07 `testnet start` | (a) implement real spawning, (b) rename to plan/print + point at compose | (a) if local clusters are a product promise (docs say yes); else (b) immediately — fake success is the worst option. |
| D-4 | Default node URL | (a) default to `https://api.testnet.cregnet.dev`, (b) stay localhost, require explicit config | (a) for consumer commands; validator/operator commands keep localhost semantics. |
| D-5 | `multisig`, `dashboard_enhanced`, `config.rs`, `registry_proxy` | delete vs revive | Delete dead files; mark `multisig` deprecated-hidden in help (keep the safety gate). `registry_proxy` needs a product call — if a crates.io proxy is still planned, wire it as `creg proxy` in its own PR, don't leave it unreachable. |

### Phase 1 — Crashes and the core flow (P0) [≈ 3–5 days]

1. **F-03 recovery panic.** Rename `RecoveryAction::Reconstruct.output` → `output_path` with `#[arg(long = "output-path")]` (keep `--output` as a hidden alias only if clap allows without id clash — test it). Add: `Cli::command().debug_assert()` test + parse tests for **every** leaf command (table-driven), in `crates/cli/src/main.rs` tests. Mirror in `creg-dev`. _Accept:_ `creg recovery reconstruct` roundtrips a split key byte-for-byte in an integration test; debug_assert test passes.
2. **F-01 freshness (per D-1).** Minimum: `CREG_MAX_TIP_AGE_SECS` env + `--max-tip-age-secs` global flag threaded through `VerifyOptions` (`crates/resolver/src/light_client.rs`, `crates/cli/src/main.rs::verify_options_from_cli`); distinct error kind `StaleTip` so `install` stops saying "unreachable" and instead explains tip age, last block time, and the knob. Full: witnessed-head freshness per D-1(b). _Accept:_ against the live chain, `creg verify <verified pkg>` either passes or fails with an accurate, actionable message; unit tests at the boundary (age = bound−1/bound/bound+1, both skew signs — extend `tip_freshness_enforces_…` at `light_client.rs:2378`).
3. **F-02 build pins (per D-2).** Default-pin the R7 spec pubkey in `crates/resolver/build.rs` when env is unset; default `CREG_CHAIN_SPEC_URL` to `https://spec.testnet.cregnet.dev/phase-c/r7/chain-spec.json` in `load_verified_chain_spec`; add `[features] default = ["common/phase-c-canonical-transactions"]`-style forwarding in `crates/cli/Cargo.toml` (and `crates/resolver/Cargo.toml`) so plain `cargo build -p chain-registry-cli` yields a verifying binary. Keep env overrides winning. _Accept:_ fresh `cargo build -p chain-registry-cli` (no env, no features) + `creg chain-spec validate chain-registry/testnet/phase-c/r7/chain-spec.json` passes; add a CI job that builds **without** env/features and runs `validate` + a `--help` smoke, so this cannot regress.
4. **F-04 exit codes.** Define the contract in one place: lookup commands exit 0 only on a definitive answer; `Unknown`/unreachable → non-zero (suggest: 1 generic, keep `validator concentration`'s documented 0/1/2). Implement: `status` maps verdict+resolver-error distinctly (surface the resolver error text — never "Package not found" for a config/proof failure); `batch verify`/`verify-deps` aggregate and `std::process::exit` like `audit` already does; `performance`/`chain-record` `bail!` on HTTP error instead of `eprintln!`; `graph` errors when the root fetch fails; `observer status`/`testnet status` gain non-zero on unreachable (or an explicit `--exit-code`/`--ci` mode, mirroring `watch --ci`). _Accept:_ dead-node matrix test (spawn no server; assert non-zero for each row of the F-04 table) + live verified/revoked assertions in a `#[ignore]`d network test for manual/release runs.
5. **F-06 shims on Windows.** `install_windows_shims`: copy the sibling shim **binaries** (`npm.exe`, `pip.exe`, …) exactly like Unix; if a sibling is missing, **fail loudly** listing what's missing instead of falling back to `creg` (both OSes). Only touch PATH when `--shim-dir` was *not* given, and print the exact registry change. `remove-shims`: add `--shim-dir`, delete `.cmd`+`.ps1`+binaries, and remove the dir from user PATH (with the same PowerShell mechanism, guarded to the exact entry). _Accept:_ on Windows, temp-dir install → `npm.cmd --version` reaches real npm through the gate (integration test with a fake `npm` later in PATH); PATH untouched for custom dir (assert in test by reading env var before/after in a child process — registry assertion manual on Windows CI).
6. **F-13 OSV panic.** Make `osv_client::query` async (or add `query_blocking` via `tokio::task::spawn_blocking` at the `creg-dev` call site) and fix the false doc comment; audit all callers first (`Select-String -Recurse "osv_client::query"`), especially validator paths. _Accept:_ `creg-dev osv-snapshot build npm:lodash@4.17.20` writes a snapshot; regression test calling the function from within a tokio runtime.

### Phase 2 — Correctness of money/security-adjacent commands (P1) [≈ 4–6 days]

7. **F-08 staking.** Single implementation: delete the `f64` path, route `creg stake` through the `u128`-exact `secret_input` flow used by `testnet stake-*`; source default addresses from the **verified chain spec** (or R7 constants in one `common` location with a test asserting they equal `chain-spec.json`'s contracts — a golden test prevents the next network bump from re-staling them); `--role` becomes a clap `ValueEnum` (invalid values rejected at parse); no-key mode becomes explicit `--print-commands` (exit 0) vs missing key = error; stop passing keys on `cast` argv — use `cast` env/keystore support (`--private-key` → prefer `ETH_PRIVATE_KEY`-style env that Foundry reads, or document the keystore flow). _Accept:_ golden test vs R7 spec; `creg stake 5 --role bogus` is a parse error; no-key run errors unless `--print-commands`.
8. **F-09 ecosystems + delegation.** Central `normalize_ecosystem()` in `common` (`pip→pypi`, `gem→rubygems`, case-fold, trim) applied at every CLI boundary (install/status/verify/audit/batch/info/graph/sbom + shims already canonical); reject unknown ecosystems **before** network I/O with the valid list. Per-PM delegation specs: pip `name==version`, gem `name -v version`, npm/cargo `name@version`, maven: either implement `dependency:get -Dartifact=g:a:v` properly or remove maven from `install` with a clear "use the mvn shim" message (decision in PR). _Accept:_ unit tests for normalization + per-PM argv construction (extract `delegate_to_real_pm` argv building into a pure fn — `install.rs` currently has 0 tests).
9. **F-10 URL resolution.** One helper (`config_file::effective_node_url` / `effective_ipfs_url`) used by **every** handler; delete per-handler localhost literals (28180 ×2, diff's 5001, etc.); `testnet status` derives faucet/explorer URLs from flags/env with localhost defaults only in local mode and prints the URLs it actually probed. Implement D-4 default. _Accept:_ `Select-String localhost crates/cli/src` returns only the config-default definitions + tests; each handler test or smoke proves `--node-url` is honoured.
10. **F-11 non-interactive secrets.** Follow `secret_input.rs` everywhere: `keygen --passphrase-file/--passphrase-ref env:VAR` + `--no-encrypt` explicit flag; mnemonic restore via `--mnemonic-file/--mnemonic-ref`; `batch install --yes`. When stdin/stdout is not a TTY and no secret source is given, error naming the exact flag ("keygen needs a passphrase: pass --passphrase-ref env:CREG_KEY_PASS or run interactively") instead of dialoguer's raw failure. _Accept:_ keygen roundtrip (generate → recovery split → reconstruct) runs green in CI with no TTY.
11. **F-12 API contracts.** `search`: consume `SearchMatch {kind,href,title,subtitle}` (render title + parsed status from subtitle for `kind=="package"`, or better: follow `href` canonical → second fetch for status); fallback switches to **public** `/v1/public/packages` client-side filtering with colon canonicals; delete operator-endpoint fallback or gate it behind `CREG_OPERATOR_API_KEY` presence + header (share one `operator_client()` helper with `doctor`). `audit --fix`: use `/v1/public/search` or `/v1/public/packages` (verify what the fix flow actually needs first). Add a CI contract test: spin the node router in-process (patterns exist in `validator_onboarding.rs` tests) and assert every CLI-used path exists and returns the shape the CLI parses — this single test class prevents most of F-12/F-19 forever.
12. **F-16 update.** Iterate releases newest→oldest, pick the first **with a matching platform asset**; skip the node probe (or implement `/v1/releases/cli/latest` server-side — dropping is simpler and honest); treat `0.1.0` source builds as "development build" with a clear message instead of a fake upgrade path. _Accept:_ unit tests over recorded GitHub payloads including the desktop-only newest release; live `creg update --check` reports `v0.4.9-testnet` (or its successor) correctly.
13. **F-14 fail-open defaults.** `wasm-validate` without a module → error (exit 1) unless `--allow-unconfigured` is passed, in which case output is stamped `unconfigured`, never `success`. Install-time policy parse failure → block with the parse error (a policy file that exists but doesn't parse is an operator mistake, not an absence of policy). `graph`: label risk as `heuristic` in output or drop the numbers in favour of status only.
14. **F-07 testnet (per D-3).** Real implementation sketch: resolve `creg-node` binary (sibling of current exe → PATH → error with build instructions); generate per-node env (ports from `--port-base`, `CREG_TESTNET=true`, `CREG_ALLOW_EMPTY_P2P_SEEDS` only for node 1, seeds for the rest, per-node data dirs + key files via existing keygen code paths — non-interactive after fix 10); spawn, record **real** PIDs + a `cluster.json` v2 with start-time/cmdline fingerprints; poll `/v1/health` until ready or timeout (kill all on failure); `stop` verifies each PID's command line still matches its fingerprint before signalling (never kill by bare PID), then removes state. `reset` requires `--yes`, refuses while PIDs live, then deletes the data dir. _Accept:_ manual Windows+Linux run: start 2 nodes → `testnet status` online → stop → ports closed, no orphan processes.
15. **chain-spec diff.** Either implement (fetch spec from the configured node's spec URL/config, write the cache on every successful `load_verified_chain_spec` in resolver, diff chain_id/genesis/validators/contracts/flags field-by-field) or remove the subcommand. No third option — today it can only fail.

### Phase 3 — Hygiene, docs, distribution (P2) [≈ 2–3 days]

16. **F-15** shim PM discovery via `path_is_in_shim_dir`/current-exe; extract shared delegation into `resolver`; add shim unit tests (arg parsing/gate decisions with a fake resolver URL).
17. **F-17 build docs.** `CONTRIBUTING.md` + `chain-registry/README.md`: Windows = VS Build Tools + `vcvars64` (or `rustup` GNU target note) + LLVM/libclang for `creg-node` only; state plainly that the **CLI does not need libclang**. Consider a `cargo` alias/xtask or `build.rs` hint that prints the remedy when bindgen fails (node crate only).
18. **F-18** remove `chain-registry/dist-bin/` binaries from git (keep the directory + README pointing at Releases); add `dist-bin/*.exe` to `.gitignore` if local staging is still wanted.
19. **F-19 skew UX.** Map 404s on versioned capability routes to "node at <url> does not implement <route> (CLI expects ≥ <build>); upgrade the node or use an older CLI"; `doctor` compares `/v1/health` provenance vs CLI build and prints a skew line. Redeploy the fleet to current source (ops task — the two consensus routes already exist server-side).
20. **F-20 docs/help.** Point `error_help.rs` at a real URL (repo docs index) until `docs.creg.dev` exists; add `CREG_CHAIN_SPEC_URL` (or its post-F-02 default) to QUICKSTART's consumer section; fix `testnet drip` help default; add "(deprecated, disabled — use publish --extra-key-file)" to `multisig` help; sync `install --help` ecosystem list with `common` canonical names + aliases; refresh the stale "No live public default" comment.
21. **F-21 dead code.** Delete `config.rs`, `dashboard_enhanced.rs`; decide `registry_proxy`/`lockfile_attestation` per D-5; explicit `[[bin]]` for `creg-recovery-inspect`.
22. **Coverage floor for zero-test files** (`batch`, `blocks`, `graph`, `install`, `observer`, `testnet`, `wizard`, shims): parse tests for every leaf (fix 1 covers this), pure-function tests for argv building/URL building/canonicalization, and one mock-node integration test per network handler family reusing the `axum` test-server pattern already in `validator_onboarding.rs`. Add the exit-code matrix (fix 4) as a permanent integration test.
23. **Release-assurance addition:** extend `.github/workflows/release-assurance-smoke.yml` (or the release workflow) with a post-build smoke on all three OSes: `--help`, `doctor` (offline-tolerant subset), `chain-spec validate` on the shipped spec, `keygen`+`recovery` roundtrip in a temp HOME, `update --check` golden-payload test. This is the net that catches the next F-02/F-03/F-16 before users do.

### Sequencing note

Phase 1 items 1, 3, 4, 6 are independent and parallelizable; item 2 depends on D-1. Phase 2 item 11's contract test should land **before** the fleet redeploy in item 19 so skew is measured, not assumed. Estimated total: **~2–3 focused weeks** for Phases 1–3 excluding the D-1 full witnessed-freshness build-out (that alone can be a week if it grows beyond reusing `freshness.rs`).

---

## Appendix A — Reproduction (exact commands used)

```powershell
# Build (stock, as README describes — needs MSVC env on Windows)
cmd /c '"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" && cargo build -p chain-registry-cli -p creg-dev'

# Build (release-workflow configuration)
$env:CREG_SPEC_SIGNING_PUBKEY = '3fe87833177b04b0a18600eace041692a35fb2b85f6e14e6734d894a0fd61c01'  # inside vcvars cmd
cargo build -p chain-registry-cli --features common/phase-c-canonical-transactions

# Core-flow repro against the live chain (CREG_NODE_URL=https://api.testnet.cregnet.dev)
creg status  creg-r7-admission-vote-v3@0.0.1-r7.20261126 -e npm     # UNKNOWN, exit 0  (pkg is verified)
$env:CREG_CHAIN_SPEC_URL = 'https://spec.testnet.cregnet.dev/phase-c/r7/chain-spec.json'
creg verify  creg-r7-admission-vote-v3@0.0.1-r7.20261126 -e npm     # stale-tip failure (pinned build)
creg install creg-r7-admission-vote-v3@0.0.1-r7.20261126            # "unreachable (…stale…)"
creg search  creg-r7                                                 # "? [unknown]" x3
creg recovery split --key <64-hex file> --guardians alice,bob,carol  # OK
creg recovery reconstruct share-1.json share-2.json                  # PANIC exit 101
creg-dev osv-snapshot build npm:lodash@4.17.20                       # PANIC exit 101
creg update --check                                                  # "release 0.4.10-testnet has no windows-x86_64 creg archive"
creg setup-shims --shim-dir $env:TEMP\shimtest; & $env:TEMP\shimtest\npm.cmd --version   # exit 2 (also edits user PATH!)
creg testnet start --nodes 2 --data-dir $env:TEMP\cluster --background                   # writes fake PIDs, starts nothing
creg --node-url http://127.0.0.1:1 status express@4.18.0 -e npm      # UNKNOWN, exit 0
cargo test -p chain-registry-cli -p creg-dev                         # 152 + 5 passed, 1 ignored
cargo test -p resolver                                               # 76 passed
cargo clippy -p chain-registry-cli -p creg-dev --all-targets         # clean
cargo build -p chain-registry-node --bin creg-node                   # FAILS here: bindgen/libclang (F-17)
```

Full harness and log: `%TEMP%\creg-audit-smoke.ps1`, `%TEMP%\creg-audit-run\smoke-log.txt` (left in place for re-running).

## Appendix B — What is genuinely good (keep doing this)

- Fail-closed install gate shared by `creg install` and all shims (`resolver::install_gate`), including quarantine handling and the evidence panel on block.
- Secret handling in `secret_input.rs` (file/ref sources, argv refused, exact-integer token parsing) — the staking commands are the exception, not the pattern.
- `doctor` and `validator doctor`/`ai check` produce structured, honest reports with correct exit codes.
- `sbom` stamps its own incompleteness instead of faking a full inventory; `supply-chain check` is real and tested.
- The `multisig` legacy gate refuses unsafe signatures with a precise migration message.
- 233 passing unit tests across cli/dev-cli/resolver and a clean clippy run — the gaps are integration/exit-code/build-configuration, not basic code health.

---

## Addendum — Phase 1 implementation (2026-12-01, same day)

Implemented and verified live on branch `wp-5.2-explorer-split` (uncommitted at time of writing). Decisions taken per §6 recommendations: D-1 option (c) shipped (configurable bound + honest errors; witnessed-head freshness (b) remains future work), D-2 option (a) (embedded public-testnet defaults, env-overridable).

| Item | Change | Verified by |
|---|---|---|
| F-03 | `recovery reconstruct`: `--output` → `--output-path` + `--passphrase-file`/`--passphrase-ref`/`--no-encrypt`; `debug_assert` + parse-every-leaf tests in both CLIs | 158 CLI tests; live split→reconstruct roundtrip byte-identical |
| F-13 | `osv_client::query` offloads blocking HTTP to an OS thread when inside a tokio runtime | new async regression test; live `osv-snapshot build` wrote a real snapshot (4 GHSA entries) |
| F-02 | `chain-spec validate` uses the ECA-08 client variants; resolver build defaults to the R7 pin (explicit-empty opts out); default spec URL = R7 (signature still verified against the pin). **No workspace feature flip needed** — deliberately avoided | stock `cargo build -p chain-registry-cli` (no env/features): `validate` passes on R7 spec; `verify` reaches proof verification |
| F-01 | `--max-tip-age-secs` global flag + `CREG_MAX_TIP_AGE_SECS`; typed `StaleTipError`; install/status explain staleness and name the knob | live: `verify` → ✓ VERIFIED with bound raised; default bound fails with actionable message |
| F-22 (new, found while fixing F-01) | Verified installs 404'd at download: nodes don't serve `/v1/ipfs/{cid}`. Downloader now also races configured IPFS gateways (`/ipfs/{cid}`), hash-verified identically | live end-to-end `creg install` of `npm:creg-r7-admission-vote-v3@…` into a temp project: proof → gate → gateway download → npm → `node_modules` populated |
| F-04 | `resolve_strict_with_options` for `status`; `batch verify`/`verify-deps` aggregate exit codes; `performance`/`chain-record` bail on HTTP errors; `graph` bails when the root fetch fails; `observer status`/`testnet status` exit 1 when their subject is unreachable | live 13-row exit-code matrix, all correct |
| F-06 | Windows `setup-shims` copies the real shim binaries (`.exe`), fails loudly on missing siblings, touches PATH only for the default dir; `remove-shims --shim-dir` + legacy wrapper cleanup + PATH removal | live cycle in a temp dir: passthrough reached real npm (11.19.0), gate blocked an unknown package, user PATH byte-identical before/after |

Gates after Phase 1: `cargo test -p chain-registry-cli -p creg-dev -p resolver -p ml-validator` = 158 + 6 + 78 + 54 (+1 slow) passing, 0 failed; `cargo clippy … --all-targets -- -D warnings` clean; `cargo fmt --check` clean on touched crates (toolchain 1.98.1 = CI pin). Not yet done: F-05/F-07–F-12, F-14–F-21 (Phase 2/3), the D-1(b) witnessed-freshness design, and learning the IPFS gateway from the verified chain spec's `services.ipfs_gateway` (currently the configured `ipfs.url` doubles as gateway base, which matches R7 but should follow the spec).

---

## Addendum — Phase 2 implementation (2026-12-01, same day)

Also implemented and verified live on the same branch (cumulative diff vs `09f2aff`: 35 files, +3,173/−1,002 across `cli`, `dev-cli`, `common`, `resolver`, `ml-validator`; `Cargo.lock` gains only the `cli → alloy` edge).

| Item | Change | Verified by |
|---|---|---|
| F-09 | `common::normalize_ecosystem` + `common::parse_package_input` (canonical/alias/Maven/scoped forms, conflict rejection) applied at resolver + install/info/graph/sbom/verify/diff/audit/search/multisig boundaries; per-PM delegation argv (`pip name==ver`, `gem -v`, maven `dependency:get`) extracted to a pure tested fn; `diff` gained `-e` and accepts bare names | new unit tests in `common` + `install`; live `-e pip` canonicalization, bogus-ecosystem early rejection, bare-form `diff` end-to-end |
| F-16 | Updater picks the newest release **with** a platform archive (skips desktop-only v0.4.10 → v0.4.9), node release probe deleted, dev-build banner | unit tests over recorded payload shapes; live `update --check` selects v0.4.9; explicit desktop-only tag errors naming it |
| F-12 | `search` renders the node's real `SearchMatch` shape; 404-fallback uses public `/v1/public/packages` with colon canonicals; `audit --fix` alternative lookup uses the same public list (pure picker, tested) | live `search creg-r7` renders canonicals+status (was `? [unknown]` ×3) |
| F-08 | Staking unified on exact `u128` wei + shared resolvers; defaults are the R7 contracts behind a golden test against the signed spec; `--role` is a `ValueEnum`; no-key is an error unless `--print-commands`; transactions sent in-process via alloy (no `cast`, no key on argv) in both `creg stake` and `testnet stake-*` | golden spec test; parse/min/missing-key unit tests; live `--print-commands` shows R7 addresses. **Actual on-chain sends not exercised** (no funded throwaway key used) |
| F-10 | One resolution path (`config_file::effective_node_url`/`effective_ipfs_url`) in every consumer handler; `performance`/`chain-record` 28180 defaults gone; fresh-install defaults are the public R7 endpoints (config/env/flag still override); resolver's shim default likewise | tests; live `performance` with env cleared resolves via config (previously dead 28180) |
| F-11 | keygen family: `--passphrase-file`/`--passphrase-ref`/`--no-encrypt`, mnemonic `--mnemonic-file`/`--mnemonic-ref` (restore), rotate included; recovery split decrypt likewise; `batch install --yes` + non-TTY refusal naming the flag | 8-row live non-TTY matrix (generate/encrypt/hybrid/mnemonic/restore/rotate/split) all exit 0; unflagged non-TTY still errors with the remedy named |
| F-14 | `wasm-validate` fails closed without a validator module (`--allow-unconfigured` reports `success:false`, never a pass); install blocks on unparsable org policy; graph risk relabelled `heuristic-risk` | live wasm runs (error / unconfigured-false / ml-verify unaffected) |
| chain-spec diff | Implemented: resolver caches every verified spec; `diff` compares prior cache vs live signed spec field-by-field (contracts/flags/params/upgrades/validator ids), exit 1 on differences, baseline on first run | unit test for the pure differ; live baseline → clean → tampered-cache (exit 1, exact field line) → clean cycle |
| F-07 | `testnet start` spawns real `creg-node` processes (generated validator identities + full env contract from `crates/node/src/config.rs`, CREG_* inheritance stripped, per-node logs), health-waits, records real PIDs+exe; `stop` signals only identity-reverified PIDs; `reset` actually deletes (cluster-shape + stopped + `--yes` guards); port preflight + post-health liveness recheck after a live collision exposed the race | full lifecycle vs a fake node binary: start/health/double-start refusal/collision refusal/stop (forced, verified)/reset guards. **Real `creg-node` boot unverified on this host** — it still cannot link here (F-17, missing libclang); the env contract is source-derived and the health/exit/log surfacing will point at `node.log` on first real run |

Gates after Phase 2: `cargo test -p chain-registry-cli -p creg-dev -p resolver -p common -p ml-validator` = 172 + 6 + 78 + 132+10+2+3 + 54+1 passing, 0 failed; clippy `-D warnings` clean; rustfmt clean. Still open (Phase 3 / decisions): F-15 shim PM discovery, F-17 build-prereq documentation, F-18 stale `dist-bin` binaries, F-19 fleet redeploy + skew UX, F-20 docs/help drift (incl. dead `docs.creg.dev` in every error footer), F-21 dead-code deletion, D-1(b) witnessed freshness, spec-derived IPFS gateway, and a real-node `testnet start` smoke on a host that can build `creg-node`.

---

## Addendum — Phase 3 implementation (2026-12-01, same day)

| Item | Change | Verified by |
|---|---|---|
| F-15 | Shared `resolver::install_gate::{pick_real_pm, find_real_package_manager, run_real_package_manager}`: first PATH entry that is not this executable (canonical comparison), replacing all five shims' skip-first-hit logic | unit tests over both PATH orderings + dotted self paths; live shim passthrough (`npm --version` → real npm) after reinstall |
| Spec IPFS gateway | `resolver::light_client::spec_ipfs_gateway()` reads `services.ipfs_gateway` from the verified spec; install races it ahead of the configured IPFS URL | two fresh end-to-end verified installs (different packages) after the change |
| F-19 (CLI side) | `chain-spec publisher-sunset-readiness` / `schedule-hybrid-activation` map route 404s to "node does not implement … older build than this CLI" | live against the current fleet (still 404s — fleet redeploy remains an ops task) |
| F-20 | Error footer now points at the repo docs index (`docs.creg.dev` is NXDOMAIN; stray `node.creg.dev` hint also replaced with the real API host); `testnet drip` help matches the real default (8082); `multisig` help discloses the legacy disable; QUICKSTART documents spec defaults + the freshness knob | live error output shows the GitHub docs URL |
| F-21 | Deleted never-compiled `crates/cli/src/config.rs` (199 lines, incl. 2 tests that never ran) and `dashboard_enhanced.rs` (704 lines) | full build/test/clippy green after deletion. `registry_proxy.rs` / `lockfile_attestation.rs` kept (tested, plausibly in-flight) — they still need a product decision: wire or delete |
| F-18 | No repo action needed: `dist-bin/*.exe` are **untracked local artifacts** (`chain-registry/.gitignore:284` covers `**/dist-bin/`). The stale copies on this machine were left in place (user property); do not distribute them | `git check-ignore` + `git ls-files` |
| F-17 | Windows prerequisites documented in `CONTRIBUTING.md` + `chain-registry/README.md` (MSVC `vcvars64` for everything, LLVM/libclang only for `creg-node`); also fixed CONTRIBUTING's nonexistent `cargo build -p cli` | docs diff |

Gates after Phase 3: 172 CLI + 6 dev-cli + 79 resolver + 132+10+2+3 common + 54+1 ml-validator tests passing, clippy `-D warnings` and rustfmt clean. Remaining, by nature: D-1(b) witnessed-head freshness (protocol design, not a CLI patch), a real-`creg-node` cluster smoke (needs libclang or a Linux host), live staking broadcast (needs a funded throwaway key + maintainer consent), the fleet redeploy that makes the two consensus routes exist, and the `registry_proxy` product decision.



