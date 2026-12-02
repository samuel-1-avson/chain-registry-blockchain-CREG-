# Benchmarks

`creg-bench` is the measurement harness for this repository. It exists because a
single hard-coded "6,223 TPS" line in a stress test is not a benchmark: it has no
baseline, no variance, no host fingerprint and no way to tell a regression from
noise.

## What it measures

| Suite | Covers |
| --- | --- |
| `system` | Disk write (with fsync) / read throughput, available parallelism |
| `crypto` | SHA-256 (1 KiB, 1 MiB, bulk), Ed25519 keygen/sign/verify (+ reject path), hybrid Ed25519+ML-DSA-44 keygen/sign/verify, AES-256-GCM seal/open (1 KiB, 1 MiB), X25519 and secp256k1 ECDH, PBKDF2-HMAC-SHA256 |
| `key_strength` | OS RNG entropy (Shannon, SP 800-90B MCV min-entropy, chi-square), KDF work factor, modelled offline-cracking times, reference security parameters |
| `threshold` | Shamir 3-of-5 split/reconstruct, 3-of-5 package encrypt, share unwrap, package decrypt |
| `chain` | Transaction hash/encode/decode, block hash/encode/decode at 1,000 txs, Merkle root at 1,000 leaves, 10k-leaf tree build, inclusion proof generate/verify, 10k header chain link |
| `consensus` | Full PBFT round (PRE-PREPARE → PREPARE → COMMIT) under **Ed25519** at 4/7/10 validators (plus 50/100 in `full`), the same round under **hybrid Ed25519+ML-DSA-44** at 4/7 (plus 50/100 in `full`), phase-signature verification for both schemes, and 100-validator set hashing |
| `import` | *(needs `--features import-suite`)* 1,000-tx block validation, and insert into a live `ChainStore` at 1,000 and 100 transactions to separate per-transaction cost from per-block cost |
| `pipeline` | End-to-end: assemble a 1,000-tx block, Merkle root, block hash, full 4-validator PBFT round — with derived `tx/s` |
| `network` | Loopback TCP round-trip, connect, 64 KiB bulk transfer, RTT under 1/8 concurrent clients (1/2/4/8/16 in `full`), optional HTTP latency against a running node. Concurrent rows report a per-request latency distribution; their CV is real tail jitter, not measurement noise, so `compare` will call them `unstable` — read the median and p95, not the delta |

Every suite also records **correctness checks** (tampered ciphertext rejected,
forged signature rejected, proofs verify, threshold round-trip matches, ...).
A fast implementation that accepts a forgery is not a good result.

## Running

```bash
# From chain-registry/
cargo run --release -p creg-bench -- run --profile quick
cargo run --release -p creg-bench -- run --profile full --node-url http://127.0.0.1:8080
cargo run --release -p creg-bench -- run --suite crypto --suite key_strength
cargo run --release -p creg-bench -- list
```

Results land in `benchmarks/results/<timestamp>-<profile>.json` plus a
`latest.json` pointer, and the markdown report is printed to stdout (or written
with `--markdown`).

Release builds ship `creg-bench` beside `creg`, so `creg bench <args>` forwards
to it verbatim (`creg bench list` == `creg-bench list`). The two binaries must
live in the same directory; the forwarder refuses to guess. The block-import
suite is **not** in shipped builds — it needs `--features import-suite`, which
links the node crate and builds RocksDB from source. Everything else runs
anywhere.

### Multi-process soak (`creg-soak`)

`creg-bench` measures code paths inside one process. `creg-soak` is the other
half: it drives sustained HTTP at real node processes and asks whether the
cluster stays alive and converged.

```bash
# One read-only snapshot per node.
creg-soak probe --node http://127.0.0.1:18080 --node http://127.0.0.1:18081

# Sustained load, then convergence checks.
creg-soak run --node http://127.0.0.1:18080 --node http://127.0.0.1:18081 \
              --duration-secs 120 --rate 50 --out benchmarks/results/soak.json
```

It reports achieved rate, error rate, p50/p95/p99 latency, per-node tip advance
and tip spread, and fails checks when a node stops answering, stops advancing,
diverges beyond `--height-tolerance`, or exceeds `--max-error-rate`.

Its load is read-only (`GET /v1/chain/stats`) in this version, so it proves API
health, latency under concurrency and convergence — not consensus throughput.
`all_nodes_advanced` will therefore fail on an idle network that does not
produce empty blocks.

### Publish load (`creg-soak publish`)

```bash
creg-soak publish --node http://127.0.0.1:8080 \
  --chain-id creg-phase-c-testnet-2026-09-26-r7 \
  --staking-contract 0x61c00EBe7C46f0bcE63942F7E15Bcc434DFC9B7C \
  --publisher-seed $(openssl rand -hex 32) \
  --duration-secs 60 --rate 10
```

Each request carries a real Ed25519 signature over `publish_signature_message_v2`
and an EVM `personal_sign` proof, exactly what the node verifies before it looks
at stake. Accepted/rejected counts, admission latency percentiles and the node's
own rejection text are recorded, so a run that cannot publish says why.

Rejections are diagnosable by design:

| Node answer | Meaning |
| --- | --- |
| `400 ... staking contract does not match this node` | proofs verified, wrong network binding |
| `403 ... has no on-chain stake` | proofs verified, staking lookup rejected the key |
| `400 Invalid publisher signature` | the signed payload itself is wrong |

Accepted publishes need a **staked publisher key** on the target network. The
anvil lab mints one; no harness can fake that, and this one does not try.

### Replaying a captured block

Generated transactions are the default, so import numbers are a floor. To price
real traffic, capture a block from a node and replay it:

```bash
curl -s http://127.0.0.1:8080/block/12345 > block.json
creg-bench run --suite import --block-file block.json
```

The loader refuses a block whose header merkle root does not match its
transactions, so a replay cannot silently measure the wrong payload. The header
is rewritten onto the local chain tip, because a fresh bench store has no parent
for a captured block; the original height and hash are recorded in the metric
annotation, and the transactions themselves are untouched. Two metrics appear:
`block_validate_replayed` and `block_store_replayed`.

`--dump-block <path>` writes the authorized 1,000-transaction block the suite
built, which doubles as a schema reference and a self-test:

```bash
creg-bench run --suite import --dump-block /tmp/block.json
creg-bench run --suite import --block-file /tmp/block.json
```

A captured block containing authorizations is inserted exactly once, because
publisher nonces are one-time; that row is recorded as a single observation
rather than a sample, and says so in its annotation.

**Always use `--release`.** The harness refuses to record numbers from a debug
build unless you pass `--allow-debug`, which is only useful for checking that a
suite runs.

Every run begins with a **stabilization phase**: all cores are held busy for 5 s
(`quick`) or 15 s (`full`) before the first measurement. A laptop starting from
an idle power state runs every CPU-bound primitive 20–35% slower, which is enough
to make two identical runs look like a code change. `--no-stabilize` disables it;
numbers recorded that way are not comparable.

Profiles:

| Profile | Sample counts | PBKDF2 rounds | Use |
| --- | --- | --- | --- |
| `quick` | lower | 100,000 | Every commit / local loop |
| `full` | higher | 600,000 (OWASP floor) | Before a release, on a quiet machine |

## Watching a run

```bash
cargo run --release -p creg-bench -- tui --profile quick
cargo run --release -p creg-bench -- tui --profile full --label pre-release
cargo run --release -p creg-bench -- tui --suite crypto --snapshot frame.txt
```

`tui` runs the same suites behind a live dashboard: a per-suite list with wall
times, the progress gauge, every metric as it lands (value, coefficient of
variation, ops/s), and the correctness checks plus progress notes. `q` quits,
`space` pauses auto-scroll, `↑↓` scrolls. Quitting before the run finishes
abandons it and records nothing — the JSON is written at the end, so a partial
run has no result to write.

The dashboard is a **viewer, not a second code path**. It receives events the
harness emits *after* each metric or check is recorded, and the CLI and the
dashboard both call the same `perform_run`, so a watched run writes exactly the
same JSON as `creg-bench run`. The UI thread redraws at 10 Hz and sends never
block the measurement thread.

`--snapshot` renders the final frame as plain text through a test backend: no
TTY, no ANSI. That is how the layout is verified in CI and how frames are
captured for docs.

### Replaying a recorded run

`tui --replay <run.json>` opens a recorded run instead of measuring one, and
`--baseline <base.json>` adds the comparison pane:

```bash
creg-bench tui --replay benchmarks/results/latest.json \
               --baseline benchmarks/baselines/reference-quick.json \
               --threshold-pct 20
```

The compare pane lists baseline, current, change and verdict per metric, coloured
by verdict (green improved, red regressed, yellow unstable, cyan new, magenta
removed). `unstable` rows are the honest ones: the change is inside the two runs'
own noise, so it is shown and not judged.

Keys: `↑↓` move the metric cursor, `enter` opens the detail overlay (mean,
median, p95, min/max, stddev, sample count and the suite's annotations), `tab`
cycles checks → compare → trend, `k`/`j` scroll the bottom pane, `space` pauses
auto-follow, `q` quits.

The **trend** pane plots the selected metric across recent runs of the same
profile found next to the replayed file, with min/max/latest and the run range.

`--snapshot` renders one frame as text through a test backend (no TTY, no ANSI),
and `--view <checks|compare|trend|detail>` plus `--metric <suite.name>` choose
what to render. CI uses exactly that to assert the layout still draws, which is
how the frames in this document are produced.

The replay view reads the same JSON `report::compare` reads, so the numbers in
the pane and in `creg-bench compare` cannot drift apart.

## Comparing against a baseline

```bash
cargo run --release -p creg-bench -- compare \
  --baseline benchmarks/baselines/reference-quick.json \
  --current  benchmarks/results/latest.json \
  --threshold-pct 10 \
  --fail-on-regression
```

Verdicts are computed per metric with a percentage threshold, and the direction
is taken from the unit: for `ns/op` lower is better, for `MiB/s` higher is
better. `--fail-on-regression` makes CI fail when any metric regresses beyond the
threshold (exit code 1).

Two rules keep the gate from crying wolf:

- A metric whose own run-to-run noise (the larger CV of the two runs) exceeds
  the threshold is reported as **unstable**, not improved or regressed. The
  harness will not call a change it cannot distinguish from variance.
- Single-sample scalars — entropy over one buffer, core count, the `tx/s` value
  derived from a block time — are never gated. They have no noise estimate, so
  a CV of zero would make every delta look like signal.

Only `REGRESSED` rows fail the gate; `unstable` rows are visible but do not.

Set the threshold above the run-to-run noise of the metric you care about — the
`CV` column in the report tells you what that noise is. A 10% gate on a metric
whose CV is 25% will flap.

## Recording a baseline

```bash
# On a quiet machine, with nothing else running:
cargo run --release -p creg-bench -- run --profile quick \
  --out benchmarks/baselines/reference-quick.json \
  --markdown benchmarks/baselines/reference-quick.md
```

Commit the baseline JSON. It carries the host fingerprint (CPU model, core
count, RAM, rustc version, build profile) and the git commit, so a comparison
across different machines is visibly non-comparable rather than silently wrong.

**Record the second run, not the first.** The first run after a build pays
cold-cache and thermal warm-up costs — in the reference run for this repo the
first pass reported 360 MiB/s disk writes and the immediately following pass
reported 1,069 MiB/s on the same machine. Run once, discard it, then record.

Baselines are machine-specific. A baseline from a laptop must not be the gate for
a CI runner. Either pin jobs to one machine class, or record one baseline per
class (`reference-quick-<class>.json`).

## The JSON format

`schema/run-v1.schema.json` is the authoritative shape, and
`tools/validate_runs.py` validates recorded runs against it (CI runs it on
every recorded run and on the committed baseline, so a baseline carrying a
field the schema forbids cannot land). Summary:

- `schema_version` — bumped when the shape breaks; `report::compare` is the
  reason it exists.
- `run` — id, profile, timings, argv, host fingerprint, git state.
- `metrics` — `{suite, name, unit, value, ops_per_sec?, stats{n, mean, median,
  p95, min, max, stddev, cv_pct}, meta}`. `value` and every statistic share
  `unit`.
- `checks` — `{suite, name, passed, detail}`.
- `key_strength` — reference security parameters with sources.
- `models` — numbers derived from measurements (cracking times), each with the
  assumption it rests on.

Metrics are keyed by `suite.name`. Renaming a metric makes it show up as
`new`/`removed` in `compare` instead of a false delta, so rename deliberately.

## What this harness does not do

Being explicit about the boundary matters more than the numbers:

- **No end-to-end multi-process cluster benchmarking** (yet). PBFT rounds run
  in-process on one host, so `consensus` numbers are protocol cost, not network
  wall-clock. Cluster-level rehearsal timings belong in the integration tests
  under `crates/node/tests/`.
- **No sustained-load soak**. These are short, high-resolution measurements of
  primitives and protocol steps. For admission-pool behaviour under thousands of
  concurrent transactions see `crates/node/tests/high_throughput_stress_test.rs`.
- **No side-channel analysis.** The `*_verify_reject` metric and the
  valid-vs-invalid comparison catch gross asymmetry, not a real timing attack.
- **No load on shared CI runners.** Numbers from a shared VM are indicative only;
  use dedicated hardware for anything you intend to gate on.

## Suites requiring extra toolchains

`import` (1,000-tx block validation and storage against a live `ChainStore`) is
behind the `import-suite` cargo feature and is **not** part of the default
build:

```bash
cargo build --release -p creg-bench --features import-suite
```

It links the node crate, which builds RocksDB from source: on Windows that
means a C++ toolchain plus LLVM (`LIBCLANG_PATH`) for bindgen, and a release
RocksDB compile (6m 28s with 8 jobs on a 16-thread laptop, cached afterwards).
Without the feature the suite is not listed and `--suite import` explains why.

bindgen only loads `libclang.dll`, so a full LLVM install is not needed: the
PyPI `libclang` wheel for `win_amd64` bundles it. Download that wheel, extract
`clang/native/libclang.dll` (~84 MB) anywhere, and point `LIBCLANG_PATH` at the
directory — no installer, no elevation, ~26 MB of download.

## Findings recorded by this harness

Numbers from one laptop (Ryzen 7 8845HS, release), reproducible with
`creg-bench run --profile full --suite consensus`:

- **Hybrid PQ activation costs ~16–19× per PBFT round.** 4 validators: 394 µs
  (Ed25519) → 7.4 ms (Ed25519+ML-DSA-44). 50 validators: 5.9 ms → 84 ms.
  100 validators: 10.8–20.2 ms → 172–338 ms. Per-validator cost goes from
  ~0.1 ms to ~1.7–3.4 ms; ML-DSA-44 signing dominates. The **ratio** is stable
  across runs (16.0× and 16.7× at 100 validators); the absolute figure doubles
  with machine state, so quote the ratio and a range, not a single number.
- **What that means against a block budget**: at 100 validators a hybrid round
  is 9–17% of a 2 s block, 17–34% of a 1 s block, 4–9% of a 4 s block. At 4
  validators it is 0.4% of a 2 s block. That is the trade the activation height
  buys.
- **Block decode is 7–10× slower than encode** (1.8–2.2 ms vs 170–290 µs for
  1,000 transactions, JSON) **but it is not the import bottleneck.** Decode is
  ~2 µs/tx; verifying one publisher signature is 36 µs — 18× more. A 1,000-tx
  publish block costs ~2 ms to decode and ~36 ms to verify, so decode is ~5% of
  import. About half of decode is JSON parsing itself (parse-into-`Value` floor:
  0.89–1.17 ms). Parsing from `&str` instead of `&[u8]` is 10–22% faster.
- **Boxing `Transaction` elements makes array decode ~1.7× faster, but it is not
  worth the type change.** Repeated measurement (n=10, CV 6.7% plain / 9.9%
  boxed) gives **3.30 ms for `Vec<Transaction>` vs 1.99 ms for
  `Vec<Box<Transaction>>`** — a 40% saving, consistent with reallocations having
  to memcpy 2,920-byte enum values. At 1,000 transactions that is ~1.3 ms, or 2%
  of an authorized block's 51 ms validation, and it would touch every consumer of
  `Block`. The probe stays in the suite; the change does not.
- **`Transaction` is 2,920 bytes** as measured by
  `transaction_enum_size_bytes` — the record-bearing variants are inlined, so a
  1,000-tx block's transaction vector alone is ~2.9 MB. This is a memory
  finding, not a throughput one: boxing `Publish`/`PublishAuthorizedV1`
  payloads would shrink it without changing the JSON wire format, and the
  benchmark now records the size so such a change can be verified.
- **Import is bounded by the store, not by consensus or decode.** Against a live
  `ChainStore`, a 1,000-tx block costs **7 ms to validate** and **~37 ms to
  insert** after the lazy-identity fix below (it was ~44 ms) — against a 0.4 ms
  PBFT round and 2 ms of decode. The insert is data-bound, not barrier-bound:
  a 100-tx block costs ~8 ms, so the marginal cost is **~35 µs per transaction**
  while the fixed per-block cost (including the `sync=true` WAL write) is only
  ~1.6 ms. At 1,000 tx per block the store admits ~27 blocks/s, roughly **14×
  slower than the rest of the block pipeline combined** (assembly + Merkle +
  hash + round is 2.7 ms).
- **Where the ~35 µs per transaction goes** (measured by the `chain` suite, not
  assumed): validation 7.6 µs, `transaction_hash` over the whole record 3.2 µs,
  a second record `to_vec` 2.1 µs, a record clone 0.4 µs — **~13 µs owned by
  code worth optimising**. The rest is inside RocksDB's per-key write path, and
  the 100-tx probe shows what that is *not*: with one `WriteBatch` and
  `sync=true`, the fixed per-block cost is **0.6–1.8 ms — 1–3% of a 1,000-tx
  insert** — while the marginal cost is **50–60 µs/tx**. Splitting the batch would
  add commits; dropping `sync` would buy ~1–2 ms and lose per-block durability.
  The next lever is **fewer keys and fewer read-modify-writes per transaction**,
  not batch shape or sync policy.
- **A lazy identity check removed ~15% of insert time.** `insert_block` built a
  `serde_json` DOM of the whole block on every insert to compare block identity,
  even when no block existed at that height. Making both comparisons lazy moved
  the median from 44.5 ms to 37.1 ms for a 1,000-tx block, with all 24
  `chain_store` tests passing.
- **Authorized publishes cost ~43× more to validate than legacy ones.** A
  1,000-tx block of `PublishAuthorizedV1` transactions validated in **~369 ms**
  (two runs: 357 and 381) against **9 ms** for the legacy `Publish` path —
  ~369 µs per transaction, dominated by Ed25519 verification plus EVM
  personal-sign recovery, both of which the legacy variant skips entirely. Add
  the ~53 ms insert and an authorized 1,000-tx block lands near 0.42 s — a node
  validates its way to **~2.4 blocks/s (~2.4k tx/s)**, not the ~27 blocks/s the
  legacy path suggests. This is a floor: the benchmark uses a one-key keyset,
  and a real 2-of-3 publisher verifies more signatures.
- **The signature work is 99% of it, and both obvious levers pay.** Over the
  same 1,000 authorized transactions, keyset verification plus EVM recovery took
  **354.9 ms** serially while record binding and the state checks cost **4.0 ms**.
  Measured candidates: `k256` recovers an EVM signer in **258 µs**,
  `libsecp256k1` in **74 µs** (3.5× faster); the same verification across 16
  threads takes **42.8 ms** (8.3×, 52% of linear scaling).
- **The native recovery swap has landed and was measured.** Replacing `k256`
  with `rust-secp256k1` inside `recover_evm_personal_signer` moved authorized
  validation from **369 ms to 171 ms (2.15×)**, better than the 1.8× projected,
  with the store unchanged (~53 ms). Address equivalence is enforced by the
  existing admission tests: they sign with `k256` and validate through the new
  `secp256k1` recovery, so a divergence would fail them.

  | Change | validation | + store | blocks/s | speedup |
  | --- | ---: | ---: | ---: | ---: |
  | before (`k256`, serial) | 369 ms | 422 ms | 2.4 | — |
  | native `secp256k1` | 171 ms | 224 ms | 4.5 | 2.15× |
  | + parallel verify (landed) | **51.5 ms** | 107 ms | **9.3** | **7.2×** |

  Parallel verification landed on top of the native recovery: signature checks
  run in a scoped-thread pre-pass and their results are consumed in transaction
  order, so the first error and its message stay serial. Measured twice:
  **53.7 / 49.3 ms** validation, from 171 ms — **3.3×** for that step alone and
  **7.2×** against the original k256 path, better than the 5.9× projected.
  The store (~55 ms) is now the ceiling, and it is per-transaction key work, not
  the barrier: the fsync and batch commit are only 1–3% of it.
- **The finalized-work hash skip pays ~2 ms, verified with a same-binary A/B.**
  Four interleaved pairs with a runtime switch (new, old, old, new ...): store
  medians **31.5 ms new vs 34.0 ms old**, and all four paired differences
  negative (-1.5 to -2.0 ms, one pair -11.3 ms when the machine hiccuped in that
  same run). Alternating the arms cancels drift, so this is a real ~5% store
  improvement - smaller than the 3.2 ms the hash alone predicted, because the
  deletes themselves were nearly free.
- **A 1,000-transaction insert allocates ~28 MB — ~84 allocations per transaction.**
  Measured with a counting global allocator reset immediately before a single
  `insert_block`: **28,258 B/tx and 84.4 allocations/tx**, with a process peak of
  **86.6 MiB**. The counters see Rust allocations only; RocksDB's C++ side is not
  instrumented, which is why the RSS probe is recorded beside them. This is the
  class of cost the harness could not see before.
- **Phase-signature verification** is 37 µs Ed25519 vs 216 µs hybrid (5.8×), so
  the round cost is signing-bound, not verification-bound.

- **Publishing a package costs signing and payload hashing, not record encoding.**
  A record with a 100-entry manifest is **5,925 bytes** and encodes in **6.6 µs**;
  the 669-byte signing message builds in **1.7 µs** and Ed25519 signing costs
  **26 µs**, so the publisher-side path prepares **~28,800 publishes/s** excluding
  payload hashing. Payload hashing is linear and dominates for large packages:
  **0.9 µs for 1 KiB, 580 µs for 1 MiB, 5.9 ms for 10 MiB**. Decoding a
  100-entry record costs **34 µs**, five times its encode, so nodes pay more to
  read records than publishers pay to write them. The `package` suite records
  size and time together for 1/10/100 manifest entries.

## Why a bespoke harness

Criterion is the better tool for a statistical microbenchmark of one function,
and its HTML reports are nicer than this. It is a poor fit for what is needed
here: it adds a large dependency graph to a workspace that already fights disk
usage, it has no notion of a *run* with host and git provenance, and it has no
baseline-vs-current gate you can fail a release on.

`hyperfine` measures whole commands, which is right for CLI start-up latency —
something this harness deliberately does not measure — but it cannot separate
signing from verification inside a PBFT round.

Prometheus + Grafana (the node's `/metrics` endpoint and
`observability/latency-slo.json`) is the right tool for a *live* cluster: SLOs,
error rates, queue depth over time. `creg-bench` is the right tool for a
*repeatable* measurement of the same code on the same machine.

Use each for what it is good at. This harness covers the gap between them.

## Reading a result

- **CV** is the run-to-run noise of that metric. A 10% regression gate on a
  metric with 20% CV will flap; either raise the threshold or raise the sample
  count (`--profile full`).
- **p95 vs mean** tells you whether a number is stable or dragged by outliers.
  A metric where p95 is 3x the mean is not a metric you should gate on.
- **`ns/op` is per operation**, so the numbers are comparable across iterations
  within a profile only. Never compare a `quick` baseline to a `full` run: the
  KDF round count differs, and those metrics are named accordingly
  (`pbkdf2_sha256_100k` vs `pbkdf2_sha256_600k`).

### Between-run drift

Two back-to-back runs of the same binary on this laptop shifted **every**
CPU-bound metric in the same direction by 20–35% — SHA-256, X25519, secp256k1,
PBKDF2, Shamir — while each run's internal CV stayed under 10%. That is CPU
clock/power-state drift, not measurement noise and not a code change, and adding
samples does not remove it.

The shift is not capped at 35%. Repeating `--profile full --suite consensus`
three times put the 100-validator round in two clearly separate states:

| Run | n100 Ed25519 | n100 hybrid |
| --- | ---: | ---: |
| earlier session | 10.77 ms | 172.25 ms |
| rep 1, same session | 20.19 ms | 370.37 ms |
| rep 2, same session | 20.59 ms | 372.12 ms |

Within a session the repeats agree to 0.5–2%; across sessions the same binary
measured **1.9–2.2× slower** on work that is dominated by ML-DSA-44 signing. The
machine behaves as if it has two clock states (boosted and throttled), and the
harness cannot tell which one you are in.

What follows from that:

- On laptop hardware, gate at 20–30%, not 10%.
- A **committed `full` baseline is not usable on this machine**: it would be
  either 2× optimistic or 2× pessimistic depending on the day. Record one only
  on hardware with a pinned clock (CI runner, fixed power plan), which is why
  only `reference-quick.json` is committed here and only as a shape reference.
- Cross-session deltas larger than ~1.5× on signing-heavy work should be treated
  as machine state until a same-session repeat shows otherwise.
- A delta is only evidence when the same run's CV is clearly below it **and**
  the movement is not shared by every unrelated primitive.

## Layout

```
benchmarks/
  README.md                     this file
  schema/run-v1.schema.json     JSON schema for a recorded run
  baselines/                    committed reference runs
  results/                      local runs (git-ignored)
```
