# Implementation plan — parallel workstreams

Goal: raise the harness from 7/10 to 8.5/10 **and** act on the bottlenecks it
already found, without two tracks editing the same files.

## Operating rules

1. **Measure before you change.** Any performance claim needs a before/after pair
   on an idle machine, median of 3 runs, `--threshold-pct 25`, JSON kept.
2. **One writer per file area.** Ownership map below is not advisory; it is how
   parallel branches avoid conflicts.
3. **Never touch the user's dirty files.** Commit with explicit pathspecs.
4. **CI is unavailable** (account billing lock). Verification is local; the CI
   workflow stays in the repo, untested, until billing is fixed.
5. Definition of done per task: tests green, `clippy -D warnings` clean, a real
   measured result or an explicit "no change measured" note.

## Ownership map

| Area | Files | Track |
| --- | --- | --- |
| Verdict/reporting | `crates/bench/src/report.rs`, `crates/bench/src/main.rs` | A |
| Measurement core | `crates/bench/src/lib.rs`, `stats.rs`, `suites/*` | B |
| Node signature path | `crates/node/src/package_admission.rs`, `namespace_consensus.rs` | C |
| Soak | `crates/soak/src/*` | D |
| CI/docs/baselines | `.github/workflows/*`, `benchmarks/*` | E |

## Track A — Harness integrity (starts now)

| Task | Deliverable | Acceptance | Effort |
| --- | --- | --- | --- |
| A1 | Unit tests for `report::compare` | Verdicts asserted for up/down, threshold edges, noise > threshold, new metric; a flipped sign must fail a test | 0.5 d |
| A2 | Schema validation test | A real run validates against `schema/run-v1.schema.json`; a malformed run is rejected | 0.5 d |
| A3 | Deterministic workload seeds | Same seed produces the same block hash across runs | 0.5 d |
| A4 | Baseline metadata + staleness warning | Baseline records commit/CPU; `compare` warns when the baseline is older than N commits | 0.5 d |

## Track B — Measurement coverage

| Task | Deliverable | Acceptance | Effort |
| --- | --- | --- | --- |
| B1 ✅ | Allocator + RSS metrics | `alloc_bytes_per_tx`, `alloc_count_per_tx`, `rss_peak_mib` in JSON — **28,258 B/tx, 84.4 allocs/tx, 86.6 MiB peak** | done |
| B2 ✅ | Store batching matrix | Answered without code: fixed cost 0.6–1.8 ms (1–3%), marginal 50–60 µs/tx — **batch/sync is not the lever** | done |
| B3 ✅ | Decode growth verification | Boxed vec 1.99 ms vs plain 3.30 ms — growth memcpy is real but only ~1.3 ms; **no type change** | done |

**B2's successor:** the store is 55 ms of per-transaction key work. The next
experiment is counting keys and read-modify-writes per transaction (publisher
index, stats, nonces), then removing a redundant one. That is a store-code
change, not a harness change, and needs its own before/after.

## Track C — System crypto path (the real bottleneck)

| Task | Deliverable | Acceptance | Effort |
| --- | --- | --- | --- |
| C1 | `k256` → `rust-secp256k1` recovery | Same address for a known signature; import suite shows the recovery cost drop | 0.5 d |
| C2 | Parallel signature verification | Pre-pass verifies signatures across threads; sequential state walk preserved; error attributed to the same index; all node tests green — **landed, 171 → 51.5 ms** | done |
| C2-test | Parallel error attribution | Import suite corrupts index 50 (Ed25519 keyset) and index 500 (EVM) and asserts the walk reports index 50 with a signature fault, not the index-500 EVM fault — **passing** | done |
| C3 | Re-measure end to end | Before/after table in README; `block_validate_1000_tx_authorized` target < 100 ms | 0.5 d |

C2 is the biggest single win measured so far (4.1× end-to-end projected). It is
also the only task that changes consensus-path code, so it lands alone.

## Track D — Soak

| Task | Deliverable | Acceptance | Effort |
| --- | --- | --- | --- |
| D1 ✅ | Publish-mode preflight | One signed request before load: unstaked key exits 1 naming the address and contract; accepted key runs with nonce 0 consumed. Verified against 403-stake and 200 stubs | done |
| D2 | Disposable lab launcher | `creg-soak lab --nodes 3` spawns `creg-node` processes, waits ready, runs load, tears down, keeps logs | 2 d |

D2 is blocked on nothing except disk space (currently ~48 GB free). It unblocks
honest consensus-throughput numbers.

## Track E — Operations (blocked on billing)

| Task | Deliverable | Acceptance | Effort |
| --- | --- | --- | --- |
| E1 | CI gate on a self-hosted runner | Workflow runs green; gate fails a seeded regression | 1 d |
| E2 | Baseline refresh policy | Documented cadence + a warning when stale | 0.5 d |

## Dependency graph

```
A1 ─┬─ A2
    ├─ A3
    └─ A4
B1 ─┬─ B2
    └─ B3
C1 ─── C2 ─── C3      (C2 gates C3; C1 independent)
D1 ─── D2
E1 ─── E2             (blocked: billing)
```

Parallel-safe from day one: **A1, B1, C1, D1** — four different file areas.

## Merge strategy

- One branch per track off `fix/console-cli-path-order`:
  `feat/bench-integrity`, `feat/bench-memory`, `feat/crypto-fastpath`,
  `feat/soak-lab`.
- Rebase each onto the base branch before review; no cross-track commits.
- The user merges personally; no track merges another's work.

## Milestones

| Milestone | Contents | Exit criterion |
| --- | --- | --- |
| M1 (week 1) | A1, C1, D1 | Verdict logic tested; native recovery swapped; publish preflight clear |
| M2 (week 2) | A2–A4, B1, C2 | Schema tested; memory visible; parallel verify landed |
| M3 (week 3) | B2, B3, C3, D2 | Store matrix measured; decode question answered; end-to-end re-measured |
| M4 | E1, E2 | Gate runs in CI; baseline policy documented |

## Target numbers after the plan

| Metric | Today | After C1+C2 |
| --- | ---: | ---: |
| `block_validate_1000_tx_authorized` | ~359 ms | < 100 ms |
| Blocks/s (1,000-tx authorized) | ~2.4 | store-bound, ~10–14 |
| Next bottleneck | signatures | RocksDB write path (B2) |

## What this plan deliberately does not do

- No new synthetic suites for their own sake.
- No harness micro-optimisation.
- No adoption of the parallel refactor without its own tests and a re-measure.
