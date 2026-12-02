# Baselines

A baseline is a recorded run you intend to compare future runs against. It is
only meaningful on the machine class it was recorded on.

## Committed here

| File | Machine | Profile | Notes |
| --- | --- | --- | --- |
| `reference-quick.json` / `.md` | AMD Ryzen 7 8845HS, 16 threads, 15.6 GiB, Windows 11 | `quick` | Recorded 2026-12-01 on the development laptop, with a 5 s single-thread stabilization phase. **This machine drifts ±20–35% between runs on CPU-bound metrics** (OneDrive sync + Defender active, laptop power states). Treat this as a shape reference and a starting point, not a release gate. |

## Recording your own

```bash
# From chain-registry/, on a quiet machine:
cargo run --release -p creg-bench -- run --profile quick \
  --label reference-quick \
  --out benchmarks/baselines/reference-quick.json \
  --markdown benchmarks/baselines/reference-quick.md
```

Run once first and throw that run away (cold caches, low clock). Then record.

Name the file for the machine class if you keep more than one, e.g.
`reference-quick-ci-runner.json`, and gate only against a baseline from the same
class. A laptop baseline must never gate a CI runner.

