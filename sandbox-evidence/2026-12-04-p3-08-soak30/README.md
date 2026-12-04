# P3-08 limited 30-minute determinism smoke — 2026-12-04

This is **not** the two-week live shadow soak required by the plan. It is a
limited, time-boxed determinism smoke run recorded under an explicit operator
time-gate waiver.

## Run

- 4 cycles over approximately 30 minutes.
- Cases: `m05-memfd-exec`, `m13a-pip-sdist-exfil`,
  `m13b-pip-wheel-import`.
- `--repeat 5` per cycle.
- Image: `creg-node:r7-p002-nosock-20261201`.
- Engine: `nsjail (isolated=true degraded=false)` in every cycle.

## Result

```text
run1 S6=pass
run2 S6=pass
run3 S6=pass
run4 S6=pass

m05:  1 unique graph digest across all cycles
m13a: 1 unique graph digest across all cycles
m13b: 1 unique graph digest across all cycles
```

## Waiver status

The two-week live shadow soak and policy promotion remain **not completed**.
This smoke supports confidence in the P3-08 graph determinism fix, but it does
not satisfy the plan's calendar gate and must not be recorded as P3-08
exit-complete.
