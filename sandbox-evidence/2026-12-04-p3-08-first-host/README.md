# P3-08 cross-host determinism evidence — 2026-12-04

Both hosts ran the same fixed `creg-sandbox-bench` binary, image
`creg-node:r7-p002-nosock-20261201`, malicious corpus, and one-time
`--repeat 5 --skip-benign --skip-wasm` command.

- First host: `creg-testnet-vm` (e2-standard-2, Ubuntu 24.04.5), isolated nsjail.
- Second host: clean test host, isolated nsjail.
- Both reports: **S3=pass, S5=pass, S6=pass**; S4 remains an expected
  coverage gap for cases whose findings are not yet covered.
- Cross-host comparison over the 19 cases that produced graph digests:
  **19/19 = 100% agreement**.
- `m15-gem-extconf` and `m16-maven-static` ran with `engine=none` because the
  production image has no RubyGems/Maven rootfs. They produce no graph digest
  and are excluded from graph-digest comparison; the bench S6 gate also reports
  19 cases.

Raw reports:

- `first-host/report.json`
- `second-host/report.json`
- `*-graph-only.json` are the explicit unsupported-case-filtered inputs used
  for the cross-host comparison.

Command:

```bash
python chain-registry/scripts/sandbox/determinism-study.py \
  sandbox-evidence/2026-12-04-p3-08-first-host/report-graph-only.json \
  sandbox-evidence/2026-12-04-p3-08-second-host/report-graph-only.json \
  --min-agreement 0.99
```

Result:

```text
cases=19 agreement=1.0000 threshold=0.9900
```

P3-08 remains open for the two-week live shadow soak and policy promotion.
