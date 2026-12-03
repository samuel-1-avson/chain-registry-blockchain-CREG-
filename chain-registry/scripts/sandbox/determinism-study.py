#!/usr/bin/env python3
"""Compare graph digests across sandbox-bench reports (P3-08/S6).

Usage:
  determinism-study.py REFERENCE.json CANDIDATE.json [--min-agreement 0.99]

Both reports must use the creg-sandbox-bench/v1 schema. Cases are matched by
`id`; the comparison uses the per-case final `graph_digest`. Missing or null
digests count as disagreements so an unobserved case cannot look deterministic.
"""

import argparse
import json
import sys


def load_cases(path):
    with open(path, "r", encoding="utf-8") as handle:
        report = json.load(handle)
    if report.get("schema") != "creg-sandbox-bench/v1":
        raise SystemExit(f"{path}: unsupported report schema {report.get('schema')!r}")
    return {case.get("id"): case for case in report.get("cases", []) if case.get("id")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference")
    parser.add_argument("candidate")
    parser.add_argument("--min-agreement", type=float, default=0.99)
    parser.add_argument("--summary", default="")
    args = parser.parse_args()

    reference = load_cases(args.reference)
    candidate = load_cases(args.candidate)
    common = sorted(set(reference) & set(candidate))
    if not common:
        raise SystemExit("no common case ids between reports")

    mismatches = []
    for case_id in common:
        left = reference[case_id].get("graph_digest")
        right = candidate[case_id].get("graph_digest")
        if not left or not right or left != right:
            mismatches.append((case_id, left, right))

    agreement = (len(common) - len(mismatches)) / len(common)
    lines = [
        f"cases={len(common)} agreement={agreement:.4f} threshold={args.min_agreement:.4f}",
    ]
    for case_id, left, right in mismatches:
        lines.append(f"MISMATCH {case_id} ref={left} candidate={right}")
    text = "\n".join(lines)
    print(text)
    if args.summary:
        with open(args.summary, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    return 0 if agreement >= args.min_agreement else 1


if __name__ == "__main__":
    sys.exit(main())
