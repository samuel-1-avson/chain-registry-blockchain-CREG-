#!/usr/bin/env python3
"""Evaluate a creg-sandbox-bench report against the P1-06 gate thresholds.

The harness is run with --baseline so it records every failure instead of
exiting early; this checker is the part that decides whether the release gate
passes. S2 and S6 are reported as SKIP until P2-03/P3-08, but a report that
actually says "fail" for either one fails the gate.

Usage:
  python3 sandbox-corpus-check.py --report report.json --summary out.log [--quick]
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

SCHEMA = "creg-sandbox-gate-thresholds/v1"
REPORT_SCHEMA = "creg-sandbox-bench/v1"


def load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def as_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def main():
    default_thresholds = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sandbox-thresholds.json")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True)
    parser.add_argument("--thresholds", default=default_thresholds)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--image", default="")
    parser.add_argument("--bench", default="")
    parser.add_argument("--runner-rc", type=int, default=0, help="exit code of run-bench.sh; non-zero fails the gate")
    args = parser.parse_args()

    report = load_json(args.report)
    thresholds = load_json(args.thresholds)
    if thresholds.get("schema") != SCHEMA:
        print("sandbox gate: unsupported thresholds schema: %r" % thresholds.get("schema"), file=sys.stderr)
        return 2

    lines = []
    failures = 0

    def emit(name, status, detail=""):
        nonlocal failures
        if status == "FAIL":
            failures += 1
        suffix = " (%s)" % detail if detail else ""
        lines.append("GATE %s %s%s" % (name, status, suffix))

    lines.append("SANDBOX GATE %s" % datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    lines.append("report: %s" % os.path.abspath(args.report))
    if args.image:
        lines.append("image: %s" % args.image)
    if args.bench:
        lines.append("bench: %s" % args.bench)

    if report.get("schema") != REPORT_SCHEMA:
        emit("sandbox-report", "FAIL", "unexpected report schema %r" % report.get("schema"))
    else:
        emit("sandbox-report", "PASS", REPORT_SCHEMA)

    engine = report.get("engine") or {}
    want = thresholds.get("engine") or {}
    engine_name = engine.get("engine", "none")
    isolated = bool(engine.get("isolated"))
    degraded = bool(engine.get("degraded"))
    self_test_error = engine.get("self_test_error")
    engine_ok = (
        engine_name == want.get("require", "nsjail")
        and (isolated or not want.get("require_isolated", True))
        and (not degraded or want.get("allow_degraded", False))
        and not self_test_error
    )
    engine_detail = "engine=%s isolated=%s degraded=%s" % (engine_name, str(isolated).lower(), str(degraded).lower())
    if self_test_error:
        engine_detail += " self_test_error=%s" % str(self_test_error)[:160]
    emit("sandbox-engine", "PASS" if engine_ok else "FAIL", engine_detail)
    emit(
        "sandbox-runner",
        "PASS" if args.runner_rc == 0 else "FAIL",
        "run-bench.sh exit %d" % args.runner_rc,
    )

    gates = report.get("gates") or {}

    def gate(key):
        return gates.get(key) or {}

    s2 = gate("s2")
    s2_status = s2.get("status", "not_evaluated")
    if s2_status == "fail":
        emit("sandbox-s2", "FAIL", s2.get("detail", "reported fail"))
    elif s2_status == "pass":
        emit("sandbox-s2", "PASS", s2.get("detail", "reported pass"))
    elif thresholds.get("s2", {}).get("enforced", False):
        emit("sandbox-s2", "FAIL", s2.get("detail", "coverage required but not measured"))
    else:
        emit("sandbox-s2", "SKIP", "coverage not reported in this run; not enforced")

    s3 = gate("s3")
    s3_status = s3.get("status", "not_evaluated")
    s3_counts = s3.get("counts") or {}
    s3_high = as_int(s3_counts.get("critical_high_cases"), 0)
    s3_max = as_int(thresholds.get("s3", {}).get("max_critical_high_cases"), 0)
    s3_detail = "critical_high_cases=%d benign=%d errors=%d" % (
        s3_high,
        as_int(s3_counts.get("benign"), 0),
        as_int(s3_counts.get("errors"), 0),
    )
    if s3_status == "fail" or s3_high > s3_max:
        emit("sandbox-s3", "FAIL", s3_detail)
    elif s3_status == "pass":
        emit("sandbox-s3", "PASS", s3_detail)
    elif thresholds.get("s3", {}).get("enforced", False):
        emit("sandbox-s3", "FAIL", "%s; %s" % (s3.get("detail", "not evaluated"), s3_detail))
    else:
        emit("sandbox-s3", "SKIP", "%s; %s" % (s3.get("detail", "not evaluated"), s3_detail))

    s4 = gate("s4")
    s4_status = s4.get("status", "not_evaluated")
    s4_counts = s4.get("counts") or {}
    s4_missed = as_int(s4_counts.get("missed"), 0)
    s4_max = as_int(thresholds.get("s4", {}).get("max_covered_misses"), 0)
    s4_detail = "covered_cases=%d missed=%d" % (
        as_int(s4_counts.get("covered_cases"), 0),
        s4_missed,
    )
    if s4_status == "fail" or s4_missed > s4_max:
        emit("sandbox-s4", "FAIL", s4_detail)
    elif s4_status == "pass":
        emit("sandbox-s4", "PASS", s4_detail)
    elif thresholds.get("s4", {}).get("enforced", False):
        emit("sandbox-s4", "FAIL", "%s; %s" % (s4.get("detail", "not evaluated"), s4_detail))
    else:
        emit("sandbox-s4", "SKIP", "%s; %s" % (s4.get("detail", "not evaluated"), s4_detail))

    s5 = gate("s5")
    s5_status = s5.get("status", "not_evaluated")
    s5_detail = s5.get("detail", "not evaluated")
    if s5_status == "fail":
        emit("sandbox-s5", "FAIL", s5_detail)
    elif s5_status == "pass":
        emit("sandbox-s5", "PASS", s5_detail)
    elif thresholds.get("s5", {}).get("enforced", False):
        emit("sandbox-s5", "FAIL", s5_detail)
    else:
        emit("sandbox-s5", "SKIP", s5_detail)

    s6 = gate("s6")
    s6_status = s6.get("status", "not_evaluated")
    s6_detail = s6.get("detail", "not evaluated")
    if s6_status == "fail":
        emit("sandbox-s6", "FAIL", s6_detail)
    elif s6_status == "pass":
        emit("sandbox-s6", "PASS", s6_detail)
    elif thresholds.get("s6", {}).get("enforced", False):
        emit("sandbox-s6", "FAIL", s6_detail)
    else:
        emit("sandbox-s6", "SKIP", "not measured at K=1; P3-08; not enforced")

    cases = report.get("cases") or []
    benign_cases = [case for case in cases if case.get("kind") == "benign"]
    benign_errors = sum(1 for case in benign_cases if case.get("status") == "error")
    benign_results = len(benign_cases) - benign_errors
    mode = "quick" if args.quick else "full"
    benign_thresholds = (thresholds.get("benign") or {}).get(mode, {})
    min_results = as_int(benign_thresholds.get("min_results"), 0)
    max_error_fraction = float(benign_thresholds.get("max_error_fraction", 1.0))
    error_fraction = (benign_errors / len(benign_cases)) if benign_cases else 1.0
    comparator = "<=" if error_fraction <= max_error_fraction else ">"
    benign_detail = "%d/%d results, %d errors (%.1f%% %s %.1f%%)" % (
        benign_results,
        len(benign_cases),
        benign_errors,
        error_fraction * 100.0,
        comparator,
        max_error_fraction * 100.0,
    )
    if benign_results < min_results:
        emit("sandbox-benign", "FAIL", "%s; need >= %d results" % (benign_detail, min_results))
    elif error_fraction > max_error_fraction:
        emit("sandbox-benign", "FAIL", benign_detail)
    else:
        emit("sandbox-benign", "PASS", benign_detail)

    lines.append("SUMMARY: %s" % ("PASS" if failures == 0 else "FAIL (%d gate(s) failed)" % failures))
    text = "\n".join(lines) + "\n"
    with open(args.summary, "w", encoding="utf-8") as handle:
        handle.write(text)
    sys.stdout.write(text)
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
