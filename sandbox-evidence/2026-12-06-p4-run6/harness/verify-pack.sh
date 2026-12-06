#!/usr/bin/env bash
# P4 run 6: prove the test-only token did not survive into the evidence bundle.
# Prints counts only, never the value. The secret file holds a single KEY=VALUE line.
set -u
SEC="$HOME/p4v6/secret/zone.env"
EV="$HOME/p4v6/evidence-run6"
if [ ! -s "$SEC" ]; then echo "secret file: absent"; exit 0; fi
tok=$(head -1 "$SEC" | cut -d= -f2-)
if [ -z "$tok" ]; then echo "token value: not found"; exit 0; fi
echo "token_len=${#tok}"
echo "token_hits_in_evidence=$(grep -rIl -- "$tok" "$EV" 2>/dev/null | wc -l)"
echo "evidence_files=$(find "$EV" -type f | wc -l)"
echo "checks_rows=$(wc -l < "$HOME/p4v6/live/checks.jsonl")"
echo "checks_fails=$(grep -c '\"result\": \"fail\"' "$HOME/p4v6/live/checks.jsonl" || true)"
echo "=== harness files packed"
ls -1 "$EV/harness" 2>&1
echo "=== jailprobe2 bind line (must target /tmp)"
grep -n 'bindmount_ro' "$EV/harness/jailprobe2.sh" 2>&1
