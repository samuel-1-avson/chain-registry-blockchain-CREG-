#!/usr/bin/env bash
# P4 run 6: prove the test-only secret did not survive into the evidence bundle.
# Prints counts only, never the value. The secret file holds one KEY=VALUE line.
set -u
SEC="$HOME/p4v6/secret/zone.env"
EV="$HOME/p4v6/evidence-run6"
[ -s "$SEC" ] || { echo "secret file: absent"; exit 0; }
v=$(head -1 "$SEC" | cut -d= -f2-)
[ -n "$v" ] || { echo "value: not found"; exit 0; }
echo "len=${#v}"
echo "hits=$(grep -rIl -- "$v" "$EV" 2>/dev/null | wc -l)"
echo "files=$(find "$EV" -type f | wc -l)"
echo "rows=$(wc -l < "$HOME/p4v6/live/checks.jsonl")"
echo "fails=$(grep -c '\"result\": \"fail\"' "$HOME/p4v6/live/checks.jsonl" || true)"
echo "distinct-hex-in-bundle:"
grep -rIhoE '[0-9a-f]{64}' "$EV" 2>/dev/null | sort -u | cut -c1-16
