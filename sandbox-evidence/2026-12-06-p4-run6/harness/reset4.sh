#!/usr/bin/env bash
# P4 run 6: retire the invalid step-4 capture. The first jailprobe2 attempt never
# mounted its probe (read-only rootfs), so its two rows are not product verdicts.
# Keep those diagnostics outside live/ and leave only T3's 13 green rows.
set -u
P6="$HOME/p4v6"
LIVE="$P6/live"
KEEP=13
rows=$(wc -l < "$LIVE/checks.jsonl" 2>/dev/null || echo 0)
echo "checks-rows-before=$rows"
if [ "$rows" -lt "$KEEP" ]; then echo "REFUSE: expected at least $KEEP rows"; exit 1; fi
if head -n "$KEEP" "$LIVE/checks.jsonl" | grep -q '"result": "fail"'; then
  echo "REFUSE: a fail sits inside the first $KEEP rows"; exit 1
fi
mkdir -p "$P6/diag/raw-j1"
for f in "$LIVE/raw/j1-"*; do [ -e "$f" ] && cp -p "$f" "$P6/diag/raw-j1/"; done
rm -f "$LIVE/raw/j1-"*
head -n "$KEEP" "$LIVE/checks.jsonl" > "$LIVE/checks.jsonl.new" && mv "$LIVE/checks.jsonl.new" "$LIVE/checks.jsonl"
echo "checks-rows-after=$(wc -l < "$LIVE/checks.jsonl")"
echo "diag-files=$(ls -1 "$P6/diag/raw-j1" 2>/dev/null | wc -l)"
echo "fails-after=$(grep -c '"result": "fail"' "$LIVE/checks.jsonl" || true)"
echo "=== stack"
sudo -n docker ps -a --filter "name=creg-shadow" --format '{{.Names}} | {{.Status}}' 2>&1
echo "=== apparmor-count"
sudo -n sh -c 'grep -c "^creg-zone3-sandbox " /sys/kernel/security/apparmor/profiles' 2>&1
echo "=== box logs"
ls -1 "$HOME/p4v/logs" 2>&1
