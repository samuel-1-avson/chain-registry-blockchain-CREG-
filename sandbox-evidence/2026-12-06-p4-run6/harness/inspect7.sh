#!/usr/bin/env bash
# P4 run 6: read the step-5 verdict in full (engine, exit code, findings, which
# /dev/null uses failed) plus the running check log.
set -u
P="$HOME/p4v6/live/raw"
for f in d1-devnull-phase.jsonl d1-verdict.txt; do
  echo "=== $f"
  if [ -f "$P/$f" ]; then cat "$P/$f"; else echo "(missing)"; fi
done
echo "=== checks"
awk -F'"' '/"result"/{for(i=1;i<=NF;i++){if($i=="check")c=$(i+2);if($i=="result")r=$(i+2)};print r" "c}' \
  "$HOME/p4v6/live/checks.jsonl" 2>&1
echo "=== sandboxd last 12"
sudo -n docker logs --tail 12 creg-shadow-creg-sandboxd-1 2>&1
