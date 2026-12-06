#!/usr/bin/env bash
# P4 run 6 follow-up: progress of the detached image build.
set -u
P6="$HOME/p4v6"
echo "=== summary (last 20)"
tail -20 "$P6/build6.log" 2>/dev/null || echo "no build log yet"
echo "=== process"
pgrep -af 'build6\.sh' | head -2 || echo "no build process"
echo "=== current target log tail"
for t in creg-sandboxd creg-gateway creg-consensusd creg-agent-runner; do
  [ -f "$P6/build6-$t.log" ] && { echo "--- $t"; tail -3 "$P6/build6-$t.log" | cut -c1-160; }
done
echo "=== disk"; df -h / | awk 'NR==2{print "avail="$4" use="$5}'
