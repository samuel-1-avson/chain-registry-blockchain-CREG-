#!/usr/bin/env bash
# P4 run 6 follow-up: stop the build and free space before relaunching.
# Removes unused images only; images backing running containers are kept.
set -u
. "$(dirname "$0")/lib6.sh"
echo "=== stop build"
pkill -f 'build6\.sh' 2>/dev/null || true
pkill -f 'buildx build' 2>/dev/null || true
sleep 4
pgrep -af 'build6\.sh' | head -2 || echo "build stopped"
echo "=== containers (must stay)"
$D ps --format '{{.Names}} {{.Image}}' | head -10
echo "=== avail before: $(df -h / | awk 'NR==2{print $4}')"
$D image prune -a -f 2>&1 | tail -3
echo "=== avail after: $(df -h / | awk 'NR==2{print $4}')"
$D system df 2>&1 | head -5
