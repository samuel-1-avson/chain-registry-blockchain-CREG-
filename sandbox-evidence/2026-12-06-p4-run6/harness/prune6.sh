#!/usr/bin/env bash
# P4 run 6 follow-up: free regenerable build cache before a --no-cache rebuild.
# Only unused builder cache is removed; running containers and their images are
# untouched (the r8* stack lives on this box).
set -u
. "$(dirname "$0")/lib6.sh"
echo "before avail=$(df -h / | awk 'NR==2{print $4}')"
$D builder prune -f 2>&1 | tail -3
echo "after avail=$(df -h / | awk 'NR==2{print $4}')"
$D system df 2>&1 | head -5
