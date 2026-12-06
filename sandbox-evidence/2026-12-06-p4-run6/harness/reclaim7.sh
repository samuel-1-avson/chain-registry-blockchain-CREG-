#!/usr/bin/env bash
# P4 run 6 follow-up: full build-cache prune before relaunching. Cache is
# regenerable; the --no-cache build does not need it.
set -u
. "$(dirname "$0")/lib6.sh"
echo "before avail=$(df -h / | awk 'NR==2{print $4}')"
$D builder prune -a -f 2>&1 | tail -3
echo "after avail=$(df -h / | awk 'NR==2{print $4}')"
$D system df 2>&1 | head -5
