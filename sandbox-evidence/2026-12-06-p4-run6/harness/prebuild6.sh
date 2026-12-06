#!/usr/bin/env bash
# P4 run 6 follow-up: preflight before a --no-cache image rebuild.
set -u
. "$(dirname "$0")/lib6.sh"
echo "=== disk"; df -h / | awk 'NR==2{print "avail="$4" use="$5}'
echo "=== docker system df"; $D system df 2>&1
echo "=== creg images"; $D images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.Size}}' | grep -E 'creg-validator|creg-node|creg-rootfs' || echo "none"
echo "=== nproc / mem"; nproc; free -g | awk '/Mem:/{print $2"G total, "$7"G avail"}'
echo "=== builder"; $D buildx version 2>&1 | head -1
echo "=== source tree"; ls -d "$HOME/p4v6/src-fix/chain-registry" 2>&1
