#!/usr/bin/env bash
# P4 run 6 follow-up: remove only what this proof run created, without touching
# live/ (the run-6 evidence bundle is already packed and downloaded).
set -u
. "$(dirname "$0")/lib6.sh"
compose down -v --remove-orphans 2>&1 | tail -2; echo "down rc=$?"
$D image rm creg-rusttest:1 2>&1 | tail -1; echo "image rm rc=$?"
$D volume rm p4v-rust-cargo 2>&1 | tail -1; echo "cargo volume rm rc=$?"
if [ -f "$SECRET" ]; then shred -u "$SECRET" && echo "secret shredded"; fi
rm -f "$P6/rollback.env" "$OVERRIDE"
rm -rf "$P6/src-fix"
echo "--- remaining creg-shadow resources"
$D ps -a --format '{{.Names}}' | grep '^creg-shadow-' || echo "containers: none"
$D volume ls --format '{{.Name}}' | grep '^creg-shadow_' || echo "volumes: none"
$D network ls --format '{{.Name}}' | grep '^creg-shadow_' || echo "networks: none"
echo "--- apparmor left as is"
sudo -n grep '^creg-zone3-sandbox ' /sys/kernel/security/apparmor/profiles || echo "profile not loaded"
df -h / | awk 'NR==2{print "disk after: avail="$4" use="$5}'
