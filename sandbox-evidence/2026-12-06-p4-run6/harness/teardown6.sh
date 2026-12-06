#!/usr/bin/env bash
# P4 run 6: remove ONLY what this session created on the shared test box.
# - creg-shadow containers, networks and volumes (down -v with explicit -p)
# - the test-only secret file (shredded)
# - the creg-rusttest:1 image and p4v-rust-cargo volume from unix6.sh
# Leaves alone: run-5 images, p4v leftovers, the r8* stack, and the AppArmor
# profile (other containers on this box may run under it).
set -u
. "$(dirname "$0")/lib6.sh"
note "START teardown6"
{ compose down -v --remove-orphans 2>&1; echo "down -v rc=$?"
  $D image rm creg-rusttest:1 2>&1; echo "image rm rc=$?"
  $D volume rm p4v-rust-cargo 2>&1; echo "cargo volume rm rc=$?"
  if [ -f "$SECRET" ]; then shred -u "$SECRET" && echo "secret shredded"; fi
  rm -f "$P6/rollback.env" "$OVERRIDE"
  echo "--- remaining creg-shadow resources"
  $D ps -a --format '{{.Names}}' | grep '^creg-shadow-' || echo "containers: none"
  $D volume ls --format '{{.Name}}' | grep '^creg-shadow_' || echo "volumes: none"
  $D network ls --format '{{.Name}}' | grep '^creg-shadow_' || echo "networks: none"
  echo "--- AppArmor profile left as is"
  sudo -n grep '^creg-zone3-sandbox ' /sys/kernel/security/apparmor/profiles || echo "profile not loaded"
  df -h / | awk 'NR==2{print "disk after: avail="$4" use="$5}'; } > "$RAW/t1-teardown.txt"
if grep -q '^containers: none$' "$RAW/t1-teardown.txt" && grep -q '^volumes: none$' "$RAW/t1-teardown.txt" \
   && grep -q '^networks: none$' "$RAW/t1-teardown.txt" && [ ! -e "$SECRET" ]; then r=pass; else r=fail; fi
record teardown-clean "$r" "-" "compose -p creg-shadow down -v; shred secret; rm test image/volume" "$RAW/t1-teardown.txt"
finish
