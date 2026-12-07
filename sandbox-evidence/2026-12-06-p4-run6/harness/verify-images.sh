#!/usr/bin/env bash
# P4 run 6 follow-up: confirm the rebuilt sandboxd image carries the rootfs and
# the patched cfg, before running anything against it.
set -u
. "$(dirname "$0")/lib6.sh"
echo "=== digest steps in the build log"
grep -E 'ROOTFS-DIGESTS-(WRITTEN|VERIFIED)' "$P6/build6.log" || echo "(not logged)"
echo "=== image contents"
$D run --rm --network none --entrypoint sh creg-validator-sandboxd:v2 -c '
  ls -la /var/lib/creg-rootfs
  sha256sum /var/lib/creg-rootfs/rootfs-digests.json
  for e in npm pip cargo rubygems maven; do printf "%s files=%s\n" "$e" "$(find /var/lib/creg-rootfs/$e -type f | wc -l)"; done
  echo "cfg-lines=$(grep -c "" /app/config/sandbox/nsjail-seccomp.cfg)"
  /usr/bin/nsjail --help 2>&1 | head -1
' 2>&1
