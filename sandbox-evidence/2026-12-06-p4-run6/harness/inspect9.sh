#!/usr/bin/env bash
# P4 run 6 follow-up: container-level vs jail-level /dev/null write.
# Read-only except for the two write attempts to /dev/null itself.
set -u
. "$(dirname "$0")/lib6.sh"

echo "=== container level"
$D exec "$SBX" sh -c 'echo "attr=$(cat /proc/self/attr/current 2>&1)"; grep " /dev " /proc/self/mountinfo; ( echo x > /dev/null ); echo "write-rc=$?"; ls -l /dev/null' 2>&1

echo "=== jail level"
$D exec -i "$SBX" sh -c 'umask 022; cat > /tmp/dn2.sh' < "$(dirname "$0")/dnprobe2-inner.sh"
$D exec "$SBX" nsjail -Mo --config /app/config/sandbox/nsjail-seccomp.cfg \
  --chroot /var/lib/creg-rootfs/npm --cwd / \
  --bindmount_ro /tmp/dn2.sh:/tmp/probe.sh \
  --env PATH=/usr/local/bin:/usr/bin:/bin \
  -- /bin/sh /tmp/probe.sh 2>/dev/null
