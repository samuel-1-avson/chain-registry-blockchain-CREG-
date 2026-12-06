#!/usr/bin/env bash
# P4 run 6 follow-up: separate "rw bind is broken" from "device is denied".
# A: current cfg + a rw bind of a regular file and of /dev/null at /tmp/null2.
# B: cfg variant that binds the container's whole /dev.
set -u
. "$(dirname "$0")/lib6.sh"
CFG="/app/config/sandbox/nsjail-seccomp.cfg"
V="/tmp/devdir.cfg"

$D exec -i "$SBX" sh -c 'cat > /tmp/devdir.cfg' < "$HOME/p4v/incoming/nsjail-devdir.cfg"
$D exec -i "$SBX" sh -c 'umask 022; cat > /tmp/dn4.sh' < "$HOME/p4v/incoming/dn4.sh"
$D exec "$SBX" sh -c 'printf x > /tmp/rwtest; ls -l /tmp/rwtest' 2>&1

echo "=== arm A: regular-file rw bind + device bind at /tmp/null2"
$D exec "$SBX" nsjail -Mo --config "$CFG" --chroot /var/lib/creg-rootfs/npm --cwd / \
  --bindmount /tmp/rwtest:/tmp/rwtest --bindmount /dev/null:/tmp/null2 \
  --bindmount_ro /tmp/dn4.sh:/tmp/probe.sh --env PATH=/usr/local/bin:/usr/bin:/bin \
  -- /bin/sh /tmp/probe.sh 2>/tmp/dta.err
echo "rc=$?"; head -3 /tmp/dta.err

echo "=== arm B: whole /dev bind"
$D exec "$SBX" nsjail -Mo --config "$V" --chroot /var/lib/creg-rootfs/npm --cwd / \
  --bindmount_ro /tmp/dn4.sh:/tmp/probe.sh --env PATH=/usr/local/bin:/usr/bin:/bin \
  -- /bin/sh /tmp/probe.sh 2>/tmp/dtb.err
echo "rc=$?"; head -3 /tmp/dtb.err
