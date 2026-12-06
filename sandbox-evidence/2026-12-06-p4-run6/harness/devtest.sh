#!/usr/bin/env bash
# P4 run 6 follow-up: which layer breaks /dev/null writes inside the jail?
# Arm 1: current cfg (rw bind, jail in a user namespace).
# Arm 2: same cfg, user namespace disabled.
# Arm 3: cfg variant that binds the container's whole /dev.
set -u
. "$(dirname "$0")/lib6.sh"
P="$HOME/p4v6"
CFG="/app/config/sandbox/nsjail-seccomp.cfg"
HOSTV="$HOME/p4v/incoming/nsjail-devdir.cfg"
V="/tmp/devdir.cfg"
$D cp "$HOSTV" "$SBX:$V"

$D exec -i "$SBX" sh -c 'umask 022; cat > /tmp/dn3.sh' < "$HOME/p4v/incoming/dn3.sh"
$D exec "$SBX" ls -l /tmp/dn3.sh /app/config/sandbox/nsjail-seccomp.cfg

echo "=== arm1 current cfg"
$D exec "$SBX" nsjail -Mo --config "$CFG" --chroot /var/lib/creg-rootfs/npm --cwd / \
  --bindmount_ro /tmp/dn3.sh:/tmp/probe.sh --env PATH=/usr/local/bin:/usr/bin:/bin \
  -- /bin/sh /tmp/probe.sh 2>/tmp/dt1.err
echo "rc=$?"; head -4 /tmp/dt1.err

echo "=== arm2 no userns"
$D exec "$SBX" nsjail -Mo --disable_clone_newuser --config "$CFG" --chroot /var/lib/creg-rootfs/npm --cwd / \
  --bindmount_ro /tmp/dn3.sh:/tmp/probe.sh --env PATH=/usr/local/bin:/usr/bin:/bin \
  -- /bin/sh /tmp/probe.sh 2>/tmp/dt2.err
echo "rc=$?"; head -4 /tmp/dt2.err

echo "=== arm3 whole /dev bind"
$D exec "$SBX" nsjail -Mo --config "$V" --chroot /var/lib/creg-rootfs/npm --cwd / \
  --bindmount_ro /tmp/dn3.sh:/tmp/probe.sh --env PATH=/usr/local/bin:/usr/bin:/bin \
  -- /bin/sh /tmp/probe.sh 2>/tmp/dt3.err
echo "rc=$?"; head -4 /tmp/dt3.err
