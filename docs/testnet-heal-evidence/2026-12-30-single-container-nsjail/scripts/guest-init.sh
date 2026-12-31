#!/bin/bash
# PID 1 in the guest. Recreates the container's view, then runs the same probe.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc -o nosuid,nodev,noexec proc /proc; mount -t sysfs sysfs /sys
mountpoint -q /dev || mount -t devtmpfs dev /dev
mkdir -p /dev/shm /dev/pts; mount -t tmpfs -o mode=1777 shm /dev/shm
mount -t tmpfs -o rw,noexec,nosuid,nodev,mode=1777,size=512m t /tmp
mkdir -p /var/lib/creg-sandbox-scratch
mount -t tmpfs -o size=256m,mode=0700,uid=10002,gid=10002 s /var/lib/creg-sandbox-scratch
echo; echo "GUEST kernel=$(uname -r) lsm=$(cat /sys/kernel/security/lsm 2>/dev/null || { mount -t securityfs s /sys/kernel/security 2>/dev/null; cat /sys/kernel/security/lsm; })"
masks() { # Docker's MaskedPaths and ReadonlyPaths, same list the containers showed
  for f in interrupts kcore keys timer_list; do [ -e /proc/$f ] && mount --bind /dev/null /proc/$f; done
  for d in acpi scsi; do [ -d /proc/$d ] && mount -t tmpfs -o ro m /proc/$d; done
}
ro() { for p in bus fs irq sys sysrq-trigger; do [ -e /proc/$p ] && mount --bind /proc/$p /proc/$p && mount -o remount,bind,ro,nosuid,nodev,noexec /proc/$p; done; }
export -f masks ro
as_node='setpriv --reuid 10002 --regid 10002 --clear-groups --bounding-set=-all --inh-caps=-all --no-new-privs'
case_() { # label restrict prep
  echo 0 > /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null
  echo "$2" > /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null
  echo; echo "=================== $1 (apparmor_restrict_unprivileged_userns=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a))"
  unshare -m --propagation private bash -c "$3; $as_node bash /probe.sh" 2>&1 | grep -v '^\[W\].*mandatory:false\|O_CREAT|O_RDONLY\|^\[W\].*asound'
}
case_ "A no masks (systempaths=unconfined)" 0 ":"
case_ "B Docker masks + read-only paths (as shipped)" 0 "masks; ro"
case_ "C masks only" 0 "masks"
case_ "D read-only paths only" 0 "ro"
case_ "E no masks, Ubuntu default userns restriction" 1 ":"
case_ "F as shipped, Ubuntu default userns restriction" 1 "masks; ro"
echo "GUEST DONE"; sync; echo o > /proc/sysrq-trigger; sleep 5
