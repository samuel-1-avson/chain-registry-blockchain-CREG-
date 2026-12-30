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
mountpoint -q /sys/kernel/security || mount -t securityfs s /sys/kernel/security
apparmor_parser -r -W /app/config/sandbox/zone3-apparmor.profile && echo "loaded creg-zone3-sandbox"
apparmor_parser -r -W /docker-default && echo "loaded docker-default"
S='setpriv --reuid 10002 --regid 10002 --clear-groups --bounding-set=-all --inh-caps=-all --no-new-privs'
case_() { # label restrict prep profile
  echo "$2" > /proc/sys/kernel/apparmor_restrict_unprivileged_userns
  echo; echo "=================== $1 | restrict_userns=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
  unshare -m --propagation private bash -c "$3; $S ${4:+--apparmor-profile $4} bash -c 'echo label=\$(cat /proc/self/attr/current); bash /probe.sh'" 2>&1 | grep -v 'mandatory:false\|O_CREAT|O_RDONLY\|asound'
}
case_ "G v2 sandboxd options: no masks, creg-zone3-sandbox" 1 ":" creg-zone3-sandbox
case_ "H creg-zone3-sandbox but Docker masks kept" 1 "masks; ro" creg-zone3-sandbox
case_ "I start script without the profile loaded: docker-default, masks" 1 "masks; ro" docker-default
case_ "J docker-default, no masks" 0 ":" docker-default
case_ "K validator.yml + systempaths only: unconfined, no masks" 1 ":"
echo "GUEST DONE"; sync; echo o > /proc/sysrq-trigger; sleep 5
