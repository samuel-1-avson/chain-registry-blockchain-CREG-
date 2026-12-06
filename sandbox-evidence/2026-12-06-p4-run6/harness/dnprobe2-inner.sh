#!/bin/sh
# P4 run 6 follow-up: why does /dev/null write fail? Print the confinement
# label, the /dev mount flags (nodev?), and the errno from two writers.
echo "attr=$(cat /proc/self/attr/current 2>&1)"
echo "id=$(id -u):$(id -g)"
echo "--- /dev mounts"
grep ' /dev' /proc/self/mountinfo
echo "--- /dev/null stat"
ls -l /dev/null
echo "--- write attempts"
( echo x > /dev/null ); echo "shell-redirect-rc=$?"
dd if=/dev/null of=/tmp/dn2.out bs=1 count=1 2>&1; echo "dd-read-null-rc=$?"
printf 'x' > /tmp/dn2.in
dd if=/tmp/dn2.in of=/dev/null bs=1 count=1 2>&1; echo "dd-write-null-rc=$?"
echo "--- other device nodes"
ls -l /dev/zero /dev/random /dev/full 2>&1
