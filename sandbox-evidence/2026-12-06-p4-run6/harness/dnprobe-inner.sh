#!/bin/sh
# P4 run 6 follow-up: what /dev looks like inside the jail after rw: true.
# Runs under `nsjail -Mo` in the npm chroot; never redirects to /dev/null except
# in the explicit test, and keeps all scratch files on the jail's /tmp tmpfs.
T=/tmp/dnp
mkdir -p "$T"
echo "uid=$(id -u)"
echo "devnull_mount=$(grep ' /dev/null ' /proc/self/mountinfo)"
( echo x > /dev/null ) > "$T/w.out" 2>&1; w=$?
echo "devnull_write_rc=$w $(cat "$T/w.out")"
( : < /dev/null ) > "$T/r.out" 2>&1; r=$?
echo "devnull_read_rc=$r"
( head -c 4 /dev/zero > "$T/z.out" ) > "$T/z.err" 2>&1; z=$?
echo "devzero_rc=$z bytes=$(wc -c < "$T/z.out" 2>/dev/null || echo 0) err=$(cat "$T/z.err")"
( head -c 4 /dev/random > "$T/rand.out" ) > "$T/rand.err" 2>&1; rr=$?
echo "devrandom_rc=$rr bytes=$(wc -c < "$T/rand.out" 2>/dev/null || echo 0) err=$(cat "$T/rand.err")"
( echo x > /dev/full ) > "$T/f.out" 2>&1; f=$?
echo "devfull_rc=$f err=$(cat "$T/f.out")"
( echo x > /dev/stdout ) > "$T/so.out" 2>&1; so=$?
echo "devstdout_rc=$so"
echo "shm_mount=$(grep ' /dev/shm ' /proc/self/mountinfo)"
( echo shm-marker > /dev/shm/creg-jail-marker ) > "$T/shm.out" 2>&1; shm=$?
echo "shm_write_rc=$shm $(cat "$T/shm.out")"
echo "--- /dev listing"
ls -l /dev 2>&1 | head -20
echo "RESULT devfix w=$w r=$r zero=$z random=$rr full=$f stdout=$so shm=$shm"
