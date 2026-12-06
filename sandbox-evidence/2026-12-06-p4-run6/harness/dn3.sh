#!/bin/sh
# P4 run 6 follow-up: minimal /dev capability probe inside the jail.
( echo x > /dev/null ); echo "w=$?"
( : < /dev/null ); echo "r=$?"
if [ -c /dev/zero ]; then
  ( head -c 2 /dev/zero > /tmp/z.out ); echo "zero_rc=$? bytes=$(wc -c < /tmp/z.out)"
else
  echo "zero_missing"
fi
if [ -c /dev/random ]; then echo "random_present"; else echo "random_missing"; fi
if [ -c /dev/full ]; then ( echo x > /dev/full ); echo "full_rc=$?"; else echo "full_missing"; fi
if [ -e /dev/stdout ]; then echo "stdout_present"; else echo "stdout_missing"; fi
if [ -e /dev/shm ]; then echo "shm_present"; else echo "shm_missing"; fi
echo "attr=$(cat /proc/self/attr/current)"
