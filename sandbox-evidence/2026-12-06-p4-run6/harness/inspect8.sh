#!/usr/bin/env bash
# P4 run 6 follow-up: why does writing the jail's /dev/null return EACCES even
# on an rw mount? Look for an LSM denial and read the base abstraction's rules.
set -u
echo "=== apparmor denials (dmesg)"
sudo -n dmesg 2>/dev/null | grep -i 'apparmor="DENIED"' | tail -12 || echo "(dmesg unavailable)"
echo "=== apparmor denials (journal, last 30 min)"
sudo -n journalctl -k --since "-30 min" 2>/dev/null | grep -i 'apparmor="DENIED"' | tail -12 || echo "(journal unavailable)"
echo "=== abstractions/base dev rules"
sudo -n grep -nE '/dev/(null|zero|full|random|urandom|tty|fd|stdout)' /etc/apparmor.d/abstractions/base 2>&1 | head -20
echo "=== installed abstractions path"
ls -l /etc/apparmor.d/abstractions/base 2>&1
echo "=== profile loaded count"
sudo -n sh -c 'grep -c "^creg-zone3-sandbox " /sys/kernel/security/apparmor/profiles' 2>&1
echo "=== container /dev (from inside sandboxd)"
sudo -n docker exec creg-shadow-creg-sandboxd-1 ls -l /dev 2>&1 | head -20
