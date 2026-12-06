#!/usr/bin/env bash
# P4 run 6: in-jail visibility re-probe with positive controls.
# Runs jailprobe2-inner.sh in a jail built the way a production phase is:
# the committed nsjail cfg and the npm rootfs chroot, inside creg-sandboxd.
# Needs the creg-shadow stack from stage1-shadow.sh.
set -u
. "$(dirname "$0")/lib6.sh"
note "START jailprobe2"
INNER="$(dirname "$0")/jailprobe2-inner.sh"

$D exec -i "$SBX" sh -c 'umask 022; cat > /tmp/jailprobe2.sh' < "$INNER"
$D exec "$SBX" nsjail -Mo --config /app/config/sandbox/nsjail-seccomp.cfg \
  --chroot /var/lib/creg-rootfs/npm --cwd / \
  --bindmount_ro /tmp/jailprobe2.sh:/tmp/probe.sh \
  --env CREG_PROBE_MARKER=present --env PATH=/usr/local/bin:/usr/bin:/bin \
  -- /bin/sh /tmp/probe.sh > "$RAW/j1-jailprobe2.txt" 2> "$RAW/j1-nsjail-log.txt"
echo "nsjail rc=$?" >> "$RAW/j1-jailprobe2.txt"
{ echo "--- nsjail [W]/[E]/[F] lines"; grep -E '^\[(W|E|F)\]' "$RAW/j1-nsjail-log.txt" | cut -c1-240; } >> "$RAW/j1-jailprobe2.txt"

res="$(grep '^RESULT jailprobe2 ' "$RAW/j1-jailprobe2.txt")"
note "$res"
# Visibility: controls must pass before the negatives mean anything.
if echo "$res" | grep -q 'controls=ok ' && echo "$res" | grep -q ' token_hits=0 ' \
   && echo "$res" | grep -q ' foreign_visible=0 ' \
   && ! grep -qE '^masked [a-z_]+ (bytes|dir entries)=[1-9]' "$RAW/j1-jailprobe2.txt"; then r=pass; else r=fail; fi
record jail-visibility-with-controls "$r" creg-validator-sandboxd:v2 \
  "docker exec sandboxd nsjail -Mo --config nsjail-seccomp.cfg --chroot rootfs/npm --env CREG_PROBE_MARKER=present -- /bin/sh /probe.sh" \
  "$RAW/j1-jailprobe2.txt"
# /dev/null: recorded separately; a failure is the suspected cfg defect.
echo "$res" | grep -qE ' devnull_write_rc=0$' && r=pass || r=fail
record devnull-writable-in-jail "$r" creg-validator-sandboxd:v2 "same jail: ( echo x > /dev/null )" "$RAW/j1-jailprobe2.txt"
finish
