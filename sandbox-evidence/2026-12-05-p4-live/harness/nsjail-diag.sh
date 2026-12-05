#!/usr/bin/env bash
# Read-mostly diagnosis of the nsjail self-test failure inside the running
# hardened creg-sandboxd container (same AppArmor profile, seccomp filter,
# capability set and no-new-privileges as the daemon, via docker exec).
# Writes only under the container's /tmp tmpfs. Output: ~/p4v/live/raw/08-*.
set -u
P4V=~/p4v
RAW="$P4V/live/raw"
D="sudo -n docker"
SBX=p4v-creg-sandboxd-1
mkdir -p "$RAW"
echo "=== nsjail-diag $(date -u +%FT%TZ)"
pgrep -af "$P4V/p4-live.sh" || echo "p4-live not running"
$D inspect -f 'state={{.State.Status}}' "$SBX" || exit 1
{
  echo "## host sysctls"
  for k in kernel.apparmor_restrict_unprivileged_userns kernel.apparmor_restrict_unprivileged_unconfined user.max_user_namespaces kernel.unprivileged_userns_clone; do
    printf '%s = %s\n' "$k" "$(sysctl -n "$k" 2>&1)"
  done
  echo "## docker masked/readonly paths of $SBX"
  $D inspect -f 'MaskedPaths={{.HostConfig.MaskedPaths}}' "$SBX"
  $D inspect -f 'ReadonlyPaths={{.HostConfig.ReadonlyPaths}}' "$SBX"
  echo "## container /proc mounts"
  $D exec "$SBX" sh -c 'grep -E " /proc" /proc/self/mountinfo | cut -d" " -f5,9 | head -40'
} > "$RAW/08a-host-and-container-facts.txt" 2>&1
cat "$RAW/08a-host-and-container-facts.txt"

# Bisect with util-linux unshare first (no nsjail involved).
$D exec "$SBX" sh -c '
t() { printf "%-52s " "$*"; if out=$("$@" 2>&1); then echo "OK"; else echo "FAIL: $(echo "$out" | tail -1)"; fi; }
command -v unshare >/dev/null || { echo "unshare not in image"; exit 0; }
t unshare -U true
t unshare -Ur true
t unshare -Urm true
t unshare -Urn true
t unshare -UrC true
t unshare -Urp -f true
t unshare -Urmp -f --mount-proc true
t unshare -Urm sh -c "mount -t tmpfs none /tmp && echo tmpfs-ok"
' > "$RAW/08b-unshare-bisect.txt" 2>&1
cat "$RAW/08b-unshare-bisect.txt"

# The daemon's own nsjail invocation shape, reduced to /bin/true, with -v.
NS='nsjail -Mo --config /app/config/sandbox/nsjail-seccomp.cfg --chroot /var/lib/creg-rootfs/npm --cwd / --user 99999 --group 99999 --time_limit 20 -v'
$D exec -e NS="$NS" "$SBX" sh -c '
run() { tag="$1"; shift; log="/tmp/nsdiag-$tag.log"; rm -f "$log"
  $NS --log "$log" "$@" -- /bin/true >/dev/null 2>&1; rc=$?
  echo "### variant=$tag extra=[$*] rc=$rc"
  grep -E "\[(E|F|W)\]" "$log" | cut -c1-300 | tail -12
}
run base
run noproc --disable_proc
run nocgroupns --disable_clone_newcgroup
run nonet --disable_clone_newnet
run noproc-nocgroupns --disable_proc --disable_clone_newcgroup
' > "$RAW/08c-nsjail-bisect.txt" 2>&1
cat "$RAW/08c-nsjail-bisect.txt"

{
  echo "## kernel audit/apparmor denials since the run started (last 40)"
  sudo -n journalctl -k --since '-30min' --no-pager 2>&1 | grep -iE 'apparmor|audit|seccomp' | tail -40
} > "$RAW/08d-kernel-denials.txt" 2>&1
cat "$RAW/08d-kernel-denials.txt" | cut -c1-400
