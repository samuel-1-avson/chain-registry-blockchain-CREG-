#!/usr/bin/env bash
# P1-00: idempotent setup + host-profile checks for the dedicated sandbox
# test box (plan D6). The box holds NO validator keys, runs NO validator
# containers and has no production credentials; it only executes probe and
# corpus packages inside disposable sandbox containers.
#
# Requirements (checked, not assumed): Linux (Ubuntu 24.04 LTS recommended),
# >= 4 cores, >= 8 GB RAM (16 recommended), >= 80 GB free disk, Docker Engine,
# cgroup v2, unprivileged user namespaces usable by nsjail. KVM is reported
# when present (M5 Firecracker/gVisor comparison) but not required.
#
# Usage: sudo bash test-box-setup.sh [--profile-out DIR]
set -euo pipefail

PROFILE_OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --profile-out) PROFILE_OUT="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
PROFILE_OUT="${PROFILE_OUT:-$PWD/test-box-profile}"
mkdir -p "$PROFILE_OUT"

fail=0
check() { # name ok detail
  if [ "$2" = ok ]; then echo "OK   $1 $3"; else echo "FAIL $1 $3"; fail=1; fi
}

export DEBIAN_FRONTEND=noninteractive
if ! command -v docker >/dev/null 2>&1; then
  apt-get update -q
  apt-get install -y -q docker.io docker-buildx curl jq
  systemctl enable --now docker
fi
# Without the buildx plugin `docker build` falls back to the legacy builder,
# which silently drops RUN heredoc bodies and fails wildcard COPYs that match
# nothing. Image builds on this box must use BuildKit.
if ! docker buildx version >/dev/null 2>&1; then
  apt-get update -q
  apt-get install -y -q docker-buildx
fi
# The P4 live checks start creg-sandboxd and creg-consensusd from
# docker-compose.validator-v2.yml, so the compose plugin is required too.
if ! docker compose version >/dev/null 2>&1; then
  apt-get update -q
  apt-get install -y -q docker-compose-v2
fi

# Ubuntu >= 23.10 restricts unprivileged user namespaces via AppArmor, which
# breaks nsjail (measured 2026-12-01, plan P4-03). On this single-purpose box
# the restriction is lifted persistently; production hosts get the AppArmor
# profile from P4-03 instead.
if [ -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
  current="$(sysctl -n kernel.apparmor_restrict_unprivileged_userns || echo '?')"
  if [ "$current" != "0" ]; then
    echo 'kernel.apparmor_restrict_unprivileged_userns=0' > /etc/sysctl.d/99-creg-sandbox-userns.conf
    sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null
    echo "userns: AppArmor restriction lifted (was $current), persisted in /etc/sysctl.d/99-creg-sandbox-userns.conf"
  fi
fi

# Corpus + scratch area (outside any repo checkout).
mkdir -p /var/lib/creg-sandbox/corpus /var/lib/creg-sandbox/scratch

# ---- host profile -----------------------------------------------------------
{
  echo "# CREG sandbox test box — host profile"
  echo "date_utc: $(date -u +%FT%TZ)"
  echo "hostname: $(hostname)"
  echo "uname: $(uname -a)"
  echo "os: $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
  echo "nproc: $(nproc)"
  echo "mem_total_kb: $(awk '/MemTotal/{print $2}' /proc/meminfo)"
  echo "disk_free: $(df -h / | tail -1)"
  echo "cgroup: $(stat -fc %T /sys/fs/cgroup 2>/dev/null || echo unknown)"
  echo "userns_clone: $(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo n/a)"
  echo "apparmor_userns_restrict: $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
  echo "kvm: $([ -e /dev/kvm ] && echo present || echo absent)"
  echo "docker_server: $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unavailable)"
} | tee "$PROFILE_OUT/host-profile.txt"
docker info > "$PROFILE_OUT/docker-info.txt" 2>&1 || true

# ---- requirement checks -----------------------------------------------------
[ "$(nproc)" -ge 4 ] && check cores ok "$(nproc)" || check cores fail "$(nproc) (< 4)"
mem_gb=$(( $(awk '/MemTotal/{print $2}' /proc/meminfo) / 1024 / 1024 ))
[ "$mem_gb" -ge 8 ] && check ram ok "${mem_gb} GiB" || check ram fail "${mem_gb} GiB (< 8)"
free_gb=$(df --output=avail -BG / | tail -1 | tr -dc '0-9')
[ "${free_gb:-0}" -ge 80 ] && check disk ok "${free_gb} GiB free" || check disk fail "${free_gb} GiB free (< 80)"
[ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" = cgroup2fs ] && check cgroup ok v2 || check cgroup fail "not v2"
docker info >/dev/null 2>&1 && check docker ok "$(docker version --format '{{.Server.Version}}')" || check docker fail "daemon unreachable"
docker buildx version >/dev/null 2>&1 && check buildkit ok "$(docker buildx version | awk '{print $2}')" || check buildkit fail "docker buildx missing; docker build would use the legacy builder"
docker compose version >/dev/null 2>&1 && check compose ok "$(docker compose version --short)" || check compose fail "docker compose plugin missing; the v2 validator topology cannot be started"
if unshare -Ur true 2>/dev/null; then check userns ok "unprivileged user namespace works"; else check userns fail "unshare -Ur failed"; fi
[ -e /dev/kvm ] && echo "NOTE kvm present (M5 substrate comparison possible)" || echo "NOTE kvm absent (fine until M5)"

# No validator material may ever land here; make the intent discoverable.
[ -f /var/lib/creg-sandbox/README ] || cat > /var/lib/creg-sandbox/README <<'EOF'
Dedicated CREG sandbox test box (P1-00). No validator keys, no validator
containers, no production credentials on this host. Corpus under corpus/,
disposable run state under scratch/.
EOF

if [ "$fail" -ne 0 ]; then
  echo "TEST-BOX-SETUP-FAILED (profile in $PROFILE_OUT)"
  exit 1
fi
echo "TEST-BOX-SETUP-OK (profile in $PROFILE_OUT)"
