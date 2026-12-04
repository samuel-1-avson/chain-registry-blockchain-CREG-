#!/usr/bin/env bash
# P4-03/P4-04 host-matrix verification for the Zone 3 deployment.
#
# Checks the host prerequisites that the seccomp/AppArmor/user-namespace
# deployment depends on, plus the static profile/compose invariants. It never
# contacts a network service, never uses credentials and never starts a
# validator. Run it on each host type before deploying:
#
#   PC / WSL2:       ./scripts/sandbox/verify-host-matrix.sh
#   GCP VM:          ./scripts/sandbox/verify-host-matrix.sh --json
#   stock Ubuntu:    ./scripts/sandbox/verify-host-matrix.sh
#
# Exit codes: 0 all required checks pass (warnings allowed), 1 a required check
# failed. The JSON report is suitable as deployment evidence.

set -uo pipefail

case "$(uname -s 2>/dev/null || echo unknown)" in
    MINGW*|MSYS*|CYGWIN*)
        echo "This script checks Linux hosts (WSL2/GCP/Ubuntu). On Windows run:" >&2
        echo "  powershell -File scripts/sandbox/verify-host-matrix.ps1" >&2
        exit 2
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# Native tools (python.exe) do not understand MSYS paths; cygpath is present
# in Git Bash and WSL does not set it.
SCRIPT_DIR_NATIVE="$(cygpath -w "${SCRIPT_DIR}" 2>/dev/null || printf '%s' "${SCRIPT_DIR}")"
REPO_ROOT_NATIVE="$(cygpath -w "${REPO_ROOT}" 2>/dev/null || printf '%s' "${REPO_ROOT}")"
JSON=0
for arg in "$@"; do
    case "$arg" in
        --json) JSON=1 ;;
        -h|--help)
            sed -n '2,18p' "$0"
            exit 0
            ;;
        *)
            echo "unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

results=()
failed=0
warned=0

record() {
    local name="$1" status="$2" detail="$3"
    results+=("${name}|${status}|${detail}")
    case "$status" in
        fail) failed=$((failed + 1)) ;;
        warn) warned=$((warned + 1)) ;;
    esac
}

json_escape() {
    local value="$1"
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}
    printf '%s' "$value"
}

command_exists() { command -v "$1" >/dev/null 2>&1; }

kernel_ge() {
    local required="$1" actual="$2"
    [ "$(printf '%s\n%s\n' "$required" "$actual" | sort -V | head -n1)" = "$required" ]
}

detect_host() {
    local os_name="unknown" kernel wsl=0 gcp=0 docker_desktop=0
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        os_name="${PRETTY_NAME:-${NAME:-unknown}}"
    fi
    kernel="$(uname -r 2>/dev/null || echo unknown)"
    if [ -r /proc/version ] && grep -qi microsoft /proc/version; then
        wsl=1
        os_name="WSL2 (${os_name})"
    fi
    if [ -r /sys/class/dmi/id/product_name ] &&
        grep -qi "google compute engine" /sys/class/dmi/id/product_name 2>/dev/null; then
        gcp=1
        os_name="GCP (${os_name})"
    fi
    if command_exists docker; then
        local docker_os
        docker_os="$(timeout 15 docker info --format '{{.OperatingSystem}}' 2>/dev/null || true)"
        case "$docker_os" in
            *"Docker Desktop"*) docker_desktop=1; os_name="Docker Desktop (${os_name})" ;;
        esac
    fi
    printf '%s|%s|%s|%s|%s\n' "$os_name" "$kernel" "$wsl" "$gcp" "$docker_desktop"
}

IFS='|' read -r HOST_NAME KERNEL WSL GCP DOCKER_DESKTOP <<<"$(detect_host)"

# ── Kernel and namespaces ───────────────────────────────────────────────────
if kernel_ge "5.15" "$KERNEL"; then
    record "kernel" pass "$KERNEL (>= 5.15)"
else
    record "kernel" fail "$KERNEL is older than the required 5.15"
fi

if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
    record "cgroup-v2" pass "unified hierarchy at /sys/fs/cgroup"
else
    record "cgroup-v2" fail "cgroup v2 is not mounted at /sys/fs/cgroup"
fi

max_userns="$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo 0)"
if [ "${max_userns:-0}" -gt 0 ] 2>/dev/null; then
    record "user-namespaces" pass "user.max_user_namespaces=${max_userns}"
else
    record "user-namespaces" fail "user.max_user_namespaces=${max_userns}"
fi

if [ -r /proc/sys/kernel/unprivileged_userns_clone ]; then
    clone_value="$(cat /proc/sys/kernel/unprivileged_userns_clone)"
    if [ "$clone_value" = "1" ]; then
        record "unprivileged-userns-sysctl" pass "kernel.unprivileged_userns_clone=1"
    else
        record "unprivileged-userns-sysctl" fail "kernel.unprivileged_userns_clone=${clone_value}"
    fi
else
    record "unprivileged-userns-sysctl" pass "sysctl not present on this kernel"
fi

if [ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
    restrict="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
    if [ "$restrict" = "1" ]; then
        record "apparmor-userns-restriction" warn \
            "apparmor_restrict_unprivileged_userns=1; the custom profile's userns rule is required"
    else
        record "apparmor-userns-restriction" pass "apparmor_restrict_unprivileged_userns=${restrict}"
    fi
else
    record "apparmor-userns-restriction" pass "restriction sysctl not present"
fi

# ── seccomp ─────────────────────────────────────────────────────────────────
if [ -r /proc/sys/kernel/seccomp/actions_avail ]; then
    record "seccomp-kernel" pass "actions: $(cat /proc/sys/kernel/seccomp/actions_avail)"
else
    record "seccomp-kernel" fail "kernel seccomp actions are unavailable (CONFIG_SECCOMP?)"
fi

# ── AppArmor ────────────────────────────────────────────────────────────────
apparmor_enabled=""
if [ -r /sys/module/apparmor/parameters/enabled ]; then
    apparmor_enabled="$(cat /sys/module/apparmor/parameters/enabled)"
fi
if [ "$apparmor_enabled" = "Y" ]; then
    record "apparmor" pass "kernel AppArmor enabled"
    if [ -r /sys/kernel/security/apparmor/profiles ] &&
        grep -q '^creg-zone3-sandbox ' /sys/kernel/security/apparmor/profiles; then
        record "apparmor-profile" pass "creg-zone3-sandbox is loaded"
    else
        record "apparmor-profile" warn \
            "creg-zone3-sandbox is not loaded; run: sudo apparmor_parser -r -W config/sandbox/zone3-apparmor.profile"
    fi
    if command_exists apparmor_parser; then
        if apparmor_parser -Q -r "${REPO_ROOT_NATIVE}/config/sandbox/zone3-apparmor.profile" >/dev/null 2>&1; then
            record "apparmor-parser" pass "profile parses with this host's apparmor_parser"
        else
            record "apparmor-parser" fail "profile does not parse with this host's apparmor_parser"
        fi
    else
        record "apparmor-parser" warn "apparmor_parser not installed"
    fi
else
    record "apparmor" warn "AppArmor is not enabled; use CREG_SANDBOX_APPARMOR_PROFILE=unconfined"
    record "apparmor-profile" warn "skipped (no AppArmor)"
    record "apparmor-parser" warn "skipped (no AppArmor)"
fi

# ── Docker ──────────────────────────────────────────────────────────────────
if command_exists docker; then
    # A stopped Docker daemon can leave the socket present; bound every probe.
    if timeout 15 docker info >/dev/null 2>&1; then
        docker_version="$(timeout 15 docker info --format '{{.ServerVersion}}' 2>/dev/null || echo unknown)"
        docker_os="$(timeout 15 docker info --format '{{.OSType}}' 2>/dev/null || echo unknown)"
        security_options="$(timeout 15 docker info --format '{{json .SecurityOptions}}' 2>/dev/null || echo '[]')"
        record "docker" pass "server ${docker_version}, OSType=${docker_os}"
        if [ "$docker_os" = "linux" ]; then
            record "docker-linux-containers" pass "Linux containers"
        else
            record "docker-linux-containers" fail "OSType=${docker_os}; Zone 3 requires Linux containers"
        fi
        if printf '%s' "$security_options" | grep -q 'seccomp'; then
            record "docker-seccomp" pass "Docker seccomp support present"
        else
            record "docker-seccomp" warn "Docker does not report seccomp in SecurityOptions"
        fi
        if printf '%s' "$security_options" | grep -q 'name=apparmor'; then
            record "docker-apparmor" pass "Docker AppArmor support present"
        else
            record "docker-apparmor" warn "Docker does not report AppArmor; set the profile to unconfined"
        fi
        if printf '%s' "$security_options" | grep -q 'rootless'; then
            record "docker-userns-remap" warn \
                "rootless Docker already remaps container UIDs; verify the host-side UID range"
        else
            record "docker-userns-remap" pass "not rootless (UID 200000 is host-visible)"
        fi
    else
        record "docker" fail "docker CLI present but the daemon is unreachable"
        record "docker-linux-containers" fail "skipped (daemon unreachable)"
        record "docker-seccomp" fail "skipped (daemon unreachable)"
        record "docker-apparmor" fail "skipped (daemon unreachable)"
        record "docker-userns-remap" fail "skipped (daemon unreachable)"
    fi
else
    record "docker" fail "docker CLI not found"
fi

# ── UID map prerequisites (opt-in newuidmap path) ───────────────────────────
current_uid="$(id -u)"
username="$(id -un)"
subuid_ok=0
subgid_ok=0
if [ -r /etc/subuid ] && grep -Eq "^(${username}|${current_uid}):" /etc/subuid; then
    if awk -F: -v u="$username" -v uid="$current_uid" \
        '($1==u || $1==uid) && $2 <= 200000 && ($2+$3) >= 265536 { found=1 } END { exit !found }' /etc/subuid; then
        subuid_ok=1
    fi
fi
if [ -r /etc/subgid ] && grep -Eq "^(${username}|${current_uid}):" /etc/subgid; then
    if awk -F: -v u="$username" -v uid="$current_uid" \
        '($1==u || $1==uid) && $2 <= 200000 && ($2+$3) >= 265536 { found=1 } END { exit !found }' /etc/subgid; then
        subgid_ok=1
    fi
fi
if [ "$subuid_ok" = "1" ] && [ "$subgid_ok" = "1" ]; then
    record "subuid-range" pass "${username} has a 200000+65536 range"
else
    record "subuid-range" warn \
        "no 200000+65536 subuid/subgid range; the daemon will use the high-UID container mode instead"
fi
for tool in newuidmap newgidmap; do
    if command_exists "$tool"; then
        tool_path="$(command -v "$tool")"
        if [ "$(stat -c '%a' "$tool_path" 2>/dev/null || echo 0)" -ge 4000 ] 2>/dev/null; then
            record "${tool}" pass "${tool_path} is setuid"
        else
            record "${tool}" warn "${tool_path} is not setuid; newuidmap mapping will fall back"
        fi
    else
        record "${tool}" warn "${tool} not installed; newuidmap mapping will fall back"
    fi
done

if [ -e /dev/kvm ]; then
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
        record "kvm" pass "/dev/kvm is accessible (Firecracker Tier 1 available)"
    else
        record "kvm" warn "/dev/kvm exists but is not readable/writable by this user"
    fi
else
    record "kvm" warn "/dev/kvm absent; nsjail (Tier 2) remains the engine"
fi

# ── Static profile/compose checks ───────────────────────────────────────────
PYTHON=""
if command_exists python3; then PYTHON=python3; elif command_exists python; then PYTHON=python; fi
if [ -n "$PYTHON" ]; then
    if "$PYTHON" "${SCRIPT_DIR_NATIVE}/verify-zone3-profiles.py" --quiet; then
        record "static-profiles" pass "seccomp/AppArmor/compose/launch invariants hold"
    else
        record "static-profiles" fail "static profile/compose checks failed"
    fi
else
    record "static-profiles" fail "no Python interpreter for the static checks"
fi

# ── Report ──────────────────────────────────────────────────────────────────
if [ "$JSON" = "1" ]; then
    printf '{\n  "host": {"name": "%s", "kernel": "%s", "wsl2": %s, "gcp": %s, "docker_desktop": %s},\n' \
        "$(json_escape "$HOST_NAME")" "$(json_escape "$KERNEL")" "$WSL" "$GCP" "$DOCKER_DESKTOP"
    printf '  "ok": %s,\n  "failed": %s,\n  "warnings": %s,\n  "checks": [\n' \
        "$([ "$failed" -eq 0 ] && echo true || echo false)" "$failed" "$warned"
    first=1
    for item in "${results[@]}"; do
        IFS='|' read -r name status detail <<<"$item"
        [ "$first" = "1" ] || printf ',\n'
        first=0
        printf '    {"name": "%s", "status": "%s", "detail": "%s"}' \
            "$(json_escape "$name")" "$status" "$(json_escape "$detail")"
    done
    printf '\n  ]\n}\n'
else
    echo "Zone 3 host matrix: ${HOST_NAME} (kernel ${KERNEL})"
    echo "--------------------------------------------------------------------"
    for item in "${results[@]}"; do
        IFS='|' read -r name status detail <<<"$item"
        case "$status" in
            pass) printf 'PASS  %-28s %s\n' "$name" "$detail" ;;
            warn) printf 'WARN  %-28s %s\n' "$name" "$detail" ;;
            fail) printf 'FAIL  %-28s %s\n' "$name" "$detail" ;;
        esac
    done
    echo "--------------------------------------------------------------------"
    if [ "$failed" -eq 0 ]; then
        echo "RESULT: PASS (${warned} warning(s))"
    else
        echo "RESULT: FAIL (${failed} failure(s), ${warned} warning(s))"
    fi
fi

[ "$failed" -eq 0 ]
