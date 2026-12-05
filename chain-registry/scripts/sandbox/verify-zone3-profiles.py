#!/usr/bin/env python3
"""P4-03/P4-04 deployment-profile checks that need no Docker or credentials.

Validates the shipped Zone 3 seccomp/AppArmor profiles, the non-privileged
validator compose wiring, the sandboxd image defaults and the launch scripts.
Run locally (Windows or Linux) or in CI:

    python scripts/sandbox/verify-zone3-profiles.py
    python scripts/sandbox/verify-zone3-profiles.py --json

Exit code 0 means every static invariant holds. Runtime host prerequisites are
checked separately by scripts/sandbox/verify-host-matrix.sh (Linux).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[2]

SECCOMP = BASE / "config" / "sandbox" / "zone3-docker-seccomp.json"
APPARMOR = BASE / "config" / "sandbox" / "zone3-apparmor.profile"
COMPOSE_V2 = BASE / "docker-compose.validator-v2.yml"
COMPOSE_V1 = BASE / "docker-compose.validator.yml"
FIRECRACKER_OVERRIDE = BASE / "docker-compose.validator-v2.firecracker.yml"
DOCKERFILE = BASE / "Dockerfile"
LAUNCH_SH = BASE / "testnet" / "start-external-validator.sh"
LAUNCH_PS1 = BASE / "testnet" / "start-external-validator.ps1"

# nsjail must be able to create its namespaces and mounts, but the jail is
# already confined by the container's own user namespace, read-only rootfs,
# empty capability set and network_mode:none.
REQUIRED_ALLOWED = {
    "clone",
    "clone3",
    "mount",
    "pivot_root",
    "setns",
    "umount",
    "umount2",
    "unshare",
}
FORBIDDEN_UNCONDITIONAL = {
    "bpf",
    "init_module",
    "io_uring_setup",
    "kexec_load",
    "keyctl",
    "open_by_handle_at",
    "ptrace",
    "reboot",
    "swapon",
}

# Docker's profile conditions use both libseccomp and Go arch names.
X86_ARCHES = {"amd64", "x86_64", "x86", "x32"}

AA_REQUIRED_RULES = ("userns,", "mount,", "pivot_root,", "umount,", "capability,", "file,", "network,")


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def unconditional_allow_rules(profile: dict) -> set[str]:
    names: set[str] = set()
    for rule in profile.get("syscalls", []):
        if rule.get("action") != "SCMP_ACT_ALLOW":
            continue
        if "includes" in rule or "excludes" in rule:
            continue
        names.update(rule.get("names", []))
    return names


def _rule_applies_without_caps(rule: dict) -> bool:
    """Whether an ordinary x86_64 process with no capabilities hits this rule.

    `includes.caps` can never match after `cap_drop: ALL`; `minKernel` is
    satisfied by the documented >= 5.15 baseline; `arches` rules only apply on
    the listed architectures. `excludes.caps` matches (no caps), while
    `excludes.arches` skips the rule on x86_64.
    """
    includes = rule.get("includes") or {}
    if "caps" in includes:
        return False
    if "arches" in includes and not (X86_ARCHES & set(includes["arches"])):
        return False
    excludes = rule.get("excludes") or {}
    if "arches" in excludes and (X86_ARCHES & set(excludes["arches"])):
        return False
    return True


def effective_actions_without_caps(profile: dict) -> dict[str, set[str]]:
    """Map syscall -> actions that can match with no capabilities."""
    actions: dict[str, set[str]] = {}
    for rule in profile.get("syscalls", []):
        if not _rule_applies_without_caps(rule):
            continue
        action = rule.get("action")
        if not action:
            continue
        for name in rule.get("names", []):
            actions.setdefault(name, set()).add(action)
    return actions


def seccomp_errors(profile: dict) -> list[str]:
    errors: list[str] = []
    if profile.get("defaultAction") != "SCMP_ACT_ERRNO":
        errors.append("seccomp defaultAction must be SCMP_ACT_ERRNO")
    if not profile.get("archMap"):
        errors.append("seccomp profile must keep Docker's archMap")
    effective = effective_actions_without_caps(profile)
    allowed = {name for name, acts in effective.items() if "SCMP_ACT_ALLOW" in acts}
    restricted = {
        name
        for name, acts in effective.items()
        if any(action != "SCMP_ACT_ALLOW" for action in acts)
    }
    missing = sorted(REQUIRED_ALLOWED - allowed)
    if missing:
        errors.append(f"seccomp profile does not allow: {', '.join(missing)}")
    # libseccomp returns the most restrictive matching action, so a leftover
    # stock ERRNO rule silently defeats an unconditional ALLOW.
    blocked = sorted(REQUIRED_ALLOWED & restricted)
    if blocked:
        errors.append(
            "seccomp profile also denies required syscalls: " + ", ".join(blocked)
        )
    dangerous = sorted(FORBIDDEN_UNCONDITIONAL & allowed)
    if dangerous:
        errors.append(
            "seccomp profile allows dangerous syscalls without a capability gate: "
            + ", ".join(dangerous)
        )
    return errors


def check_seccomp() -> list[str]:
    try:
        profile = json.loads(read(SECCOMP))
    except Exception as exc:  # noqa: BLE001 - report any parse failure
        return [f"{SECCOMP.name}: invalid JSON: {exc}"]
    return seccomp_errors(profile)


def check_apparmor() -> list[str]:
    errors: list[str] = []
    try:
        text = read(APPARMOR)
    except OSError as exc:
        return [f"{APPARMOR.name}: {exc}"]
    if "profile creg-zone3-sandbox" not in text:
        errors.append("AppArmor profile must declare 'profile creg-zone3-sandbox'")
    if "include <tunables/global>" not in text:
        errors.append("AppArmor profile must include <tunables/global>")
    for rule in AA_REQUIRED_RULES:
        if rule not in text:
            errors.append(f"AppArmor profile must grant {rule}")
    if re.search(r"^\s*deny\s+mount\s*,", text, re.MULTILINE):
        errors.append("AppArmor profile must not deny mount (nsjail mounts its jail rootfs)")
    if text.count("{") != text.count("}"):
        errors.append("AppArmor profile has unbalanced braces")
    return errors


def _load_compose():
    try:
        import yaml  # type: ignore
    except ImportError:
        return None
    return yaml.safe_load(read(COMPOSE_V2))


def check_compose_v2() -> list[str]:
    errors: list[str] = []
    text = read(COMPOSE_V2)
    if re.search(r"^\s*privileged\s*:\s*true", text, re.MULTILINE):
        errors.append("docker-compose.validator-v2.yml must not run any service privileged")
    if "creg_sandbox_inbox:" not in text:
        errors.append("docker-compose.validator-v2.yml must declare the shared sandbox inbox volume")
    if "CREG_SANDBOX_TRACER" not in text or "nsjail-log" not in text:
        errors.append("sandboxd must select the host-only nsjail-log tracer under the custom seccomp profile")
    if re.search(r"^\s+devices:\s*$", text, re.MULTILINE):
        errors.append(
            "base v2 compose must not require /dev/kvm; opt in via "
            "docker-compose.validator-v2.firecracker.yml"
        )
    try:
        override = read(FIRECRACKER_OVERRIDE)
    except OSError as exc:
        errors.append(f"missing Firecracker override: {exc}")
    else:
        if "/dev/kvm:/dev/kvm" not in override:
            errors.append("Firecracker override must pass through /dev/kvm")

    data = _load_compose()
    if data is None:
        # Dependency-free fallback: check the sandbox block by indentation.
        block_match = re.search(
            r"^  creg-sandboxd:\n(?P<body>(?:    .*\n|\n)+)", text, re.MULTILINE
        )
        if not block_match:
            return errors + ["cannot locate creg-sandboxd service"]
        body = block_match.group("body")
        checks = {
            "network_mode: none": "sandboxd must use network_mode: none",
            "read_only: true": "sandboxd must use a read-only root filesystem",
            "- ALL": "sandboxd must drop all capabilities",
            "no-new-privileges:true": "sandboxd must set no-new-privileges",
            "seccomp=": "sandboxd must reference the Zone 3 seccomp profile",
            "apparmor=": "sandboxd must reference the Zone 3 AppArmor profile",
        }
        for needle, message in checks.items():
            if needle not in body:
                errors.append(message)
        if "CREG_SANDBOX_UID_MAP" not in body or "auto" not in body:
            errors.append("sandboxd must default CREG_SANDBOX_UID_MAP to auto")
        return errors

    services = data.get("services", {})
    sandbox = services.get("creg-sandboxd")
    if not isinstance(sandbox, dict):
        return errors + ["compose has no creg-sandboxd service"]
    if sandbox.get("network_mode") != "none":
        errors.append("sandboxd network_mode must be none")
    if sandbox.get("read_only") is not True:
        errors.append("sandboxd read_only must be true")
    if "ALL" not in (sandbox.get("cap_drop") or []):
        errors.append("sandboxd must cap_drop ALL")
    security_opt = " ".join(sandbox.get("security_opt") or [])
    if "no-new-privileges:true" not in security_opt:
        errors.append("sandboxd must set no-new-privileges:true")
    if "seccomp=" not in security_opt:
        errors.append("sandboxd must reference the Zone 3 seccomp profile")
    if "apparmor=" not in security_opt:
        errors.append("sandboxd must reference the Zone 3 AppArmor profile")
    user = str(sandbox.get("user", ""))
    if "200000" not in user:
        errors.append(f"sandboxd must default to host UID 200000, got {user!r}")
    env = sandbox.get("environment") or {}
    if "auto" not in str(env.get("CREG_SANDBOX_UID_MAP", "")):
        errors.append("sandboxd CREG_SANDBOX_UID_MAP must default to auto")
    if "nsjail-log" not in str(env.get("CREG_SANDBOX_TRACER", "")):
        errors.append("sandboxd CREG_SANDBOX_TRACER must default to nsjail-log")
    consensus = services.get("creg-consensusd") or {}
    groups = [str(value) for value in (consensus.get("group_add") or [])]
    if "200000" not in groups:
        errors.append("consensusd must join the sandbox inbox group 200000")
    return errors


def check_v1_compose() -> list[str]:
    errors: list[str] = []
    text = read(COMPOSE_V1)
    if 'user: "0:0"' in text:
        errors.append("docker-compose.validator.yml must not run the validator as root")
    if "--privileged" in text:
        errors.append("docker-compose.validator.yml must not request privileged mode")
    if "CREG_SANDBOX_TRACER" not in text or "nsjail-log" not in text:
        errors.append(
            "docker-compose.validator.yml must select the nsjail-log tracer "
            "(ptrace is not available after cap_drop: ALL)"
        )
    for line in text.splitlines():
        if "creg-sandbox-scratch" in line and "uid=" not in line:
            errors.append(
                "docker-compose.validator.yml sandbox scratch tmpfs must be "
                "owned by the configured validator UID"
            )
    return errors


def check_dockerfile() -> list[str]:
    errors: list[str] = []
    text = read(DOCKERFILE)
    for needle, message in {
        "uidmap": "Dockerfile must install uidmap for the opt-in newuidmap path",
        "creg-sandbox:200000:65536": "Dockerfile must add the 200000+ subuid/subgid range",
        "groupadd -g 200000": "Dockerfile must define the sandbox-host group",
        "install -d -m 2770 -o 10002 -g 200000": "Dockerfile must create the shared inbox with setgid group access",
        "USER 200000:200000": "creg-sandboxd must default to the dedicated UID range",
        "CREG_SANDBOX_UID_MAP=auto": "creg-sandboxd must default to automatic UID mapping",
        "CREG_SANDBOX_TRACER=nsjail-log": "creg-sandboxd must default to the host-only nsjail-log tracer",
    }.items():
        if needle not in text:
            errors.append(message)
    return errors


def check_launch_scripts() -> list[str]:
    errors: list[str] = []
    ps1 = read(LAUNCH_PS1)
    if "--privileged" in ps1:
        errors.append("start-external-validator.ps1 must not request --privileged")
    sh = read(LAUNCH_SH)
    for needle, message in {
        "--cap-drop ALL": "start-external-validator.sh must drop all capabilities",
        "--security-opt no-new-privileges:true": "start-external-validator.sh must set no-new-privileges",
        "--read-only": "start-external-validator.sh must use a read-only root filesystem",
        "zone3-docker-seccomp.json": "start-external-validator.sh must reference the Zone 3 seccomp profile",
    }.items():
        if needle not in sh:
            errors.append(message)
    for needle, message in {
        '"--cap-drop", "ALL"': "start-external-validator.ps1 must drop all capabilities",
        '"--security-opt", "no-new-privileges:true"': "start-external-validator.ps1 must set no-new-privileges",
        '"--read-only"': "start-external-validator.ps1 must use a read-only root filesystem",
        "zone3-docker-seccomp.json": "start-external-validator.ps1 must reference the Zone 3 seccomp profile",
    }.items():
        if needle not in ps1:
            errors.append(message)
    for name, text in (
        ("start-external-validator.sh", sh),
        ("start-external-validator.ps1", ps1),
    ):
        for line in text.splitlines():
            if "creg-sandbox-scratch" in line and "noexec" in line:
                errors.append(
                    f"{name}: sandbox work scratch must stay executable "
                    "(package phases run from that tree)"
                )
    return errors


ZONE_IPC_LIB = BASE / "crates" / "zone-ipc" / "src" / "lib.rs"

ZONE_IPC_SERVICES = (
    "creg-gateway",
    "creg-consensusd",
    "creg-sandboxd",
    "creg-agent-runner",
)

# Canonical inbound links, kept in sync with allowed_inbound_callers() in
# crates/zone-ipc/src/lib.rs by check_zone_ipc() itself.
ZONE_IPC_LINK_MATRIX = {
    "gateway": {"operator"},
    "consensus": {"gateway", "operator"},
    "sandbox": {"agent_runner", "consensus", "operator"},
    "agent_runner": {"consensus", "operator"},
    "operator": set(),
}

# Exact compose wiring from the approved zone-IPC design (section 3.6).
ZONE_IPC_EXPECTED = {
    "creg-gateway": {
        "group_add": {"10010"},
        "peer_uids": None,
        "server_uids": {"consensus": {"10002"}},
    },
    "creg-consensusd": {
        "group_add": {"200000", "10010"},
        "peer_uids": {"gateway": {"10001"}},
        "server_uids": {
            "sandbox": {"${CREG_SANDBOX_UID:-200000}"},
            "agent_runner": {"10004"},
        },
    },
    "creg-sandboxd": {
        "group_add": {"200000", "10010"},
        "peer_uids": {"consensus": {"10002"}, "agent_runner": {"10004"}},
        "server_uids": None,
    },
    "creg-agent-runner": {
        "group_add": {"10010"},
        "peer_uids": {"consensus": {"10002"}},
        "server_uids": {"sandbox": {"${CREG_SANDBOX_UID:-200000}"}},
    },
}


def _zone_uid_pairs(raw: object, label: str, errors: list[str]):
    """Parse `<zone>=<uid>[|<uid>...]` into {zone: set(uid strings)}.

    UID strings are compared literally, so `${CREG_SANDBOX_UID:-200000}` in
    compose matches the documented rollback contract without interpolation.
    """
    if raw is None or not str(raw).strip():
        return None
    parsed: dict[str, set[str]] = {}
    for entry in str(raw).split(","):
        entry = entry.strip()
        if not entry:
            errors.append(f"{label}: empty entry")
            continue
        zone, separator, uids = entry.partition("=")
        zone = zone.strip()
        if not separator:
            errors.append(f"{label}: entry {entry!r} is missing '='")
            continue
        if zone in parsed:
            errors.append(f"{label}: zone {zone!r} is listed twice")
        values = {uid.strip() for uid in uids.split("|") if uid.strip()}
        if not values:
            errors.append(f"{label}: empty UID list for {zone!r}")
        parsed[zone] = values
    return parsed


def _service_block(text: str, name: str):
    match = re.search(
        rf"^  {re.escape(name)}:\n(?P<body>(?:    .*\n|\n)+)", text, re.MULTILINE
    )
    return match.group("body") if match else None


def _block_list(block: str, key: str) -> list[str]:
    match = re.search(
        rf"^    {re.escape(key)}:\n(?P<body>(?:      - .*\n)+)", block, re.MULTILINE
    )
    if not match:
        return []
    return [
        line.split("- ", 1)[1].strip().strip("\"'")
        for line in match.group("body").splitlines()
    ]


def _block_scalar(block: str, key: str) -> str:
    match = re.search(rf"^    {re.escape(key)}:\s*(.+)$", block, re.MULTILINE)
    return match.group(1).strip().strip("\"'") if match else ""


def _block_environment(block: str) -> dict[str, str]:
    match = re.search(
        r"^    environment:\n(?P<body>(?:      .*\n)+)", block, re.MULTILINE
    )
    if not match:
        return {}
    environment: dict[str, str] = {}
    for line in match.group("body").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        environment[key.strip()] = value.strip().strip("\"'")
    return environment


def _compose_views_from_text(text: str) -> dict[str, dict]:
    views: dict[str, dict] = {}
    for name in ZONE_IPC_SERVICES:
        block = _service_block(text, name)
        if block is None:
            continue
        views[name] = {
            "group_add": set(_block_list(block, "group_add")),
            "user": _block_scalar(block, "user"),
            "volumes": _block_list(block, "volumes"),
            "environment": _block_environment(block),
        }
    return views


def _compose_views_from_yaml(data: dict) -> dict[str, dict]:
    views: dict[str, dict] = {}
    services = data.get("services") or {}
    for name in ZONE_IPC_SERVICES:
        service = services.get(name)
        if not isinstance(service, dict):
            continue
        views[name] = {
            "group_add": {str(value) for value in (service.get("group_add") or [])},
            "user": str(service.get("user") or ""),
            "volumes": [str(value) for value in (service.get("volumes") or [])],
            "environment": {
                str(key): str(value)
                for key, value in (service.get("environment") or {}).items()
            },
        }
    return views


def _non_root_user(user: str) -> bool:
    user = user.strip().strip("\"'")
    if not user:
        return False
    uid = user.split(":", 1)[0].strip()
    return uid not in {"", "0", "root"}


def _parse_allowed_inbound_callers(text: str):
    """Extract {zone: {callers}} from `allowed_inbound_callers` in lib.rs."""
    match = re.search(
        r"pub const fn allowed_inbound_callers\(zone: ZoneId\) -> &'static \[ZoneId\] \{"
        r"(?P<body>.*?)\n\}",
        text,
        re.DOTALL,
    )
    if not match:
        return None

    def snake(name: str) -> str:
        return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()

    matrix: dict[str, set[str]] = {}
    for arm in re.finditer(
        r"ZoneId::(\w+)\s*=>\s*&\[(.*?)\]", match.group("body"), re.DOTALL
    ):
        matrix[snake(arm.group(1))] = {
            snake(name) for name in re.findall(r"ZoneId::(\w+)", arm.group(2))
        }
    return matrix or None


def check_zone_ipc() -> list[str]:
    """Static guard for the v2 zone-IPC group, socket and peer-UID wiring."""
    errors: list[str] = []

    dockerfile = read(DOCKERFILE)
    for needle, message in {
        "groupadd -g 10010 creg-ipc": "Dockerfile must create the shared creg-ipc group (GID 10010)",
        "install -d -m 3770 -o 0 -g 10010 /run/creg-ipc": (
            "Dockerfile must create /run/creg-ipc as root:creg-ipc mode 3770 "
            "so Docker copy-up does the right thing on a clean host"
        ),
    }.items():
        if needle not in dockerfile:
            errors.append(message)
    for line in dockerfile.splitlines():
        if "mkdir -p" in line and "/run/creg-ipc" in line:
            errors.append(
                "Dockerfile must not create /run/creg-ipc with mkdir -p "
                "(it would be root:root 0755 in the volume)"
            )

    text = read(COMPOSE_V2)
    data = _load_compose()
    views = (
        _compose_views_from_yaml(data)
        if data is not None
        else _compose_views_from_text(text)
    )

    for name, expected in ZONE_IPC_EXPECTED.items():
        view = views.get(name)
        if view is None:
            errors.append(f"compose has no {name} service")
            continue
        if "10010" not in view["group_add"]:
            errors.append(f"{name} must join the shared creg-ipc group 10010")
        if view["group_add"] != expected["group_add"]:
            errors.append(
                f"{name} group_add must be {sorted(expected['group_add'])}, "
                f"got {sorted(view['group_add'])}"
            )
        if not _non_root_user(view["user"]):
            errors.append(f"{name} must run as a non-root user, got {view['user']!r}")
        if not any(
            volume.startswith("creg_zone_ipc:") and "/run/creg-ipc" in volume
            for volume in view["volumes"]
        ):
            errors.append(f"{name} must mount creg_zone_ipc at /run/creg-ipc")

        environment = view["environment"]
        for key, expected_key in (
            ("CREG_ZONE_IPC_PEER_UIDS", "peer_uids"),
            ("CREG_ZONE_IPC_SERVER_UIDS", "server_uids"),
        ):
            raw = environment.get(key)
            parsed = _zone_uid_pairs(raw, f"{name} {key}", errors)
            if parsed != expected[expected_key]:
                errors.append(
                    f"{name} {key} must be {expected[expected_key]}, got {parsed}"
                )
            if raw and "operator=" in str(raw).replace(" ", ""):
                errors.append(f"{name} {key} must not admit the operator zone")

    parsed_matrix = _parse_allowed_inbound_callers(read(ZONE_IPC_LIB))
    if parsed_matrix is None:
        errors.append(
            "cannot parse allowed_inbound_callers from crates/zone-ipc/src/lib.rs"
        )
    elif parsed_matrix != ZONE_IPC_LINK_MATRIX:
        errors.append(
            "zone3 profiles link matrix has drifted from zone-ipc "
            f"allowed_inbound_callers: script {ZONE_IPC_LINK_MATRIX}, "
            f"lib.rs {parsed_matrix}"
        )

    return errors


CHECKS = (
    ("zone3 seccomp profile", check_seccomp),
    ("zone3 AppArmor profile", check_apparmor),
    ("validator-v2 compose", check_compose_v2),
    ("validator-v2 zone IPC", check_zone_ipc),
    ("validator-v1 compose", check_v1_compose),
    ("sandboxd Dockerfile", check_dockerfile),
    ("launch scripts", check_launch_scripts),
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit a machine-readable report")
    parser.add_argument("--quiet", action="store_true", help="only print failures")
    args = parser.parse_args()

    results = []
    for name, check in CHECKS:
        try:
            errors = check()
        except Exception as exc:  # noqa: BLE001 - one broken file must not hide the rest
            errors = [f"check failed: {exc}"]
        results.append({"check": name, "ok": not errors, "errors": errors})

    ok = all(item["ok"] for item in results)
    if args.json:
        print(json.dumps({"ok": ok, "results": results}, indent=2))
    else:
        for item in results:
            if item["ok"]:
                if not args.quiet:
                    print(f"PASS  {item['check']}")
            else:
                print(f"FAIL  {item['check']}")
                for error in item["errors"]:
                    print(f"      - {error}")
        print("zone3 deployment profiles: PASS" if ok else "zone3 deployment profiles: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
