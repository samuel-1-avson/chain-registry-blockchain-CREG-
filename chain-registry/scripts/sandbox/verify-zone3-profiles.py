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
NSJAIL_CFG = BASE / "config" / "sandbox" / "nsjail-seccomp.cfg"
APPARMOR = BASE / "config" / "sandbox" / "zone3-apparmor.profile"
COMPOSE_V2 = BASE / "docker-compose.validator-v2.yml"
COMPOSE_V1 = BASE / "docker-compose.validator.yml"
COMPOSE_TWO_CONTAINER = BASE / "docker-compose.validator-two-container.yml"
FIRECRACKER_OVERRIDE = BASE / "docker-compose.validator-v2.firecracker.yml"
DOCKERFILE = BASE / "Dockerfile"
ROOTFS_DIGESTS = BASE / "config" / "sandbox" / "rootfs-digests.py"
NSJAIL_RS = BASE / "crates" / "validator" / "src" / "kernel_sandbox" / "nsjail.rs"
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

# Docker's default MaskedPaths under /proc (moby daemon/oci_linux.go). The
# jail re-applies the same list because creg-sandboxd runs with
# systempaths=unconfined, so the container-level masks are gone.
DOCKER_MASKED_PROC = (
    "acpi",
    "asound",
    "interrupts",
    "kcore",
    "keys",
    "latency_stats",
    "sched_debug",
    "scsi",
    "timer_list",
    "timer_stats",
)
DOCKER_MASKED_PROC_DIRS = {"acpi", "asound", "scsi"}

# Docker's ReadonlyPaths under /proc (moby oci_linux.go). Normally they are
# mounted read-only over the container's procfs; systempaths=unconfined drops
# those mounts for the sandbox, so the AppArmor profile must deny the writes.
DOCKER_READONLY_PROC = ("bus", "fs", "irq")
SYSTEMPATHS = "systempaths=unconfined"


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


def _strip_cfg_comments(text: str) -> str:
    """Drop protobuf-text comments; no string value in this cfg has a '#'."""
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def _cfg_value(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


CFG_FIELD = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*?)\s*$", re.MULTILINE)
CFG_MOUNT = re.compile(r"mount\s*\{([^}]*)\}", re.DOTALL)


def parse_nsjail_mounts(text: str) -> list[dict[str, str]]:
    """Config `mount { ... }` blocks, in file order, as raw field maps."""
    return [
        {key: value for key, value in CFG_FIELD.findall(body)}
        for body in CFG_MOUNT.findall(_strip_cfg_comments(text))
    ]


def nsjail_proc_errors(text: str) -> list[str]:
    """The jail must mount its own /proc explicitly and re-apply Docker's masks.

    nsjail 3.4 appends its built-in procfs mount after every config and
    command-line mount, so `mount_proc: true` would hide any mask written
    here. With `mount_proc: false` the explicit /proc entry is the jail's only
    procfs, and the masks that follow it survive.
    """
    errors: list[str] = []
    stripped = _strip_cfg_comments(text)
    mount_proc = re.findall(r"^\s*mount_proc\s*:\s*(\w+)", stripped, re.MULTILINE)
    if mount_proc != ["false"]:
        errors.append(
            "nsjail cfg must set exactly one `mount_proc: false` "
            "(nsjail appends its own procfs mount after all other mounts)"
        )
    mounts = parse_nsjail_mounts(stripped)
    proc_index: int | None = None
    for index, mount in enumerate(mounts):
        if (
            _cfg_value(mount.get("dst")) == "/proc"
            and _cfg_value(mount.get("fstype")) == "proc"
        ):
            if proc_index is not None:
                errors.append("nsjail cfg must mount /proc exactly once")
            proc_index = index
    if proc_index is None:
        errors.append('nsjail cfg must mount /proc explicitly (dst "/proc", fstype "proc")')
    else:
        proc = mounts[proc_index]
        if proc.get("rw") == "true":
            errors.append("nsjail cfg must mount /proc read-only")
        if proc.get("mandatory") == "false":
            errors.append(
                "nsjail cfg /proc mount must be mandatory so a host that cannot "
                "mount it fails closed"
            )

    for name in DOCKER_MASKED_PROC:
        dst = f"/proc/{name}"
        found = [
            (index, mount)
            for index, mount in enumerate(mounts)
            if _cfg_value(mount.get("dst")) == dst
        ]
        if not found:
            errors.append(f"nsjail cfg must mask Docker's {dst} inside the jail")
            continue
        index, mount = found[0]
        if proc_index is not None and index < proc_index:
            errors.append(f"nsjail cfg {dst} mask must come after the /proc mount")
        if mount.get("rw") == "true":
            errors.append(f"nsjail cfg {dst} mask must be read-only")
        if name in DOCKER_MASKED_PROC_DIRS:
            if _cfg_value(mount.get("fstype")) != "tmpfs":
                errors.append(f"nsjail cfg {dst} must be masked with a tmpfs")
            if _cfg_value(mount.get("options")) == "size=0":
                errors.append(f"nsjail cfg {dst} tmpfs must not use size=0 (that means unlimited)")
        elif mount.get("is_bind") != "true" or _cfg_value(mount.get("src")) != "/dev/null":
            errors.append(f"nsjail cfg {dst} must be a /dev/null bind")
        if name == "interrupts" and mount.get("mandatory") == "false":
            errors.append(
                "nsjail cfg /proc/interrupts mask must be mandatory "
                "(the file exists on every kernel)"
            )
    return errors


def check_nsjail_proc() -> list[str]:
    try:
        text = read(NSJAIL_CFG)
    except OSError as exc:
        return [f"{NSJAIL_CFG.name}: {exc}"]
    return nsjail_proc_errors(text)


def nsjail_dev_errors(text: str) -> list[str]:
    """The jail must bind the container's /dev directory, not single devices.

    A device node bound on its own into the jail's user namespace cannot be
    opened for writing: the bind is rw and the node is 0666, yet open returns
    EACCES (P4 run 6 measured this on /dev/null and on a second bind of the
    same device at /tmp/null2, while a rw bind of a regular file worked and a
    whole-directory bind of /dev worked). Package lifecycle scripts redirect to
    /dev/null constantly, and the failed redirect is reported as
    SB-INSTALL-FAILED for a benign install.

    Binding the directory keeps the container's whole device set and the
    fd/stdout/stderr symlinks, and Docker's /dev is root-owned 0755, so the
    jail cannot create or rename nodes there.
    """
    errors: list[str] = []
    mounts = parse_nsjail_mounts(text)

    def find(dst: str):
        for index, mount in enumerate(mounts):
            if _cfg_value(mount.get("dst")) == dst:
                return index, mount
        return None, None

    dev_index, dev = find("/dev")
    if dev is None:
        errors.append('nsjail cfg must bind the container /dev (dst "/dev")')
    else:
        if dev.get("is_bind") != "true" or _cfg_value(dev.get("src")) != "/dev":
            errors.append("nsjail cfg /dev must be a bind of the container /dev")
        if dev.get("rw") != "true":
            errors.append(
                "nsjail cfg /dev bind must be rw (package code writes /dev/null)"
            )

    shm_index, shm = find("/dev/shm")
    if shm is None:
        errors.append(
            "nsjail cfg must shadow the bound /dev/shm with a private tmpfs"
        )
    else:
        if _cfg_value(shm.get("fstype")) != "tmpfs":
            errors.append("nsjail cfg /dev/shm must be a private tmpfs")
        if shm.get("rw") != "true":
            errors.append("nsjail cfg /dev/shm must be writable (POSIX shm)")
        if dev_index is not None and shm_index < dev_index:
            errors.append("nsjail cfg /dev/shm must come after the /dev bind")
    for mount in mounts:
        if _cfg_value(mount.get("dst")) == "/dev/null":
            errors.append(
                "nsjail cfg must not bind /dev/null on its own: a single device "
                "bind is unusable in the jail's user namespace (open returns "
                "EACCES); bind /dev instead"
            )
            break
    return errors


def check_nsjail_dev() -> list[str]:
    try:
        text = read(NSJAIL_CFG)
    except OSError as exc:
        return [f"{NSJAIL_CFG.name}: {exc}"]
    return nsjail_dev_errors(text)


PROC_DENY_RULE = re.compile(
    r"^\s*deny\s+@\{PROC\}/(?P<path>\S+)\s+(?P<perms>[a-z]+)\s*,",
    re.MULTILINE,
)


def apparmor_proc_mask_errors(text: str) -> list[str]:
    """Docker's masked /proc paths must also be denied at the LSM layer."""
    errors: list[str] = []
    rules = [
        (match.group("path"), match.group("perms"))
        for match in PROC_DENY_RULE.finditer(text)
    ]
    for name in DOCKER_MASKED_PROC:
        if name == "kcore":
            # Covered by the pre-existing `deny @{PROC}/kcore rwklx,` rule.
            continue
        covered = any(
            "r" in perms
            and re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", path)
            for path, perms in rules
        )
        if not covered:
            errors.append(f"AppArmor profile must deny reads of Docker's masked /proc/{name}")
    for name in DOCKER_READONLY_PROC:
        covered = any(
            "w" in perms
            and re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", path)
            for path, perms in rules
        )
        if not covered:
            errors.append(
                f"AppArmor profile must deny writes to Docker's read-only /proc/{name}"
            )
    return errors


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
    errors.extend(apparmor_proc_mask_errors(text))
    return errors


def _load_compose(path: Path = COMPOSE_V2):
    try:
        import yaml  # type: ignore
    except ImportError:
        return None
    return yaml.safe_load(read(path))


SYSTEMPATHS_ITEM = re.compile(r"^\s*-\s*systempaths=unconfined\s*$", re.MULTILINE)


def systempaths_yaml_errors(services: dict) -> list[str]:
    """Only creg-sandboxd may relax Docker's masked paths."""
    errors: list[str] = []
    sandbox = services.get("creg-sandboxd")
    if not isinstance(sandbox, dict):
        return ["compose has no creg-sandboxd service"]
    if SYSTEMPATHS not in " ".join(sandbox.get("security_opt") or []):
        errors.append(
            "sandboxd must set systempaths=unconfined so nsjail can mount the jail's /proc"
        )
    for name, service in services.items():
        if name == "creg-sandboxd" or not isinstance(service, dict):
            continue
        if SYSTEMPATHS in " ".join(service.get("security_opt") or []):
            errors.append(f"only creg-sandboxd may set {SYSTEMPATHS} (found on {name})")
    return errors


def systempaths_fallback_errors(text: str) -> list[str]:
    """Dependency-free equivalent of systempaths_yaml_errors (no PyYAML)."""
    errors: list[str] = []
    block_match = re.search(
        r"^  creg-sandboxd:\n(?P<body>(?:    .*\n|\n)+)", text, re.MULTILINE
    )
    if not block_match:
        return ["cannot locate creg-sandboxd service"]
    body = block_match.group("body")
    if not SYSTEMPATHS_ITEM.search(body):
        errors.append(
            "sandboxd must set systempaths=unconfined so nsjail can mount the jail's /proc"
        )
    # A comment that mentions the option is not a list item and does not
    # count; only a real `- systempaths=unconfined` entry matches.
    outside = text.replace(body, "", 1)
    if SYSTEMPATHS_ITEM.search(outside):
        errors.append(f"only creg-sandboxd may set {SYSTEMPATHS}")
    return errors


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
        errors.extend(systempaths_fallback_errors(text))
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
    errors.extend(systempaths_yaml_errors(services))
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


# A Dockerfile heredoc opener at the end of a line (`<<EOF`, `<<-'PY'`, ...).
HEREDOC_OPENER = re.compile(r"<<-?\s*([\"']?)[A-Za-z_][A-Za-z0-9_]*\1\s*$")
DIGEST_WRITE = "RUN python3 /usr/local/lib/creg/rootfs-digests.py write /rootfs-out"
DIGEST_VERIFY = "RUN python3 /usr/local/lib/creg/rootfs-digests.py verify /rootfs-out"


def logical_instructions(dockerfile: str) -> list[tuple[int, str]]:
    """(first line number, text) per instruction, joining `\\` continuations."""
    out: list[tuple[int, str]] = []
    start, parts = 0, []
    for number, line in enumerate(dockerfile.splitlines(), start=1):
        if not parts and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if not parts:
            start = number
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            parts.append(stripped[:-1])
            continue
        parts.append(stripped)
        out.append((start, " ".join(part.strip() for part in parts)))
        parts = []
    if parts:
        out.append((start, " ".join(part.strip() for part in parts)))
    return out


def rootfs_digest_build_errors(dockerfile: str) -> list[str]:
    """The rootfs digest manifest must be produced and verified on any builder,
    and must come out the same on every clean build.

    The legacy (non-BuildKit) builder drops RUN heredoc bodies silently and
    rejects wildcard COPY sources that match nothing, so neither may return.
    A `pip install` that compiles bytecode writes .pyc files carrying the
    install-time source mtime, so the pip tree digest, and every binary that
    embeds the manifest, changed on each clean build.
    """
    errors: list[str] = []
    for number, text in logical_instructions(dockerfile):
        if re.match(r"^RUN\b", text) and re.search(r"\bpip3?\s+install\b|-m\s+pip\s+install\b", text):
            if "--no-compile" not in text:
                errors.append(
                    f"Dockerfile line {number}: pip install without --no-compile "
                    "(.pyc files embed install-time mtimes, so the rootfs digest is not reproducible)"
                )
    for number, line in enumerate(dockerfile.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        if HEREDOC_OPENER.search(line):
            errors.append(
                f"Dockerfile line {number}: heredoc in a build step "
                "(the legacy builder drops its body without an error)"
            )
        if re.match(r"^\s*COPY\b", line) and re.search(r"BUILD-SOURCE-\S*\*", line):
            errors.append(
                f"Dockerfile line {number}: optional wildcard COPY of build provenance "
                "(the legacy builder fails when nothing matches)"
            )
    if "COPY config/sandbox/rootfs-digests.py /usr/local/lib/creg/rootfs-digests.py" not in dockerfile:
        errors.append("rootfs-bundle must copy the committed digest generator")
    lines = [line.strip() for line in dockerfile.splitlines()]
    try:
        write_at = lines.index(DIGEST_WRITE)
        verify_at = lines.index(DIGEST_VERIFY)
    except ValueError:
        errors.append(
            "rootfs-bundle must run the digest generator's write and verify steps "
            "as separate RUN instructions"
        )
    else:
        if verify_at <= write_at:
            errors.append("rootfs-bundle must verify the digest manifest after writing it")
    return errors


def check_rootfs_digest_build() -> list[str]:
    errors = rootfs_digest_build_errors(read(DOCKERFILE))
    try:
        generator = read(ROOTFS_DIGESTS)
    except OSError as exc:
        return errors + [f"missing digest generator: {exc}"]
    # The generator and the runtime verifier must hash the same tree format.
    header = "CREG-ROOTFS-TREE-V2"
    if header not in generator:
        errors.append(f"{ROOTFS_DIGESTS.name} must hash {header}")
    if header not in read(NSJAIL_RS):
        errors.append(f"{NSJAIL_RS.name} no longer verifies {header}")
    return errors


# Where the node image keeps its digest-pinned rootfs (Dockerfile, node-runtime).
IMAGE_ROOTFS = "/app/config/sandbox/rootfs"


def _mount_target(volume: object) -> str:
    """Container path of one compose volume entry (short or long form)."""
    if isinstance(volume, dict):
        return str(volume.get("target") or "")
    # Drop a trailing `:ro`-style mode, then take the part after the last colon,
    # so `${DIR:-./data}:/data:ro` still resolves to /data.
    return re.sub(r":[A-Za-z,]+$", "", str(volume)).rsplit(":", 1)[-1]


def _mount_views_from_yaml(data: dict) -> dict[str, dict]:
    return {
        name: {
            "entrypoint": str(service.get("entrypoint") or ""),
            "targets": [_mount_target(v) for v in (service.get("volumes") or [])],
        }
        for name, service in (data.get("services") or {}).items()
        if isinstance(service, dict)
    }


def _mount_views_from_text(text: str) -> dict[str, dict]:
    """Dependency-free equivalent of _mount_views_from_yaml (no PyYAML).

    It does not resolve anchors, so volumes merged from an `x-` block are only
    seen on the YAML path.
    """
    # Comments between list items would otherwise end the list early.
    text = re.sub(r"^\s*#.*\n", "", text, flags=re.MULTILINE)
    text = re.sub(r"[ \t]+#.*$", "", text, flags=re.MULTILINE)
    _, _, services = text.partition("\nservices:\n")
    views: dict[str, dict] = {}
    for name in re.findall(r"^  ([A-Za-z0-9_.-]+):$", services, re.MULTILINE):
        block = _service_block(services, name) or ""
        targets = [_mount_target(v) for v in _block_list(block, "volumes")]
        targets += re.findall(r"^\s+target:\s*[\"']?(/[^\s\"']*)", block, re.MULTILINE)
        views[name] = {"entrypoint": _block_scalar(block, "entrypoint"), "targets": targets}
    return views


def rootfs_mount_errors(label: str, views: dict[str, dict]) -> list[str]:
    """No node service may mount a volume over the image's rootfs.

    A mount on the rootfs or on any parent directory hides it. The host has no
    copy, so the sandbox self-test fails with KB-ROOTFS-DIGEST-MISMATCH and the
    validator executes no packages.
    """
    errors: list[str] = []
    for name, view in views.items():
        # Other binaries in the same image (relayer, faucet, ...) run no sandbox.
        if view["entrypoint"] and not re.search(r"creg-(node|sandboxd)", view["entrypoint"]):
            continue
        for target in view["targets"]:
            if target and f"{IMAGE_ROOTFS}/".startswith(target.rstrip("/") + "/"):
                errors.append(
                    f"{label}: {name} mounts over {target}, which hides the image's "
                    f"sandbox rootfs at {IMAGE_ROOTFS}"
                )
    return errors


def check_rootfs_mounts() -> list[str]:
    errors: list[str] = []
    if f"/rootfs-out {IMAGE_ROOTFS}" not in read(DOCKERFILE):
        errors.append(f"Dockerfile no longer ships the sandbox rootfs at {IMAGE_ROOTFS}")
    paths = [
        path
        for folder in (BASE, BASE / "testnet", BASE / "testnet" / "bootstrap")
        for path in sorted(folder.glob("docker-compose*.yml"))
    ]
    if not paths:
        errors.append("found no compose files to check")
    for path in paths:
        data = _load_compose(path)
        views = (
            _mount_views_from_yaml(data)
            if data is not None
            else _mount_views_from_text(read(path))
        )
        errors.extend(rootfs_mount_errors(path.relative_to(BASE).as_posix(), views))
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
    "creg-operator",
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
# The operator sidecar is opt-in (compose profile `operator`), but the wiring
# is static: UID 10005 is the only principal any zone admits as `operator`.
ZONE_IPC_EXPECTED = {
    "creg-gateway": {
        "group_add": {"10010"},
        "peer_uids": {"operator": {"10005"}},
        "server_uids": {"consensus": {"10002"}},
    },
    "creg-consensusd": {
        "group_add": {"200000", "10010"},
        "peer_uids": {"gateway": {"10001"}, "operator": {"10005"}},
        "server_uids": {
            "sandbox": {"${CREG_SANDBOX_UID:-200000}"},
            "agent_runner": {"10004"},
        },
    },
    "creg-sandboxd": {
        "group_add": {"200000", "10010"},
        "peer_uids": {
            "consensus": {"10002"},
            "agent_runner": {"10004"},
            "operator": {"10005"},
        },
        "server_uids": None,
    },
    "creg-agent-runner": {
        "group_add": {"10010"},
        "peer_uids": {"consensus": {"10002"}, "operator": {"10005"}},
        "server_uids": {"sandbox": {"${CREG_SANDBOX_UID:-200000}"}},
    },
    "creg-operator": {
        "group_add": {"10010"},
        "peer_uids": None,
        "server_uids": {
            "gateway": {"10001"},
            "consensus": {"10002"},
            "sandbox": {"${CREG_SANDBOX_UID:-200000}"},
            "agent_runner": {"10004"},
        },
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


def zone_ipc_dockerfile_errors(dockerfile: str) -> list[str]:
    """The image must create the shared group and the 3770 IPC directory."""
    errors: list[str] = []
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
    return errors


def zone_ipc_compose_errors(views: dict[str, dict]) -> list[str]:
    """Each zone must join group 10010 and carry the exact peer-UID wiring.

    `views` is the normalised per-service view produced by either compose
    parser, so this runs unchanged on the PyYAML path and the fallback path.
    """
    errors: list[str] = []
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
                admitted = _zone_uid_pairs(raw, f"{name} {key}", []) or {}
                if admitted.get("operator") != {"10005"}:
                    errors.append(
                        f"{name} {key} may admit the operator only as 10005, "
                        f"got {sorted(admitted.get('operator') or [])}"
                    )
    return errors


def zone_ipc_link_matrix_errors(parsed_matrix) -> list[str]:
    """The script's link matrix must equal `allowed_inbound_callers` in lib.rs."""
    if parsed_matrix is None:
        return ["cannot parse allowed_inbound_callers from crates/zone-ipc/src/lib.rs"]
    if parsed_matrix != ZONE_IPC_LINK_MATRIX:
        return [
            "zone3 profiles link matrix has drifted from zone-ipc "
            f"allowed_inbound_callers: script {ZONE_IPC_LINK_MATRIX}, "
            f"lib.rs {parsed_matrix}"
        ]
    return []


def zone_ipc_link_key_errors(views: dict[str, dict]) -> list[str]:
    """Each zone may declare link keys only for links it takes part in.

    Every zone can derive every link key from the shared token, so the kernel
    peer UID is the only boundary left. Naming the per-link keys in the compose
    and giving each zone only its own makes a key stolen from one zone useless
    on links that zone does not own; zone-ipc loads them through
    `ZoneKeyring::from_env_for_zone` and still falls back to the token when a
    zone has none set.
    """
    errors: list[str] = []
    service_to_zone = {
        "creg-gateway": "gateway",
        "creg-consensusd": "consensus",
        "creg-sandboxd": "sandbox",
        "creg-agent-runner": "agent_runner",
        "creg-operator": "operator",
    }
    deployed = set(service_to_zone.values())
    for name in ZONE_IPC_EXPECTED:
        view = views.get(name)
        zone = service_to_zone.get(name)
        if view is None or zone is None:
            continue
        inbound = ZONE_IPC_LINK_MATRIX.get(zone, set()) & deployed
        outbound = {
            target
            for target, callers in ZONE_IPC_LINK_MATRIX.items()
            if zone in callers
        } & deployed
        wanted = {f"CREG_ZONE_LINK_KEY_{caller.upper()}_TO_{zone.upper()}" for caller in inbound}
        wanted |= {
            f"CREG_ZONE_LINK_KEY_{zone.upper()}_TO_{target.upper()}" for target in outbound
        }
        declared = {
            key for key in view["environment"] if key.startswith("CREG_ZONE_LINK_KEY_")
        }
        if declared != wanted:
            errors.append(
                f"{name} link keys must be {sorted(wanted) or 'none'}, "
                f"got {sorted(declared) or 'none'}"
            )
        for key in sorted(wanted):
            value = view["environment"].get(key, "")
            if f"${{{key}" not in value:
                errors.append(
                    f"{name} {key} must come from the environment, not a literal"
                )
    return errors


def check_zone_ipc_link_keys() -> list[str]:
    text = read(COMPOSE_V2)
    data = _load_compose()
    views = (
        _compose_views_from_yaml(data)
        if data is not None
        else _compose_views_from_text(text)
    )
    return zone_ipc_link_key_errors(views)


def check_zone_ipc() -> list[str]:
    """Static guard for the v2 zone-IPC group, socket and peer-UID wiring."""
    errors = zone_ipc_dockerfile_errors(read(DOCKERFILE))

    text = read(COMPOSE_V2)
    data = _load_compose()
    views = (
        _compose_views_from_yaml(data)
        if data is not None
        else _compose_views_from_text(text)
    )
    errors.extend(zone_ipc_compose_errors(views))
    errors.extend(
        zone_ipc_link_matrix_errors(_parse_allowed_inbound_callers(read(ZONE_IPC_LIB)))
    )
    return errors


# Isolation settings the two-container sandbox must share with v2, where they
# were tested on Ubuntu kernels.
SANDBOX_ISOLATION_SCALARS = ("user", "read_only", "network_mode", "pids_limit", "mem_limit", "cpus")
SANDBOX_ISOLATION_LISTS = ("group_add", "cap_drop", "security_opt", "tmpfs")
SANDBOX_LINK_KEY = "CREG_ZONE_LINK_KEY_CONSENSUS_TO_SANDBOX"
SANDBOX_SHARED_VOLUMES = {
    "creg_zone_ipc:/run/creg-ipc:rw",
    "creg_sandbox_inbox:/var/lib/creg-sandbox/inbox:rw",
}


def _without_comments(text: str) -> str:
    text = re.sub(r"^\s*#.*\n", "", text, flags=re.MULTILINE)
    return re.sub(r"[ \t]+#.*$", "", text, flags=re.MULTILINE)


def two_container_errors(text: str, v2_text: str) -> list[str]:
    """`creg-node` with its keys in one container, package code in the other."""
    text, v2_text = _without_comments(text), _without_comments(v2_text)
    node = _service_block(text, "validator")
    sandbox = _service_block(text, "creg-sandboxd")
    v2_sandbox = _service_block(v2_text, "creg-sandboxd")
    if node is None or sandbox is None or v2_sandbox is None:
        return ["cannot locate the validator and creg-sandboxd services"]

    errors: list[str] = []
    for key in SANDBOX_ISOLATION_SCALARS:
        if _block_scalar(sandbox, key) != _block_scalar(v2_sandbox, key):
            errors.append(f"creg-sandboxd {key} must match docker-compose.validator-v2.yml")
    for key in SANDBOX_ISOLATION_LISTS:
        if _block_list(sandbox, key) != _block_list(v2_sandbox, key):
            errors.append(f"creg-sandboxd {key} must match docker-compose.validator-v2.yml")
    for name, block in (("validator", node), ("creg-sandboxd", sandbox)):
        for key in ("privileged", "cap_add", "devices", "env_file", "pid", "ipc", "extends"):
            if re.search(rf"^    {key}:", block, re.MULTILINE):
                errors.append(f"{name} must not set {key}")

    # The sandbox container runs hostile code: one link key, nothing else.
    sandbox_env = _block_environment(sandbox)
    secrets = {
        key
        for key in sandbox_env
        if re.search(r"KEY|TOKEN|SECRET|PASSWORD|PG_URL|ETH_RPC", key)
    }
    if secrets != {SANDBOX_LINK_KEY}:
        errors.append(f"creg-sandboxd may hold only {SANDBOX_LINK_KEY}, got {sorted(secrets)}")
    if sandbox_env.get("CREG_ZONE_IPC_PEER_UIDS") != "consensus=10002":
        errors.append("creg-sandboxd must accept requests from the validator UID 10002 only")
    if set(_block_list(sandbox, "volumes")) != SANDBOX_SHARED_VOLUMES:
        errors.append(f"creg-sandboxd must mount only {sorted(SANDBOX_SHARED_VOLUMES)}")

    if _block_scalar(node, "user") != "10002:10002":
        errors.append("validator must run as the fixed UID 10002 that creg-sandboxd accepts")
    if set(_block_list(node, "group_add")) != {"200000", "10010"}:
        errors.append("validator must join the inbox group 200000 and the IPC group 10010")
    if _block_scalar(node, "read_only") != "true" or _block_list(node, "cap_drop") != ["ALL"]:
        errors.append("validator must be read-only and drop all capabilities")
    if _block_list(node, "security_opt") != ["no-new-privileges:true"]:
        errors.append("validator must keep Docker's default seccomp, AppArmor and /proc masks")
    if not SANDBOX_SHARED_VOLUMES <= set(_block_list(node, "volumes")):
        errors.append("validator must mount the zone IPC and sandbox inbox volumes")

    node_env = _block_environment(node)
    for key, value in {
        "CREG_SANDBOX_BACKEND": "zone3",
        "CREG_PUBLIC_VALIDATOR": "true",
        "CREG_SANDBOX_IPC_ADDR": "unix:///run/creg-ipc/sandbox.sock",
        "CREG_SANDBOX_INBOX_DIR": "/var/lib/creg-sandbox/inbox",
        "CREG_ZONE_IPC_SERVER_UIDS": "sandbox=${CREG_SANDBOX_UID:-200000}",
    }.items():
        if node_env.get(key) != value:
            errors.append(f"validator {key} must be {value}, got {node_env.get(key)!r}")
    for key in ("CREG_SANDBOX_IPC_ADDR", "CREG_SANDBOX_INBOX_DIR"):
        if sandbox_env.get(key) != node_env.get(key):
            errors.append(f"{key} must be the same in both containers")
    for name, value in (
        ("validator CREG_SANDBOX_LINK_KEY", node_env.get("CREG_SANDBOX_LINK_KEY", "")),
        (f"creg-sandboxd {SANDBOX_LINK_KEY}", sandbox_env.get(SANDBOX_LINK_KEY, "")),
    ):
        if not value.startswith(f"${{{SANDBOX_LINK_KEY}:?"):
            errors.append(f"{name} must be a required variable, not a literal or a default")
    return errors


def check_two_container() -> list[str]:
    return two_container_errors(read(COMPOSE_TWO_CONTAINER), read(COMPOSE_V2))


CHECKS = (
    ("zone3 seccomp profile", check_seccomp),
    ("nsjail /proc mounts", check_nsjail_proc),
    ("nsjail /dev mounts", check_nsjail_dev),
    ("zone3 AppArmor profile", check_apparmor),
    ("validator-v2 compose", check_compose_v2),
    ("validator-v2 zone IPC", check_zone_ipc),
    ("validator-v2 zone link keys", check_zone_ipc_link_keys),
    ("two-container validator compose", check_two_container),
    ("validator-v1 compose", check_v1_compose),
    ("sandboxd Dockerfile", check_dockerfile),
    ("rootfs digest build", check_rootfs_digest_build),
    ("rootfs not hidden by mounts", check_rootfs_mounts),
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
