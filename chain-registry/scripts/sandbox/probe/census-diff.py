#!/usr/bin/env python3
"""Diff an strace -c census against the nsjail seccomp config (P1-01 / SBX-07).

Usage: census-diff.py <strace-c.txt> <nsjail-seccomp.cfg>
Prints observed / missing-from-allowlist / killed / allowed-unused sets.
strace (glibc) names are mapped to the Kafel spellings used in the config.
"""
import re
import sys

KAFEL = {
    "stat": "newstat", "fstat": "newfstat", "lstat": "newlstat",
    "uname": "newuname", "sendfile": "sendfile64", "umount2": "umount",
    "statx": "SYSCALL[332]", "clone3": "SYSCALL[435]",
    "faccessat2": "SYSCALL[439]", "pidfd_open": "SYSCALL[434]",
    "close_range": "SYSCALL[436]", "rseq": "SYSCALL[334]",
    "futex_waitv": "SYSCALL[449]", "io_uring_setup": "SYSCALL[425]",
    "io_uring_enter": "SYSCALL[426]", "io_uring_register": "SYSCALL[427]",
}


def parse_census(path):
    seen = set()
    for line in open(path, errors="replace"):
        parts = line.split()
        # strace -c rows: %time seconds usecs/call calls [errors] syscall
        if len(parts) >= 5 and parts[0][:1].isdigit() and parts[-1] not in ("total", "syscall"):
            seen.add(parts[-1])
    return seen


def parse_cfg(path):
    allow, kill = set(), set()
    for line in open(path, errors="replace"):
        m = re.search(r'seccomp_string:\s*"(ALLOW|KILL|ERRNO\(\d+\))\s*\{([^}]*)\}"', line)
        if not m:
            continue
        names = {n.strip() for n in m.group(2).split(",") if n.strip()}
        (kill if m.group(1) == "KILL" else allow).update(names)
    return allow, kill


def main():
    observed = {KAFEL.get(n, n) for n in parse_census(sys.argv[1])}
    allow, kill = parse_cfg(sys.argv[2])
    missing = sorted(n for n in observed if n not in allow and n not in kill)
    killed = sorted(n for n in observed if n in kill)
    unused = sorted(n for n in allow if n not in observed)
    print(f"observed {len(observed)} syscalls; allowlist {len(allow)}; kill-list {len(kill)}")
    print("missing (observed, neither allowed nor explicitly killed -> DEFAULT KILL): " + (", ".join(missing) or "none"))
    print("killed (observed and on KILL list): " + (", ".join(killed) or "none"))
    print(f"extra (allowed but not observed in this run): {len(unused)}: " + ", ".join(unused[:40]))


if __name__ == "__main__":
    main()
