#!/usr/bin/env python3
"""Regression tests for the static Zone 3 deployment-profile checks."""

import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "verify-zone3-profiles.py"
spec = importlib.util.spec_from_file_location("verify_zone3_profiles", SCRIPT)
verify = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(verify)


class Zone3ProfileTests(unittest.TestCase):
    def test_every_static_check_passes_on_the_shipped_tree(self):
        for name, check in verify.CHECKS:
            with self.subTest(check=name):
                self.assertEqual(check(), [], f"{name} failed")

    def test_unconditional_rules_ignore_cap_gated_entries(self):
        profile = {
            "syscalls": [
                {"names": ["mount", "bpf"], "action": "SCMP_ACT_ALLOW"},
                {
                    "names": ["perf_event_open"],
                    "action": "SCMP_ACT_ALLOW",
                    "includes": {"caps": ["CAP_SYS_ADMIN"]},
                },
                {"names": ["reboot"], "action": "SCMP_ACT_ERRNO"},
            ]
        }
        allowed = verify.unconditional_allow_rules(profile)
        self.assertIn("mount", allowed)
        self.assertIn("bpf", allowed)
        self.assertNotIn("perf_event_open", allowed)
        self.assertNotIn("reboot", allowed)

    def test_required_syscalls_are_present(self):
        self.assertTrue({"clone", "clone3", "mount", "unshare"} <= verify.REQUIRED_ALLOWED)

    def _base_profile(self):
        return {
            "defaultAction": "SCMP_ACT_ERRNO",
            "archMap": [{"architecture": "SCMP_ARCH_X86_64"}],
            "syscalls": [
                {"names": sorted(verify.REQUIRED_ALLOWED), "action": "SCMP_ACT_ALLOW"}
            ],
        }

    def test_errno_rule_overriding_an_unconditional_allow_is_rejected(self):
        profile = self._base_profile()
        profile["syscalls"].append(
            {
                "names": ["clone3"],
                "action": "SCMP_ACT_ERRNO",
                "errnoRet": 38,
                "excludes": {"caps": ["CAP_SYS_ADMIN"]},
            }
        )
        errors = verify.seccomp_errors(profile)
        self.assertTrue(
            any("also denies required syscalls: clone3" in error for error in errors),
            errors,
        )

    def test_min_kernel_only_ptrace_allow_is_rejected(self):
        profile = self._base_profile()
        profile["syscalls"].append(
            {
                "names": ["ptrace"],
                "action": "SCMP_ACT_ALLOW",
                "includes": {"minKernel": "4.8"},
            }
        )
        errors = verify.seccomp_errors(profile)
        self.assertTrue(any("dangerous syscalls" in error and "ptrace" in error for error in errors), errors)

    def test_cap_gated_ptrace_allow_is_accepted(self):
        profile = self._base_profile()
        profile["syscalls"].append(
            {
                "names": ["ptrace"],
                "action": "SCMP_ACT_ALLOW",
                "includes": {"caps": ["CAP_SYS_PTRACE"]},
            }
        )
        self.assertEqual(verify.seccomp_errors(profile), [])


if __name__ == "__main__":
    unittest.main()
