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

    def test_dockerfile_heredoc_is_rejected(self):
        shipped = verify.read(verify.DOCKERFILE)
        regressed = shipped.replace(
            verify.DIGEST_WRITE,
            "RUN ROOTFS_DIR=/rootfs-out python3 - <<'PY'\nimport json\nPY",
        )
        errors = verify.rootfs_digest_build_errors(regressed)
        self.assertTrue(any("heredoc" in error for error in errors), errors)
        self.assertTrue(any("write and verify" in error for error in errors), errors)

    def test_unquoted_and_dash_heredocs_are_rejected(self):
        for opener in ("RUN cat > /x <<EOF", "RUN sh <<-SCRIPT", 'RUN python3 - <<"PY"'):
            with self.subTest(opener=opener):
                self.assertTrue(verify.HEREDOC_OPENER.search(opener), opener)
        self.assertIsNone(verify.HEREDOC_OPENER.search("RUN echo $((1 << 2))"))

    def test_optional_wildcard_provenance_copy_is_rejected(self):
        shipped = verify.read(verify.DOCKERFILE)
        regressed = shipped.replace(
            "COPY BUILD-SOURCE-MANIFEST.json BUILD-SOURCE-FILES.sha256 ./",
            "COPY BUILD-SOURCE-MANIFEST.json* BUILD-SOURCE-FILES.sha256* ./",
        )
        self.assertNotEqual(shipped, regressed)
        errors = verify.rootfs_digest_build_errors(regressed)
        self.assertTrue(any("wildcard COPY" in error for error in errors), errors)

    def test_verify_step_must_follow_write(self):
        shipped = verify.read(verify.DOCKERFILE)
        swapped = (
            shipped.replace(verify.DIGEST_WRITE, "@@WRITE@@")
            .replace(verify.DIGEST_VERIFY, verify.DIGEST_WRITE)
            .replace("@@WRITE@@", verify.DIGEST_VERIFY)
        )
        errors = verify.rootfs_digest_build_errors(swapped)
        self.assertIn("rootfs-bundle must verify the digest manifest after writing it", errors)

    def test_pip_install_must_not_compile_bytecode(self):
        shipped = verify.read(verify.DOCKERFILE)
        self.assertIn("--no-compile", shipped)
        regressed = shipped.replace("--no-compile ", "")
        self.assertNotEqual(shipped, regressed)
        errors = verify.rootfs_digest_build_errors(regressed)
        self.assertTrue(any("pip install without --no-compile" in error for error in errors), errors)

    def test_pip_flag_on_a_continuation_line_is_accepted(self):
        dockerfile = (
            "FROM python:3.12-alpine AS rootfs-pip\n"
            "# pip install in a comment is ignored\n"
            "RUN python3 -m pip install \\\n"
            "    --no-cache-dir --no-compile \\\n"
            "    setuptools==75.8.0\n"
            "RUN pip3 install wheel==0.45.1\n"
        )
        pip_errors = [e for e in verify.rootfs_digest_build_errors(dockerfile) if "pip install" in e]
        self.assertEqual(pip_errors, [
            "Dockerfile line 6: pip install without --no-compile "
            "(.pyc files embed install-time mtimes, so the rootfs digest is not reproducible)"
        ])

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
