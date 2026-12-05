#!/usr/bin/env python3
"""Regression tests for the static Zone 3 deployment-profile checks."""

import importlib.util
import re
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

    # ── nsjail /proc mounts (P4 blocker 4b) ─────────────────────────────

    def _shipped_cfg(self):
        return verify.read(verify.NSJAIL_CFG)

    @staticmethod
    def _mounts_for(text, dst):
        return [
            match
            for match in re.finditer(r"mount \{[^}]*\}", text)
            if f'dst: "{dst}"' in match.group(0)
        ]

    def _mount(self, text, dst):
        matches = self._mounts_for(text, dst)
        self.assertEqual(len(matches), 1, f"expected one mount for {dst}, got {len(matches)}")
        return matches[0]

    def _without_mount(self, text, dst):
        match = self._mount(text, dst)
        return text[: match.start()] + text[match.end() :]

    def _move_mount_before(self, text, dst, anchor_dst):
        match = self._mount(text, dst)
        block = match.group(0)
        text = text[: match.start()] + text[match.end() :]
        anchor = self._mount(text, anchor_dst)
        return text[: anchor.start()] + block + "\n" + text[anchor.start() :]

    def test_mount_proc_true_is_rejected(self):
        regressed = self._shipped_cfg().replace("mount_proc: false", "mount_proc: true")
        errors = verify.nsjail_proc_errors(regressed)
        self.assertTrue(any("mount_proc: false" in error for error in errors), errors)

    def test_missing_explicit_proc_mount_is_rejected(self):
        regressed = self._without_mount(self._shipped_cfg(), "/proc")
        errors = verify.nsjail_proc_errors(regressed)
        self.assertTrue(any("mount /proc explicitly" in error for error in errors), errors)

    def test_mask_before_the_proc_mount_is_rejected(self):
        regressed = self._move_mount_before(self._shipped_cfg(), "/proc/interrupts", "/proc")
        errors = verify.nsjail_proc_errors(regressed)
        self.assertTrue(
            any("/proc/interrupts mask must come after the /proc mount" in error for error in errors),
            errors,
        )

    def test_missing_interrupts_mask_is_rejected(self):
        regressed = self._without_mount(self._shipped_cfg(), "/proc/interrupts")
        errors = verify.nsjail_proc_errors(regressed)
        self.assertTrue(
            any("must mask Docker's /proc/interrupts" in error for error in errors), errors
        )

    def test_interrupts_mask_must_be_mandatory(self):
        regressed = self._shipped_cfg().replace(
            '    dst: "/proc/interrupts"\n    is_bind: true\n    rw: false\n    is_dir: false\n}',
            '    dst: "/proc/interrupts"\n    is_bind: true\n    rw: false\n'
            "    is_dir: false\n    mandatory: false\n}",
        )
        self.assertIn("mandatory: false", regressed)
        errors = verify.nsjail_proc_errors(regressed)
        self.assertTrue(
            any("/proc/interrupts mask must be mandatory" in error for error in errors), errors
        )

    def test_writable_proc_mask_is_rejected(self):
        regressed = self._shipped_cfg().replace(
            '    dst: "/proc/kcore"\n    is_bind: true\n    rw: false',
            '    dst: "/proc/kcore"\n    is_bind: true\n    rw: true',
        )
        errors = verify.nsjail_proc_errors(regressed)
        self.assertTrue(any("/proc/kcore mask must be read-only" in error for error in errors), errors)

    def test_systempaths_on_another_service_is_rejected(self):
        services = {
            "creg-sandboxd": {
                "security_opt": ["no-new-privileges:true", "systempaths=unconfined"]
            },
            "creg-consensusd": {
                "security_opt": ["no-new-privileges:true", "systempaths=unconfined"]
            },
        }
        errors = verify.systempaths_yaml_errors(services)
        self.assertTrue(any("found on creg-consensusd" in error for error in errors), errors)

    def test_sandboxd_without_systempaths_unconfined_is_rejected(self):
        services = {"creg-sandboxd": {"security_opt": ["no-new-privileges:true"]}}
        errors = verify.systempaths_yaml_errors(services)
        self.assertTrue(
            any("sandboxd must set systempaths=unconfined" in error for error in errors), errors
        )

    def test_comment_mentioning_systempaths_does_not_count(self):
        text = (
            "services:\n"
            "  creg-sandboxd:\n"
            '    user: "200000:200000"\n'
            "    security_opt:\n"
            "      - no-new-privileges:true\n"
            "      # - systempaths=unconfined\n"
            "  creg-consensusd:\n"
            "    # - systempaths=unconfined\n"
            "    security_opt:\n"
            "      - no-new-privileges:true\n"
        )
        errors = verify.systempaths_fallback_errors(text)
        self.assertTrue(
            any("sandboxd must set systempaths=unconfined" in error for error in errors), errors
        )
        self.assertFalse(any("only creg-sandboxd" in error for error in errors), errors)

    def test_compose_fallback_accepts_the_shipped_file(self):
        self.assertEqual(
            verify.systempaths_fallback_errors(verify.read(verify.COMPOSE_V2)), []
        )

    def test_apparmor_without_the_new_proc_denies_is_rejected(self):
        profile = verify.read(verify.APPARMOR)
        regressed = "\n".join(
            line
            for line in profile.splitlines()
            if "deny @{PROC}/{interrupts" not in line and "deny @{PROC}/{acpi" not in line
        )
        self.assertNotEqual(profile, regressed)
        errors = verify.apparmor_proc_mask_errors(regressed)
        self.assertTrue(any("/proc/interrupts" in error for error in errors), errors)
        self.assertTrue(any("/proc/acpi" in error for error in errors), errors)

    def test_apparmor_proc_denies_cover_the_masked_list(self):
        self.assertEqual(
            verify.apparmor_proc_mask_errors(verify.read(verify.APPARMOR)), []
        )


if __name__ == "__main__":
    unittest.main()
