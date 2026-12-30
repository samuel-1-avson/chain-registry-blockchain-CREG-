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

    # ── nsjail /dev mount (P4 run 6: benign installs) ───────────────────

    def test_dev_must_be_a_rw_directory_bind(self):
        shipped = self._shipped_cfg()
        self.assertEqual(verify.nsjail_dev_errors(shipped), [])
        block = self._mount(shipped, "/dev").group(0)
        self.assertIn("rw: true", block)
        regressed = shipped.replace(block, block.replace("rw: true", "rw: false"))
        self.assertNotEqual(shipped, regressed)
        errors = verify.nsjail_dev_errors(regressed)
        self.assertTrue(any("/dev bind must be rw" in e for e in errors), errors)

    def test_per_device_null_bind_is_rejected(self):
        shipped = self._shipped_cfg()
        block = self._mount(shipped, "/dev").group(0)
        extra = (
            "\nmount {\n"
            '    src: "/dev/null"\n'
            '    dst: "/dev/null"\n'
            "    is_bind: true\n"
            "    rw: true\n"
            "}\n"
        )
        regressed = shipped.replace(block, block + extra)
        self.assertNotEqual(shipped, regressed)
        errors = verify.nsjail_dev_errors(regressed)
        self.assertTrue(
            any("must not bind /dev/null on its own" in e for e in errors), errors
        )

    def test_missing_dev_bind_is_rejected(self):
        regressed = self._without_mount(self._shipped_cfg(), "/dev")
        errors = verify.nsjail_dev_errors(regressed)
        self.assertTrue(any("must bind the container /dev" in e for e in errors), errors)

    def test_bound_dev_shm_must_be_shadowed(self):
        shipped = self._shipped_cfg()
        block = self._mount(shipped, "/dev/shm").group(0)
        self.assertIn("tmpfs", block)
        regressed = shipped.replace(block, block.replace("rw: true", "rw: false"))
        errors = verify.nsjail_dev_errors(regressed)
        self.assertTrue(any("/dev/shm must be writable" in e for e in errors), errors)
        missing = self._without_mount(shipped, "/dev/shm")
        errors = verify.nsjail_dev_errors(missing)
        self.assertTrue(any("shadow the bound /dev/shm" in e for e in errors), errors)

    def test_apparmor_must_deny_docker_readonly_proc_writes(self):
        shipped = verify.read(verify.APPARMOR)
        self.assertEqual(verify.apparmor_proc_mask_errors(shipped), [])
        regressed = shipped.replace("  deny @{PROC}/{bus,fs,irq}/** w,\n", "")
        self.assertNotEqual(shipped, regressed)
        errors = verify.apparmor_proc_mask_errors(regressed)
        for name in ("bus", "fs", "irq"):
            self.assertTrue(
                any(f"read-only /proc/{name}" in error for error in errors), errors
            )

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


class ZoneIpcWiringTests(unittest.TestCase):
    """Negative tests for `check_zone_ipc` and its pure helpers (P4 blocker 4a)."""

    def _compose(self) -> str:
        return verify.read(verify.COMPOSE_V2)

    def _view_pairs(self, text: str):
        """The same compose text through both parse paths.

        The PyYAML path is only added when the import works, so this suite also
        runs on a host without PyYAML — then the dependency-free path is the
        only one, which is exactly what the verifier falls back to there.
        """
        pairs = [("fallback", verify._compose_views_from_text(text))]
        try:
            import yaml  # type: ignore
        except ImportError:
            return pairs
        pairs.append(("yaml", verify._compose_views_from_yaml(yaml.safe_load(text))))
        return pairs

    def _assert_compose_rejected(self, regressed: str, needle: str) -> None:
        self.assertNotEqual(regressed, self._compose(), "the mutation did not apply")
        for path, views in self._view_pairs(regressed):
            with self.subTest(path=path):
                errors = verify.zone_ipc_compose_errors(views)
                self.assertTrue(any(needle in error for error in errors), errors)

    def test_shipped_compose_declares_per_zone_link_keys(self):
        for path, views in self._view_pairs(self._compose()):
            with self.subTest(path=path):
                self.assertEqual(verify.zone_ipc_link_key_errors(views), [])

    def test_a_foreign_link_key_on_a_zone_is_rejected(self):
        old = '''      CREG_ZONE_LINK_KEY_GATEWAY_TO_CONSENSUS: ${CREG_ZONE_LINK_KEY_GATEWAY_TO_CONSENSUS:-}
'''
        new = old + '''      CREG_ZONE_LINK_KEY_CONSENSUS_TO_SANDBOX: ${CREG_ZONE_LINK_KEY_CONSENSUS_TO_SANDBOX:-}
'''
        text = self._compose().replace(old, new, 1)
        self.assertNotEqual(text, self._compose())
        for path, views in self._view_pairs(text):
            with self.subTest(path=path):
                errors = verify.zone_ipc_link_key_errors(views)
                self.assertTrue(
                    any("creg-gateway link keys must be" in error for error in errors), errors
                )

    def test_a_missing_link_key_on_a_zone_is_rejected(self):
        old = '''      CREG_ZONE_LINK_KEY_AGENT_RUNNER_TO_SANDBOX: ${CREG_ZONE_LINK_KEY_AGENT_RUNNER_TO_SANDBOX:-}
'''
        text = self._compose().replace(old, "", 1)
        self.assertNotEqual(text, self._compose())
        for path, views in self._view_pairs(text):
            with self.subTest(path=path):
                errors = verify.zone_ipc_link_key_errors(views)
                self.assertTrue(
                    any("creg-sandboxd link keys must be" in error for error in errors), errors
                )

    def test_a_literal_link_key_is_rejected(self):
        text = self._compose().replace(
            "${CREG_ZONE_LINK_KEY_GATEWAY_TO_CONSENSUS:-}", "ab" * 32, 1
        )
        self.assertNotEqual(text, self._compose())
        for path, views in self._view_pairs(text):
            with self.subTest(path=path):
                errors = verify.zone_ipc_link_key_errors(views)
                self.assertTrue(
                    any("must come from the environment, not a literal" in error for error in errors),
                    errors,
                )

    def test_shipped_dockerfile_and_compose_are_clean_on_both_paths(self):
        self.assertEqual(
            verify.zone_ipc_dockerfile_errors(verify.read(verify.DOCKERFILE)), []
        )
        for path, views in self._view_pairs(self._compose()):
            with self.subTest(path=path):
                self.assertEqual(verify.zone_ipc_compose_errors(views), [])

    def test_ipc_directory_mode_is_checked(self):
        dockerfile = verify.read(verify.DOCKERFILE)
        regressed = dockerfile.replace(
            "install -d -m 3770 -o 0 -g 10010 /run/creg-ipc",
            "install -d -m 2770 -o 0 -g 10010 /run/creg-ipc",
        )
        self.assertNotEqual(dockerfile, regressed)
        errors = verify.zone_ipc_dockerfile_errors(regressed)
        self.assertTrue(any("mode 3770" in error for error in errors), errors)

    def test_mkdir_p_for_the_ipc_directory_is_rejected(self):
        dockerfile = verify.read(verify.DOCKERFILE)
        regressed = dockerfile.replace(
            "mkdir -p /app /data", "mkdir -p /run/creg-ipc /app /data"
        )
        self.assertNotEqual(dockerfile, regressed)
        errors = verify.zone_ipc_dockerfile_errors(regressed)
        self.assertTrue(any("with mkdir -p" in error for error in errors), errors)

    def test_service_without_the_shared_group_is_rejected(self):
        regressed = self._compose().replace(
            '    group_add:\n      - "200000"\n      - "10010"\n'
            "    read_only: true\n    network_mode: none\n",
            '    group_add:\n      - "200000"\n'
            "    read_only: true\n    network_mode: none\n",
        )
        self._assert_compose_rejected(
            regressed, "creg-sandboxd must join the shared creg-ipc group 10010"
        )

    def test_root_user_is_rejected(self):
        regressed = self._compose().replace(
            '    user: "10004:10004"', '    user: "0:0"'
        )
        self._assert_compose_rejected(
            regressed, "creg-agent-runner must run as a non-root user"
        )

    def test_unlisted_caller_on_sandboxd_is_rejected(self):
        regressed = self._compose().replace(
            '      CREG_ZONE_IPC_PEER_UIDS: "consensus=10002,agent_runner=10004,operator=10005"',
            '      CREG_ZONE_IPC_PEER_UIDS: "consensus=10002,agent_runner=10004,operator=10005,gateway=10001"',
        )
        self._assert_compose_rejected(
            regressed, "creg-sandboxd CREG_ZONE_IPC_PEER_UIDS must be"
        )

    def test_operator_admission_must_be_uid_10005(self):
        regressed = self._compose().replace(
            '      CREG_ZONE_IPC_PEER_UIDS: "gateway=10001,operator=10005"',
            '      CREG_ZONE_IPC_PEER_UIDS: "gateway=10001,operator=10004"',
        )
        self._assert_compose_rejected(
            regressed,
            "creg-consensusd CREG_ZONE_IPC_PEER_UIDS may admit the operator only as 10005",
        )

    def test_hard_coded_sandbox_uid_breaks_the_rollback(self):
        regressed = self._compose().replace(
            '      CREG_ZONE_IPC_SERVER_UIDS: "sandbox=${CREG_SANDBOX_UID:-200000}"',
            '      CREG_ZONE_IPC_SERVER_UIDS: "sandbox=10003"',
        )
        self._assert_compose_rejected(
            regressed, "creg-agent-runner CREG_ZONE_IPC_SERVER_UIDS must be"
        )

    def test_service_without_the_ipc_volume_is_rejected(self):
        for path, views in self._view_pairs(self._compose()):
            with self.subTest(path=path):
                views["creg-gateway"]["volumes"] = [
                    volume
                    for volume in views["creg-gateway"]["volumes"]
                    if "creg_zone_ipc:" not in volume
                ]
                errors = verify.zone_ipc_compose_errors(views)
                self.assertTrue(
                    any(
                        "creg-gateway must mount creg_zone_ipc" in error
                        for error in errors
                    ),
                    errors,
                )

    def test_missing_zone_service_is_rejected(self):
        for path, views in self._view_pairs(self._compose()):
            with self.subTest(path=path):
                views.pop("creg-consensusd")
                errors = verify.zone_ipc_compose_errors(views)
                self.assertTrue(
                    any("compose has no creg-consensusd service" in error for error in errors),
                    errors,
                )

    def test_link_matrix_matches_allowed_inbound_callers(self):
        self.assertEqual(
            verify.zone_ipc_link_matrix_errors(
                verify._parse_allowed_inbound_callers(verify.read(verify.ZONE_IPC_LIB))
            ),
            [],
        )

    def test_link_matrix_drift_from_lib_rs_is_rejected(self):
        lib_rs = verify.read(verify.ZONE_IPC_LIB)
        regressed = lib_rs.replace(
            "ZoneId::Sandbox => &[ZoneId::AgentRunner, ZoneId::Consensus, ZoneId::Operator]",
            "ZoneId::Sandbox => &[ZoneId::Consensus, ZoneId::Operator]",
        )
        self.assertNotEqual(lib_rs, regressed)
        errors = verify.zone_ipc_link_matrix_errors(
            verify._parse_allowed_inbound_callers(regressed)
        )
        self.assertTrue(any("has drifted" in error for error in errors), errors)

    def test_a_stale_matrix_constant_is_rejected(self):
        drifted = dict(verify.ZONE_IPC_LINK_MATRIX)
        drifted["sandbox"] = {"consensus", "operator"}
        errors = verify.zone_ipc_link_matrix_errors(drifted)
        self.assertTrue(any("has drifted" in error for error in errors), errors)


class TwoContainerTests(unittest.TestCase):
    """The keys and the package code must stay in separate containers."""

    def _errors(self, service: str = "", old: str = "", new: str = "") -> list[str]:
        text = verify.read(verify.COMPOSE_TWO_CONTAINER)
        if service:
            head, marker, tail = text.partition(f"\n  {service}:\n")
            self.assertIn(old, tail, "the mutation did not apply")
            text = head + marker + tail.replace(old, new, 1)
        return verify.two_container_errors(text, verify.read(verify.COMPOSE_V2))

    def test_shipped_file_is_accepted(self):
        self.assertEqual(self._errors(), [])

    def test_drift_is_rejected(self):
        env = "    environment:\n"
        link = "${CREG_ZONE_LINK_KEY_CONSENSUS_TO_SANDBOX:?set it to the output of openssl rand -hex 32}"
        for service, old, new, needle in (
            ("creg-sandboxd", "    network_mode: none\n", "", "network_mode must match"),
            ("creg-sandboxd", "      - systempaths=unconfined\n", "", "security_opt must match"),
            ("creg-sandboxd", "    read_only: true\n", "    read_only: false\n", "read_only must match"),
            ("creg-sandboxd", "    read_only: true\n", "    read_only: true\n    privileged: true\n", "must not set privileged"),
            ("creg-sandboxd", env, env + "      CREG_VALIDATOR_KEY: ${CREG_VALIDATOR_KEY}\n", "may hold only"),
            ("creg-sandboxd", env, env + "      CREG_ZONE_IPC_TOKEN: ${CREG_ZONE_IPC_TOKEN}\n", "may hold only"),
            ("creg-sandboxd", '"consensus=10002"', '"consensus=10002,operator=10005"', "UID 10002 only"),
            ("creg-sandboxd", "    volumes:\n", "    volumes:\n      - validator-data:/data\n", "must mount only"),
            ("creg-sandboxd", link, "00" * 32, "required variable"),
            ("validator", link, "${CREG_ZONE_LINK_KEY_CONSENSUS_TO_SANDBOX:-}", "required variable"),
            ("validator", 'user: "10002:10002"', 'user: "0:0"', "fixed UID 10002"),
            ("validator", '      - "200000"\n', "", "inbox group 200000"),
            ("validator", "      - no-new-privileges:true\n", "      - no-new-privileges:true\n      - systempaths=unconfined\n", "/proc masks"),
            ("validator", "CREG_SANDBOX_BACKEND: zone3", "CREG_SANDBOX_BACKEND: in-process", "CREG_SANDBOX_BACKEND must be"),
            ("validator", 'CREG_PUBLIC_VALIDATOR: "true"', 'CREG_PUBLIC_VALIDATOR: "false"', "CREG_PUBLIC_VALIDATOR must be"),
            ("validator", "      - creg_sandbox_inbox:/var/lib/creg-sandbox/inbox:rw\n", "", "inbox volumes"),
        ):
            with self.subTest(service=service, needle=needle, new=new):
                errors = self._errors(service, old, new)
                self.assertTrue(any(needle in error for error in errors), errors)


class RootfsMountTests(unittest.TestCase):
    """A volume over the image's rootfs leaves the validator without a sandbox."""

    def _errors(self, text: str) -> dict[str, list[str]]:
        """Findings per parse path; the YAML path is skipped without PyYAML."""
        found = {
            "fallback": verify.rootfs_mount_errors("t.yml", verify._mount_views_from_text(text))
        }
        try:
            import yaml  # type: ignore
        except ImportError:
            return found
        found["yaml"] = verify.rootfs_mount_errors(
            "t.yml", verify._mount_views_from_yaml(yaml.safe_load(text))
        )
        return found

    def _compose(self, volumes: str, entrypoint: str = "") -> str:
        return (
            "name: t\n\nservices:\n  node:\n    image: chain-registry-app:latest\n"
            f"{entrypoint}    volumes:\n      - node-data:/data\n{volumes}"
            "    restart: unless-stopped\n\nvolumes:\n  node-data:\n"
        )

    def _assert_rejected(self, text: str, target: str) -> None:
        for path, errors in self._errors(text).items():
            with self.subTest(path=path):
                self.assertEqual(len(errors), 1, errors)
                self.assertIn(f"node mounts over {target}, which hides", errors[0])

    def _assert_accepted(self, text: str) -> None:
        for path, errors in self._errors(text).items():
            with self.subTest(path=path):
                self.assertEqual(errors, [])

    def test_removed_mounts_are_rejected_in_the_shipped_files(self):
        for name, service, mount in (
            ("docker-compose.yml", "node", "./config/sandbox:/app/config/sandbox:ro"),
            ("docker-compose.validator.yml", "validator", "./config/sandbox:/app/config/sandbox:ro"),
            ("docker-compose.prod.yml", "node", "./config:/app/config:ro"),
        ):
            with self.subTest(file=name):
                shipped = verify.read(verify.BASE / name)
                head, marker, tail = shipped.partition(f"\n  {service}:\n")
                self.assertTrue(marker)
                regressed = head + marker + tail.replace(
                    "    volumes:\n", f"    volumes:\n      - {mount}\n", 1
                )
                for path, errors in self._errors(regressed).items():
                    with self.subTest(path=path):
                        self.assertEqual(len(errors), 1, errors)
                        self.assertIn(f"{service} mounts over", errors[0])
                for path, errors in self._errors(shipped).items():
                    with self.subTest(path=path, tree="shipped"):
                        self.assertEqual(errors, [])

    def test_every_parent_and_the_rootfs_itself_are_rejected(self):
        for target in ("/app", "/app/config", "/app/config/", "/app/config/sandbox", verify.IMAGE_ROOTFS):
            with self.subTest(target=target):
                self._assert_rejected(self._compose(f"      - ./x:{target}:ro\n"), target)

    def test_mount_after_a_comment_and_with_a_default_is_rejected(self):
        self._assert_rejected(
            self._compose("      # a note\n      - ${DIR:-./config}:/app/config:ro  # why\n"),
            "/app/config",
        )

    def test_long_form_mount_is_rejected(self):
        self._assert_rejected(
            self._compose(
                "      - type: bind\n        source: ./config\n        target: /app/config\n"
            ),
            "/app/config",
        )

    def test_single_files_and_siblings_are_accepted(self):
        self._assert_accepted(
            self._compose(
                "      - ./config/sandbox/nsjail-seccomp.cfg:/app/config/sandbox/nsjail-seccomp.cfg:ro\n"
                "      - ./rules:/app/rules:ro\n"
                "      - ./x:/app/config/sandbox-notes:ro\n"
            )
        )

    def test_only_services_that_run_the_node_are_checked(self):
        mount = "      - ./config:/app/config:ro\n"
        self._assert_accepted(self._compose(mount, '    entrypoint: ["/app/creg-relayer"]\n'))
        self._assert_rejected(
            self._compose(mount, '    entrypoint: ["/app/creg-node-supervisor"]\n'), "/app/config"
        )


if __name__ == "__main__":
    unittest.main()
