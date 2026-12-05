#!/usr/bin/env python3
"""Tests for config/sandbox/rootfs-digests.py (the image build's digest step)."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "config" / "sandbox" / "rootfs-digests.py"
spec = importlib.util.spec_from_file_location("rootfs_digests", SCRIPT)
digests = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(digests)


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = digests.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class RootfsDigestTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        for eco in digests.ECOSYSTEMS:
            base = self.root / eco
            (base / "usr" / "bin").mkdir(parents=True)
            (base / "pkg").mkdir()
            (base / "usr" / "bin" / "tool").write_bytes(f"{eco} tool\n".encode())
            (base / "pkg" / "package.tar.gz").write_bytes(b"")

    def tearDown(self):
        manifest = self.root / digests.MANIFEST_NAME
        if manifest.exists():
            os.chmod(manifest, 0o644)
        self._tmp.cleanup()

    def test_write_then_verify_passes(self):
        code, out, err = run("write", str(self.root))
        self.assertEqual(code, 0, err)
        self.assertIn("ROOTFS-DIGESTS-WRITTEN", out)
        manifest = json.loads((self.root / digests.MANIFEST_NAME).read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(sorted(manifest["ecosystems"]), sorted(digests.ECOSYSTEMS))
        for eco in digests.ECOSYSTEMS:
            self.assertEqual(manifest["ecosystems"][eco]["file_count"], 2)
            self.assertEqual(manifest["ecosystems"][eco]["base_image"], f"creg-rootfs-{eco}:pinned")
        code, out, err = run("verify", str(self.root))
        self.assertEqual(code, 0, err)
        self.assertIn("ROOTFS-DIGESTS-VERIFIED", out)
        self.assertFalse((self.root / (digests.MANIFEST_NAME + ".tmp")).exists())

    @unittest.skipUnless(os.name == "posix", "mode bits are POSIX-only")
    def test_manifest_is_read_only(self):
        self.assertEqual(run("write", str(self.root))[0], 0)
        mode = stat.S_IMODE(os.stat(self.root / digests.MANIFEST_NAME).st_mode)
        self.assertEqual(mode, 0o444)

    def test_manifest_format_is_stable(self):
        self.assertEqual(run("write", str(self.root))[0], 0)
        raw = (self.root / digests.MANIFEST_NAME).read_text(encoding="utf-8")
        manifest = json.loads(raw)
        self.assertEqual(raw, json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    def test_tree_digest_follows_the_v2_line_format(self):
        eco_dir = self.root / "npm"
        lines = []
        for rel in ("pkg", "pkg/package.tar.gz", "usr", "usr/bin", "usr/bin/tool"):
            st = os.lstat(eco_dir / rel)
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISDIR(st.st_mode):
                lines.append(f"d {mode:04o} {rel}\n")
            else:
                data = (eco_dir / rel).read_bytes()
                lines.append(f"f {mode:04o} {rel} {len(data)} {hashlib.sha256(data).hexdigest()}\n")
        expected = hashlib.sha256(
            b"CREG-ROOTFS-TREE-V2\n" + "".join(lines).encode("utf-8")
        ).hexdigest()
        self.assertEqual(digests.tree_digest(str(eco_dir)), (expected, 2))

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs POSIX symlinks")
    def test_symlinks_are_hashed_not_followed(self):
        eco_dir = self.root / "npm"
        before = digests.tree_digest(str(eco_dir))
        os.symlink("/etc", eco_dir / "usr" / "etc-link")
        after = digests.tree_digest(str(eco_dir))
        self.assertNotEqual(before[0], after[0])
        self.assertEqual(after[1], before[1])

    def test_verify_fails_when_manifest_is_missing(self):
        code, out, err = run("verify", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("ROOTFS-DIGESTS-MISSING", err)
        self.assertNotIn("VERIFIED", out)

    def test_verify_fails_when_manifest_is_empty(self):
        (self.root / digests.MANIFEST_NAME).write_text("", encoding="utf-8")
        code, _, err = run("verify", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("ROOTFS-DIGESTS-MISSING", err)

    def test_verify_fails_when_manifest_is_not_json(self):
        (self.root / digests.MANIFEST_NAME).write_text("{not json", encoding="utf-8")
        code, _, err = run("verify", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("ROOTFS-DIGESTS-CORRUPT", err)

    def test_verify_fails_when_an_ecosystem_is_unpinned(self):
        self.assertEqual(run("write", str(self.root))[0], 0)
        path = self.root / digests.MANIFEST_NAME
        manifest = json.loads(path.read_text(encoding="utf-8"))
        del manifest["ecosystems"]["maven"]
        os.chmod(path, 0o644)
        path.write_text(json.dumps(manifest), encoding="utf-8")
        code, _, err = run("verify", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("no pin for maven", err)

    def test_verify_fails_when_the_tree_changes(self):
        self.assertEqual(run("write", str(self.root))[0], 0)
        (self.root / "pip" / "usr" / "bin" / "tool").write_bytes(b"tampered\n")
        code, _, err = run("verify", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("ROOTFS-DIGESTS-MISMATCH: pip", err)

    def test_verify_fails_on_zero_file_count(self):
        self.assertEqual(run("write", str(self.root))[0], 0)
        path = self.root / digests.MANIFEST_NAME
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["ecosystems"]["npm"]["file_count"] = 0
        os.chmod(path, 0o644)
        path.write_text(json.dumps(manifest), encoding="utf-8")
        code, _, err = run("verify", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("file_count", err)

    def test_write_fails_when_an_ecosystem_tree_is_missing(self):
        shutil.rmtree(self.root / "cargo")
        code, _, err = run("write", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("ROOTFS-DIGESTS-TREE-MISSING", err)
        self.assertFalse((self.root / digests.MANIFEST_NAME).exists())

    def test_write_fails_on_an_empty_ecosystem_tree(self):
        for rel in ("usr/bin/tool", "pkg/package.tar.gz"):
            (self.root / "rubygems" / rel).unlink()
        code, _, err = run("write", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("rubygems file_count", err)


if __name__ == "__main__":
    unittest.main()
