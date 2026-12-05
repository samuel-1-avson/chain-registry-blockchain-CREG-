#!/usr/bin/env python3
"""Write and verify the sandbox rootfs digest manifest (CREG-ROOTFS-TREE-V2).

The Dockerfile `rootfs-bundle` stage runs this twice, as separate steps:

    python3 rootfs-digests.py write  /rootfs-out
    python3 rootfs-digests.py verify /rootfs-out

`write` hashes each ecosystem tree under the root and writes
`<root>/rootfs-digests.json` (mode 0444). `verify` reads the manifest back from
the committed layer and exits non-zero unless it exists, parses, pins every
ecosystem with a well-formed digest and a non-zero file count, and matches a
fresh hash of the tree.

The tree hash must stay byte-identical to `rootfs_tree_entries` (V2) in
crates/validator/src/kernel_sandbox/nsjail.rs, which re-verifies the same
manifest before every jail run.

This is a committed script rather than a `RUN python3 - <<'PY'` heredoc on
purpose: the legacy (non-BuildKit) Docker builder drops RUN heredoc bodies
without an error, so the step ran an empty program, exited 0 and wrote no
manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys

ECOSYSTEMS = ("npm", "pip", "cargo", "rubygems", "maven")
MANIFEST_NAME = "rootfs-digests.json"
SCHEMA_VERSION = 2
TREE_HEADER = b"CREG-ROOTFS-TREE-V2\n"
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


class DigestError(Exception):
    """A manifest problem that must fail the build."""


def _raise(err: OSError) -> None:
    # os.walk skips unreadable directories by default; a skipped directory
    # would silently change the digest, so treat it as fatal.
    raise err


def tree_digest(eco_dir: str) -> tuple[str, int]:
    """Return (sha256 hex, regular-file count) for one ecosystem tree."""
    if not os.path.isdir(eco_dir) or os.path.islink(eco_dir):
        raise DigestError(f"ROOTFS-DIGESTS-TREE-MISSING: '{eco_dir}' is not a directory")
    entries = []
    for cur, dirs, files in os.walk(eco_dir, followlinks=False, onerror=_raise):
        rel_cur = os.path.relpath(cur, eco_dir).replace("\\", "/")
        for d in dirs:
            p = os.path.join(cur, d)
            rel = d if rel_cur == "." else f"{rel_cur}/{d}"
            entries.append((rel, p))
        for f in files:
            p = os.path.join(cur, f)
            rel = f if rel_cur == "." else f"{rel_cur}/{f}"
            entries.append((rel, p))
    entries.sort(key=lambda x: x[0])
    h = hashlib.sha256()
    h.update(TREE_HEADER)
    reg_count = 0
    for rel, p in entries:
        st = os.lstat(p)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            target = os.readlink(p).replace("\\", "/")
            h.update(f"l {mode:04o} {rel} {target}\n".encode("utf-8"))
        elif stat.S_ISDIR(st.st_mode):
            h.update(f"d {mode:04o} {rel}\n".encode("utf-8"))
        elif stat.S_ISREG(st.st_mode):
            reg_count += 1
            fh = hashlib.sha256()
            size = 0
            with open(p, "rb") as fp:
                while True:
                    chunk = fp.read(65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    fh.update(chunk)
            h.update(f"f {mode:04o} {rel} {size} {fh.hexdigest()}\n".encode("utf-8"))
        elif stat.S_ISFIFO(st.st_mode):
            h.update(f"p {mode:04o} {rel}\n".encode("utf-8"))
        elif stat.S_ISSOCK(st.st_mode):
            h.update(f"s {mode:04o} {rel}\n".encode("utf-8"))
        elif stat.S_ISCHR(st.st_mode):
            h.update(f"c {mode:04o} {rel} {st.st_rdev}\n".encode("utf-8"))
        elif stat.S_ISBLK(st.st_mode):
            h.update(f"b {mode:04o} {rel} {st.st_rdev}\n".encode("utf-8"))
    return h.hexdigest(), reg_count


def build_manifest(root: str) -> dict:
    manifest: dict = {"schema_version": SCHEMA_VERSION, "ecosystems": {}}
    for eco in ECOSYSTEMS:
        sha256, file_count = tree_digest(os.path.join(root, eco))
        manifest["ecosystems"][eco] = {
            "sha256": sha256,
            "file_count": file_count,
            "base_image": f"creg-rootfs-{eco}:pinned",
        }
    return manifest


def manifest_path(root: str) -> str:
    return os.path.join(root, MANIFEST_NAME)


def check_manifest_shape(manifest: object) -> None:
    """Raise DigestError unless the manifest pins every ecosystem."""
    if not isinstance(manifest, dict):
        raise DigestError("ROOTFS-DIGESTS-CORRUPT: manifest is not a JSON object")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise DigestError(
            f"ROOTFS-DIGESTS-CORRUPT: schema_version is {manifest.get('schema_version')!r}, "
            f"expected {SCHEMA_VERSION}"
        )
    ecosystems = manifest.get("ecosystems")
    if not isinstance(ecosystems, dict):
        raise DigestError("ROOTFS-DIGESTS-CORRUPT: 'ecosystems' is missing")
    missing = [eco for eco in ECOSYSTEMS if eco not in ecosystems]
    if missing:
        raise DigestError(f"ROOTFS-DIGESTS-CORRUPT: no pin for {', '.join(missing)}")
    extra = sorted(set(ecosystems) - set(ECOSYSTEMS))
    if extra:
        raise DigestError(f"ROOTFS-DIGESTS-CORRUPT: unexpected ecosystems {', '.join(extra)}")
    for eco in ECOSYSTEMS:
        entry = ecosystems[eco]
        if not isinstance(entry, dict):
            raise DigestError(f"ROOTFS-DIGESTS-CORRUPT: {eco} entry is not an object")
        if not SHA256_HEX.match(str(entry.get("sha256", ""))):
            raise DigestError(f"ROOTFS-DIGESTS-CORRUPT: {eco} sha256 is not 64 hex digits")
        count = entry.get("file_count")
        if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            raise DigestError(f"ROOTFS-DIGESTS-CORRUPT: {eco} file_count must be a positive integer")


def read_manifest(root: str) -> dict:
    path = manifest_path(root)
    try:
        with open(path, "rb") as fp:
            raw = fp.read()
    except FileNotFoundError:
        raise DigestError(f"ROOTFS-DIGESTS-MISSING: '{path}' does not exist") from None
    except OSError as exc:
        raise DigestError(f"ROOTFS-DIGESTS-MISSING: cannot read '{path}': {exc}") from None
    if not raw.strip():
        raise DigestError(f"ROOTFS-DIGESTS-MISSING: '{path}' is empty")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DigestError(f"ROOTFS-DIGESTS-CORRUPT: '{path}' is not valid JSON: {exc}") from None
    check_manifest_shape(manifest)
    return manifest


def write_manifest(root: str) -> dict:
    manifest = build_manifest(root)
    check_manifest_shape(manifest)
    path = manifest_path(root)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as out:
        json.dump(manifest, out, indent=2, sort_keys=True)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    os.chmod(tmp, 0o444)
    os.replace(tmp, path)
    if read_manifest(root) != manifest:
        raise DigestError(f"ROOTFS-DIGESTS-CORRUPT: '{path}' did not read back as written")
    return manifest


def verify_manifest(root: str) -> dict:
    manifest = read_manifest(root)
    for eco in ECOSYSTEMS:
        pinned = manifest["ecosystems"][eco]
        sha256, file_count = tree_digest(os.path.join(root, eco))
        if sha256 != pinned["sha256"] or file_count != pinned["file_count"]:
            raise DigestError(
                f"ROOTFS-DIGESTS-MISMATCH: {eco} pinned {pinned['sha256']} / "
                f"{pinned['file_count']} files, tree is {sha256} / {file_count} files"
            )
    return manifest


def summary(manifest: dict) -> str:
    return " ".join(
        f"{eco}={manifest['ecosystems'][eco]['sha256'][:12]}/{manifest['ecosystems'][eco]['file_count']}"
        for eco in ECOSYSTEMS
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("write", "verify"))
    parser.add_argument("root", help="rootfs bundle directory, e.g. /rootfs-out")
    args = parser.parse_args(argv)
    try:
        if args.action == "write":
            manifest = write_manifest(args.root)
            print(f"ROOTFS-DIGESTS-WRITTEN {manifest_path(args.root)} {summary(manifest)}")
        else:
            manifest = verify_manifest(args.root)
            with open(manifest_path(args.root), "rb") as fp:
                raw = fp.read()
            print(
                f"ROOTFS-DIGESTS-VERIFIED {manifest_path(args.root)} "
                f"sha256={hashlib.sha256(raw).hexdigest()} {summary(manifest)}"
            )
    except (DigestError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
