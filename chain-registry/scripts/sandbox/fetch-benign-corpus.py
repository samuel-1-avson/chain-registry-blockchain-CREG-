#!/usr/bin/env python3
"""Fetch and verify the P1-03 benign corpus.

Reads benign-corpus.lock.json, downloads every pinned artifact into a local
directory, and verifies its exact size and SHA-256. It never unpacks or
executes anything: this tool only performs HTTPS GETs and file writes.

Examples:

    # fetch into the test-box corpus home
    python3 fetch-benign-corpus.py \
        --dest /var/lib/creg-sandbox/corpus --jobs 8

    # verify an existing corpus without network access
    python3 fetch-benign-corpus.py --verify-only

Exit codes: 0 all artifacts verified, 1 any missing/corrupt/failed artifact,
2 invalid lockfile or usage error.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import sys
import time
import urllib.request
from datetime import datetime, timezone

SCHEMA = "creg-benign-corpus-lock/v1"
ECOSYSTEMS = ("npm", "pypi", "crates", "rubygems", "maven")
USER_AGENT = (
    "creg-benign-corpus-fetcher/1.0 "
    "(+https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-)"
)
CHUNK = 1024 * 1024


class LockfileError(Exception):
    pass


def default_dest():
    if os.name == "nt":
        return os.path.join(
            os.path.expanduser("~"), ".cargo-targets", "sandbox-corpus"
        )
    return "/var/lib/creg-sandbox/corpus"


def safe_component(value):
    if not isinstance(value, str) or not value:
        return False
    for char in value:
        if not (char.isalnum() or char in "._@+-"):
            return False
    return value not in (".", "..")


def load_lockfile(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError) as exc:
        raise LockfileError("cannot read %s: %s" % (path, exc))
    if document.get("schema") != SCHEMA:
        raise LockfileError(
            "unexpected schema %r (want %r)"
            % (document.get("schema"), SCHEMA)
        )
    packages = document.get("packages")
    if not isinstance(packages, list) or not packages:
        raise LockfileError("lockfile has no packages")
    seen = set()
    for index, entry in enumerate(packages):
        if not isinstance(entry, dict):
            raise LockfileError("package %d is not an object" % index)
        for key in ("ecosystem", "name", "version", "kind", "artifact",
                    "url", "sha256", "size"):
            if key not in entry:
                raise LockfileError(
                    "package %d is missing %r" % (index, key)
                )
        if entry["ecosystem"] not in ECOSYSTEMS:
            raise LockfileError(
                "package %d has unknown ecosystem %r"
                % (index, entry["ecosystem"])
            )
        artifact = str(entry["artifact"]).replace("\\", "/")
        parts = artifact.split("/")
        if len(parts) != 2 or not all(safe_component(part) for part in parts):
            raise LockfileError(
                "package %d has unsafe artifact path %r"
                % (index, entry["artifact"])
            )
        if parts[0] != entry["ecosystem"]:
            raise LockfileError(
                "package %d artifact path does not match its ecosystem"
                % index
            )
        if artifact in seen:
            raise LockfileError("duplicate artifact path %r" % artifact)
        seen.add(artifact)
        digest = str(entry["sha256"]).lower()
        if len(digest) != 64 or any(
            char not in "0123456789abcdef" for char in digest
        ):
            raise LockfileError(
                "package %d has a malformed sha256" % index
            )
        entry["sha256"] = digest
        if not str(entry["url"]).startswith("https://"):
            raise LockfileError(
                "package %d does not use https" % index
            )
        try:
            entry["size"] = int(entry["size"])
        except (TypeError, ValueError):
            raise LockfileError("package %d has a non-integer size" % index)
        if entry["size"] <= 0:
            raise LockfileError("package %d has a non-positive size" % index)
    return document


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def verify_file(target, entry):
    """Return (ok, reason) for an existing file."""
    if not os.path.isfile(target):
        return False, "missing"
    actual_size = os.path.getsize(target)
    if actual_size != entry["size"]:
        return False, "size %d != locked %d" % (actual_size, entry["size"])
    actual_sha = sha256_file(target)
    if actual_sha != entry["sha256"]:
        return False, "sha256 %s != locked %s" % (
            actual_sha,
            entry["sha256"],
        )
    return True, "ok"


def fetch_one(entry, dest, retries, timeout):
    """Download one artifact unless a valid copy is already present."""
    target = os.path.join(dest, *str(entry["artifact"]).split("/"))
    parent = os.path.dirname(target)
    if not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    if os.path.isfile(target):
        ok, reason = verify_file(target, entry)
        if ok:
            return ("present", entry, None)
        # A corrupt/truncated artifact is re-fetched below.
    tmp_path = target + ".part"
    last_error = None
    for attempt in range(retries):
        try:
            request = urllib.request.Request(
                entry["url"], headers={"User-Agent": USER_AGENT}
            )
            with urllib.request.urlopen(request, timeout=timeout) as response:
                length = response.headers.get("Content-Length")
                if length and int(length) != entry["size"]:
                    raise ValueError(
                        "Content-Length %s != locked %d"
                        % (length, entry["size"])
                    )
                digest = hashlib.sha256()
                total = 0
                with open(tmp_path, "wb") as handle:
                    while True:
                        chunk = response.read(CHUNK)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > entry["size"]:
                            raise ValueError(
                                "artifact is larger than the locked size"
                            )
                        digest.update(chunk)
                        handle.write(chunk)
            if total != entry["size"]:
                raise ValueError(
                    "downloaded %d bytes, locked %d"
                    % (total, entry["size"])
                )
            actual_sha = digest.hexdigest()
            if actual_sha != entry["sha256"]:
                raise ValueError(
                    "sha256 %s != locked %s"
                    % (actual_sha, entry["sha256"])
                )
            os.replace(tmp_path, target)
            return ("downloaded", entry, None)
        except Exception as exc:  # noqa: BLE001 - recorded in the report
            last_error = exc
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass
            if attempt + 1 < retries:
                time.sleep(min(30.0, 2.0 ** attempt))
    return ("failed", entry, str(last_error))


def verify_only(entry, dest):
    target = os.path.join(dest, *str(entry["artifact"]).split("/"))
    ok, reason = verify_file(target, entry)
    return ("present" if ok else "failed", entry, None if ok else reason)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Fetch and verify the P1-03 benign corpus."
    )
    parser.add_argument(
        "--lock",
        default=os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "benign-corpus.lock.json",
        ),
        help="lockfile to read",
    )
    parser.add_argument(
        "--dest",
        default=default_dest(),
        help="artifact directory (default: /var/lib/creg-sandbox/corpus)",
    )
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--retries", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="hash existing files only; never touch the network",
    )
    parser.add_argument(
        "--report",
        default="",
        help="write a JSON report to this path",
    )
    args = parser.parse_args(argv)

    try:
        document = load_lockfile(args.lock)
    except LockfileError as exc:
        print("LOCKFILE ERROR: %s" % exc, file=sys.stderr)
        return 2

    packages = document["packages"]
    dest = os.path.abspath(args.dest)
    os.makedirs(dest, exist_ok=True)

    job = verify_only if args.verify_only else fetch_one
    outcomes = {}
    if args.verify_only:
        for entry in packages:
            outcomes[entry["artifact"]] = job(entry, dest)
    else:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, args.jobs)
        ) as pool:
            futures = {
                pool.submit(fetch_one, entry, dest, args.retries, args.timeout): entry
                for entry in packages
            }
            for future in concurrent.futures.as_completed(futures):
                status, entry, error = future.result()
                outcomes[entry["artifact"]] = (status, entry, error)
                if status == "failed":
                    print(
                        "FAILED %s: %s" % (entry["artifact"], error),
                        file=sys.stderr,
                    )

    report = {
        "lockfile": os.path.abspath(args.lock),
        "dest": dest,
        "mode": "verify-only" if args.verify_only else "fetch",
        "checked_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "packages": len(packages),
        "ecosystems": {},
        "failures": [],
    }
    failures = 0
    for ecosystem in ECOSYSTEMS:
        required = [
            entry for entry in packages if entry["ecosystem"] == ecosystem
        ]
        if not required:
            continue
        stats = {
            "required": len(required),
            "present": 0,
            "downloaded": 0,
            "failed": 0,
            "bytes": 0,
        }
        for entry in required:
            status, _, error = outcomes[entry["artifact"]]
            if status == "present":
                stats["present"] += 1
                stats["bytes"] += entry["size"]
            elif status == "downloaded":
                stats["downloaded"] += 1
                stats["bytes"] += entry["size"]
            else:
                stats["failed"] += 1
                failures += 1
                report["failures"].append(
                    {
                        "artifact": entry["artifact"],
                        "name": entry["name"],
                        "version": entry["version"],
                        "reason": error,
                    }
                )
        report["ecosystems"][ecosystem] = stats
        print(
            "%s: %d/%d ok (%d present, %d downloaded), %.1f MiB"
            % (
                ecosystem,
                stats["present"] + stats["downloaded"],
                stats["required"],
                stats["present"],
                stats["downloaded"],
                stats["bytes"] / (1024.0 * 1024.0),
            )
        )

    total_bytes = sum(
        entry["size"] for entry in packages
        if outcomes[entry["artifact"]][0] in ("present", "downloaded")
    )
    report["total_bytes"] = total_bytes
    report["failures_count"] = failures
    if args.report:
        with open(args.report, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(report, handle, indent=2, sort_keys=False)
            handle.write("\n")
        print("report: %s" % args.report)

    if failures:
        print(
            "INCOMPLETE: %d of %d artifacts failed verification"
            % (failures, len(packages)),
            file=sys.stderr,
        )
        return 1
    print(
        "VERIFIED: %d artifacts, %.1f MiB"
        % (len(packages), total_bytes / (1024.0 * 1024.0))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
