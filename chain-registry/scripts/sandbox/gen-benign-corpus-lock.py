#!/usr/bin/env python3
"""Generate the P1-03 benign corpus lockfile.

Queries public registry metadata for the top packages of five ecosystems,
downloads each selected artifact once (the registries do not all publish a
SHA-256), records the artifact size and SHA-256, and writes
benign-corpus.lock.json. Artifacts are written under --artifacts and are never
executed. No credentials are used.

Run this on the dedicated test box, then commit only the lockfile:

    python3 gen-benign-corpus-lock.py \
        --out benign-corpus.lock.json \
        --artifacts /var/lib/creg-sandbox/corpus

Selection sources (recorded in the lockfile):
  npm        registry search over a fixed keyword set, ranked by weekly downloads
  pypi       top-pypi-packages 30-day download ranking
  crates     crates.io API, sort=downloads
  rubygems   index.rubygems.org all-time stats (100 gems; public ranking limit)
  maven      Zenodo "top 500 aggregated artifacts per year" (latest year),
             ranked by dependency count; Maven Central has no download ranking

The script is deliberately dependency-free (Python 3.8+ standard library) so
it runs on a fresh Ubuntu box with no extra packages.
"""

import argparse
import csv
import hashlib
import io
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

SCHEMA = "creg-benign-corpus-lock/v1"
USER_AGENT = (
    "creg-benign-corpus-generator/1.0 "
    "(+https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-)"
)
ECO_ORDER = ["npm", "pypi", "crates", "rubygems", "maven"]
DEFAULT_LIMITS = {"npm": 200, "pypi": 200, "crates": 200, "rubygems": 100, "maven": 200}
MAX_BYTES_DEFAULT = 64 * 1024 * 1024
METADATA_MAX_BYTES = 32 * 1024 * 1024

PYPI_TOP_URL = (
    "https://hugovk.github.io/top-pypi-packages/"
    "top-pypi-packages-30-days.min.json"
)
MAVEN_TOP_CSV = (
    "https://zenodo.org/records/15093005/files/"
    "top_500_aggregated_artifacts_per_year_maven.csv?download=1"
)
NPM_SEARCH_URL = (
    "https://registry.npmjs.org/-/v1/search"
    "?text={text}&size=250&popularity=1.0"
)
NPM_KEYWORDS = [
    "javascript", "nodejs", "typescript", "react", "vue", "angular",
    "express", "cli", "testing", "database", "http", "web", "frontend",
    "backend", "build", "bundler", "lint", "graphql", "docker", "aws",
    "utility", "parser", "css", "html", "json", "api", "server",
    "framework", "library", "tool",
]


class CorpusError(Exception):
    """A candidate could not be locked; the caller records it and moves on."""


def _open(url, method="GET", timeout=60, retries=4):
    """Open a URL with retries on transient failures. 4xx except 429 is final."""
    delay = 1.0
    last = None
    for attempt in range(retries):
        request = urllib.request.Request(
            url, method=method, headers={"User-Agent": USER_AGENT}
        )
        try:
            return urllib.request.urlopen(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403, 404, 410) or (
                exc.code != 429 and exc.code < 500
            ):
                raise
            last = exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last = exc
        if attempt + 1 < retries:
            time.sleep(delay)
            delay = min(delay * 2.0, 30.0)
    raise CorpusError("request failed: %s (%s)" % (url, last))


def get_bytes(url, limit=METADATA_MAX_BYTES):
    with _open(url) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise CorpusError("metadata response too large: %s" % url)
    return data


def get_json(url):
    return json.loads(get_bytes(url).decode("utf-8"))


def head_size(url):
    """Return Content-Length from a HEAD request, or None if unavailable."""
    try:
        with _open(url, method="HEAD", timeout=45, retries=2) as response:
            length = response.headers.get("Content-Length")
            return int(length) if length else None
    except Exception:
        return None


def download(url, tmp_path, max_bytes):
    """Stream url to tmp_path; return (sha256 hex, size). Never executes it."""
    with _open(url, timeout=120) as response:
        length = response.headers.get("Content-Length")
        if length and int(length) > max_bytes:
            raise CorpusError(
                "artifact is %d bytes (cap %d)" % (int(length), max_bytes)
            )
        digest = hashlib.sha256()
        total = 0
        with open(tmp_path, "wb") as handle:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise CorpusError("artifact exceeds cap %d" % max_bytes)
                digest.update(chunk)
                handle.write(chunk)
    if total == 0:
        raise CorpusError("empty artifact")
    return digest.hexdigest(), total


def safe_filename(name):
    """Reduce a registry-supplied file name to one safe path component."""
    name = urllib.parse.unquote(name)
    name = name.replace("\\", "/").split("/")[-1]
    cleaned = []
    for char in name:
        if char.isalnum() or char in "._@+-":
            cleaned.append(char)
        else:
            cleaned.append("_")
    result = "".join(cleaned).strip(".")
    if not result:
        raise CorpusError("empty artifact filename")
    return result


def url_basename(url):
    return safe_filename(urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1])


# --------------------------------------------------------------------------
# Ecosystem candidate lists. Each returns (candidates, selection metadata).
# Candidates are tried in order; skipped ones are recorded in the lockfile.
# --------------------------------------------------------------------------


def npm_candidates(resolve_limit=500):
    merged = {}
    failures = 0
    for keyword in NPM_KEYWORDS:
        url = NPM_SEARCH_URL.format(text=urllib.parse.quote("keywords:" + keyword))
        try:
            data = get_json(url)
        except Exception as exc:
            failures += 1
            print("  npm: keyword %s failed: %s" % (keyword, exc), file=sys.stderr)
            continue
        for obj in data.get("objects") or []:
            package = obj.get("package") or {}
            name = package.get("name")
            version = package.get("version")
            weekly = (obj.get("downloads") or {}).get("weekly") or 0
            if not name or not version:
                continue
            try:
                weekly = int(weekly)
            except (TypeError, ValueError):
                weekly = 0
            current = merged.get(name)
            if current is None or weekly > current["downloads"]:
                merged[name] = {
                    "name": name,
                    "version": version,
                    "downloads": weekly,
                }
    ordered = sorted(
        merged.values(), key=lambda item: (-item["downloads"], item["name"])
    )
    candidates = []
    for item in ordered[:resolve_limit]:
        meta_url = (
            "https://registry.npmjs.org/"
            + urllib.parse.quote(item["name"], safe="@")
            + "/"
            + urllib.parse.quote(item["version"], safe="")
        )
        try:
            meta = get_json(meta_url)
            dist = meta.get("dist") or {}
            tarball = dist.get("tarball")
            if not tarball:
                continue
            candidates.append(
                {
                    "name": item["name"],
                    "version": item["version"],
                    "url": tarball,
                    "kind": "tgz",
                    "downloads": item["downloads"],
                    "registry_sha1": dist.get("shasum"),
                    "filename": url_basename(tarball),
                }
            )
        except Exception as exc:
            print(
                "  npm: %s@%s metadata skipped: %s"
                % (item["name"], item["version"], exc),
                file=sys.stderr,
            )
    return candidates, {
        "source": "https://registry.npmjs.org/-/v1/search over fixed keywords",
        "selection": "weekly downloads (search result field)",
        "keywords": NPM_KEYWORDS,
        "keyword_failures": failures,
    }


def pypi_candidates(cap_bytes, resolve_limit=500):
    data = get_json(PYPI_TOP_URL)
    rows = data.get("rows") or []
    candidates = []
    for row in rows[:resolve_limit]:
        project = row.get("project")
        if not project:
            continue
        try:
            meta = get_json(
                "https://pypi.org/pypi/"
                + urllib.parse.quote(str(project), safe="")
                + "/json"
            )
        except Exception as exc:
            print("  pypi: %s skipped: %s" % (project, exc), file=sys.stderr)
            continue
        version = (meta.get("info") or {}).get("version")
        files = meta.get("urls") or []
        if not version or not files:
            continue
        sdist_files = [
            item
            for item in files
            if item.get("packagetype") == "sdist"
            and item.get("url")
            and (item.get("size") or 0) <= cap_bytes
        ]
        chosen = None
        kind = None
        if sdist_files:
            chosen = min(sdist_files, key=lambda item: item.get("size") or 0)
            kind = "sdist"
        else:
            wheel_files = [
                item
                for item in files
                if item.get("packagetype") == "bdist_wheel"
                and item.get("url")
                and (item.get("size") or 0) <= cap_bytes
            ]
            if wheel_files:
                pure = [
                    item
                    for item in wheel_files
                    if "py3-none-any" in (item.get("filename") or "")
                ]
                pool = pure or wheel_files
                chosen = min(pool, key=lambda item: item.get("size") or 0)
                kind = "wheel"
        if chosen is None:
            print(
                "  pypi: %s has no artifact under the size cap" % project,
                file=sys.stderr,
            )
            continue
        candidates.append(
            {
                "name": str(project),
                "version": version,
                "url": chosen["url"],
                "kind": kind,
                "downloads": row.get("download_count"),
                "registry_sha256": (chosen.get("digests") or {}).get("sha256"),
                "size_hint": chosen.get("size"),
                "filename": url_basename(chosen["url"]),
            }
        )
    return candidates, {
        "source": PYPI_TOP_URL,
        "selection": "30-day downloads; sdist preferred, pure wheel fallback",
        "last_update": data.get("last_update"),
    }


def crates_candidates(resolve_limit=400):
    items = []
    for page in (1, 2, 3):
        data = get_json(
            "https://crates.io/api/v1/crates"
            "?per_page=100&sort=downloads&page=%d" % page
        )
        for crate in data.get("crates") or []:
            name = crate.get("name")
            version = (
                crate.get("max_stable_version")
                or crate.get("default_version")
                or crate.get("max_version")
            )
            if not name or not version:
                continue
            items.append(
                {
                    "name": name,
                    "version": version,
                    "downloads": crate.get("downloads"),
                }
            )
    candidates = []
    for item in items[:resolve_limit]:
        try:
            detail = get_json(
                "https://crates.io/api/v1/crates/"
                + urllib.parse.quote(item["name"], safe="")
                + "/"
                + urllib.parse.quote(item["version"], safe="")
            )
            version = detail.get("version") or {}
            filename = "%s-%s.crate" % (item["name"], item["version"])
            candidates.append(
                {
                    "name": item["name"],
                    "version": item["version"],
                    "url": "https://static.crates.io/crates/%s/%s"
                    % (urllib.parse.quote(item["name"], safe=""), filename),
                    "kind": "crate",
                    "downloads": item["downloads"],
                    "registry_sha256": version.get("checksum"),
                    "filename": filename,
                }
            )
        except Exception as exc:
            print(
                "  crates: %s@%s skipped: %s"
                % (item["name"], item["version"], exc),
                file=sys.stderr,
            )
    return candidates, {
        "source": "https://crates.io/api/v1/crates?sort=downloads",
        "selection": "total downloads",
    }


def rubygems_candidates(resolve_limit=200):
    names = []
    for page in range(1, 11):
        try:
            html = get_bytes(
                "https://index.rubygems.org/stats?page=%d" % page
            ).decode("utf-8", "replace")
        except Exception as exc:
            print("  rubygems: stats page %d failed: %s" % (page, exc), file=sys.stderr)
            continue
        marker = 'href="/gems/'
        cursor = 0
        while True:
            start = html.find(marker, cursor)
            if start < 0:
                break
            start += len(marker)
            end = html.find('"', start)
            if end < 0:
                break
            name = html[start:end].split("?")[0].split("#")[0].strip()
            if name and name not in names:
                names.append(name)
            cursor = end
    candidates = []
    for name in names[:resolve_limit]:
        try:
            meta = get_json(
                "https://rubygems.org/api/v1/gems/"
                + urllib.parse.quote(name, safe="")
                + ".json"
            )
            version = meta.get("version")
            gem_uri = meta.get("gem_uri")
            if not version or not gem_uri:
                continue
            candidates.append(
                {
                    "name": name,
                    "version": version,
                    "url": gem_uri,
                    "kind": "gem",
                    "downloads": meta.get("downloads"),
                    "registry_sha256": meta.get("sha"),
                    "filename": url_basename(gem_uri),
                }
            )
        except Exception as exc:
            print("  rubygems: %s skipped: %s" % (name, exc), file=sys.stderr)
    return candidates, {
        "source": "https://index.rubygems.org/stats (pages 1-10)",
        "selection": "all-time downloads; public ranking exposes 100 gems",
    }


def is_prerelease(version):
    """Best-effort Maven pre-release filter (Central has no stable flag)."""
    lowered = version.lower()
    for marker in (
        "-snapshot", "-rc", "-alpha", "-beta", "-preview", "-dev",
        "-eap", "-cr", "-ea", "-m",
    ):
        if marker in lowered:
            return True
    return False


def maven_candidates(cap_bytes, resolve_limit=600):
    raw = get_bytes(MAVEN_TOP_CSV).decode("utf-8", "replace")
    rows = list(csv.DictReader(io.StringIO(raw)))
    years = sorted(
        int(row["dependency_release_year"])
        for row in rows
        if (row.get("dependency_release_year") or "").isdigit()
    )
    if not years:
        raise CorpusError("Maven ranking CSV has no years")
    year = years[-1]
    ranked = sorted(
        [
            row
            for row in rows
            if row.get("dependency_release_year") == str(year)
        ],
        key=lambda row: -int(row.get("dependency_count") or 0),
    )
    candidates = []
    for row in ranked[:resolve_limit]:
        coordinate = (row.get("aggregated_artifact") or "").strip()
        if ":" not in coordinate:
            continue
        group, artifact = coordinate.split(":", 1)
        if not group or not artifact:
            continue
        path = group.replace(".", "/") + "/" + artifact
        try:
            xml = get_bytes(
                "https://repo1.maven.org/maven2/" + path + "/maven-metadata.xml"
            )
            root = ET.fromstring(xml)
            versions = []
            for tag in ("versioning/release", "versioning/latest"):
                value = (root.findtext(tag) or "").strip()
                if value:
                    versions.append(value)
            for node in reversed(root.findall("versioning/versions/version")):
                value = (node.text or "").strip()
                if value:
                    versions.append(value)
            picked = None
            seen = set()
            stable = [value for value in versions if not is_prerelease(value)]
            for version in (stable or versions)[:12]:
                if version in seen:
                    continue
                seen.add(version)
                jar_url = (
                    "https://repo1.maven.org/maven2/%s/%s/%s-%s.jar"
                    % (path, version, artifact, version)
                )
                size = head_size(jar_url)
                if size is None or size > cap_bytes:
                    continue
                picked = (version, jar_url, size)
                break
            if picked is None:
                continue
            version, jar_url, size = picked
            candidates.append(
                {
                    "name": coordinate,
                    "version": version,
                    "url": jar_url,
                    "kind": "jar",
                    "downloads": row.get("dependency_count"),
                    "size_hint": size,
                    "filename": "%s-%s.jar" % (artifact, version),
                }
            )
        except Exception as exc:
            print("  maven: %s skipped: %s" % (coordinate, exc), file=sys.stderr)
    return candidates, {
        "source": MAVEN_TOP_CSV,
        "selection": "dependency count in the dataset's latest year",
        "year": year,
    }


# --------------------------------------------------------------------------
# Materialization and lockfile writing
# --------------------------------------------------------------------------


def materialize(ecosystem, candidates, limit, dest_root, cap_bytes, used_paths):
    accepted = []
    skipped = []
    eco_dir = os.path.join(dest_root, ecosystem)
    os.makedirs(eco_dir, exist_ok=True)
    for candidate in candidates:
        if len(accepted) >= limit:
            break
        filename = candidate.get("filename") or url_basename(candidate["url"])
        rel_path = ecosystem + "/" + filename
        if rel_path in used_paths:
            stem, extension = os.path.splitext(filename)
            suffix = hashlib.sha1(candidate["url"].encode("utf-8")).hexdigest()[:8]
            filename = "%s-%s%s" % (stem, suffix, extension)
            rel_path = ecosystem + "/" + filename
        final_path = os.path.join(dest_root, rel_path)
        tmp_path = final_path + ".part"
        try:
            size_hint = candidate.get("size_hint")
            if size_hint and int(size_hint) > cap_bytes:
                raise CorpusError(
                    "artifact is %d bytes (cap %d)" % (int(size_hint), cap_bytes)
                )
            sha256, size = download(candidate["url"], tmp_path, cap_bytes)
            registry_sha256 = candidate.get("registry_sha256")
            if registry_sha256 and sha256 != registry_sha256:
                raise CorpusError(
                    "sha256 mismatch: registry %s, downloaded %s"
                    % (registry_sha256, sha256)
                )
            os.replace(tmp_path, final_path)
            used_paths.add(rel_path)
            entry = {
                "rank": len(accepted) + 1,
                "ecosystem": ecosystem,
                "name": candidate["name"],
                "version": candidate["version"],
                "kind": candidate["kind"],
                "artifact": rel_path,
                "url": candidate["url"],
                "sha256": sha256,
                "size": size,
            }
            if candidate.get("downloads") is not None:
                entry["downloads"] = candidate["downloads"]
            if registry_sha256:
                entry["registry_sha256"] = registry_sha256
            if candidate.get("registry_sha1"):
                entry["registry_sha1"] = candidate["registry_sha1"]
            accepted.append(entry)
            if len(accepted) % 10 == 0:
                print(
                    "  %s: %d/%d artifacts"
                    % (ecosystem, len(accepted), limit),
                    flush=True,
                )
        except Exception as exc:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass
            skipped.append(
                {
                    "name": candidate.get("name"),
                    "version": candidate.get("version"),
                    "reason": str(exc)[:240],
                }
            )
            print(
                "  %s: skip %s@%s: %s"
                % (
                    ecosystem,
                    candidate.get("name"),
                    candidate.get("version"),
                    exc,
                ),
                file=sys.stderr,
            )
    return accepted, skipped


def parse_limits(value):
    limits = dict(DEFAULT_LIMITS)
    if not value:
        return limits
    for part in value.split(","):
        name, separator, count = part.partition("=")
        name = name.strip()
        if not separator or not name:
            raise SystemExit("--limit must look like npm=200,pypi=200")
        if name not in limits:
            raise SystemExit("unknown ecosystem in --limit: %s" % name)
        limits[name] = int(count)
    return limits


def default_artifact_dir():
    if os.name == "nt":
        return os.path.join(
            os.path.expanduser("~"), ".cargo-targets", "sandbox-corpus"
        )
    return "/var/lib/creg-sandbox/corpus"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate the P1-03 benign corpus lockfile."
    )
    parser.add_argument(
        "--out",
        default=os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "benign-corpus.lock.json",
        ),
        help="lockfile to write (default: next to this script)",
    )
    parser.add_argument(
        "--artifacts",
        default=default_artifact_dir(),
        help="artifact directory (default: /var/lib/creg-sandbox/corpus)",
    )
    parser.add_argument(
        "--limit",
        default="",
        help="comma list, e.g. npm=200,pypi=200,crates=200,rubygems=100,maven=200",
    )
    parser.add_argument(
        "--ecosystems",
        default=",".join(ECO_ORDER),
        help="comma list of ecosystems to include",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=MAX_BYTES_DEFAULT,
        help="per-artifact size cap (default 64 MiB)",
    )
    args = parser.parse_args(argv)

    limits = parse_limits(args.limit)
    ecosystems = [
        item.strip() for item in args.ecosystems.split(",") if item.strip()
    ]
    unknown = [item for item in ecosystems if item not in ECO_ORDER]
    if unknown:
        parser.error("unknown ecosystem(s): %s" % ", ".join(unknown))
    os.makedirs(args.artifacts, exist_ok=True)

    used_paths = set()
    packages = []
    sections = {}
    for ecosystem in ECO_ORDER:
        if ecosystem not in ecosystems:
            continue
        limit = limits[ecosystem]
        factor = 3.0 if ecosystem == "maven" else 1.5
        resolve_limit = max(20, int(limit * factor))
        if ecosystem == "rubygems":
            resolve_limit = max(20, min(resolve_limit, 200))
        print("[%s] resolving candidates (limit %d)" % (ecosystem, limit), flush=True)
        if ecosystem == "npm":
            candidates, meta = npm_candidates(resolve_limit)
        elif ecosystem == "pypi":
            candidates, meta = pypi_candidates(args.max_bytes, resolve_limit)
        elif ecosystem == "crates":
            candidates, meta = crates_candidates(resolve_limit)
        elif ecosystem == "rubygems":
            candidates, meta = rubygems_candidates(resolve_limit)
        else:
            candidates, meta = maven_candidates(args.max_bytes, resolve_limit)
        print(
            "[%s] %d candidates, downloading up to %d"
            % (ecosystem, len(candidates), limit),
            flush=True,
        )
        accepted, skipped = materialize(
            ecosystem,
            candidates,
            limit,
            args.artifacts,
            args.max_bytes,
            used_paths,
        )
        packages.extend(accepted)
        meta.update(
            {
                "requested_limit": limit,
                "selected": len(accepted),
                "bytes": sum(item["size"] for item in accepted),
                "skipped_count": len(skipped),
                "skipped": skipped[:50],
            }
        )
        sections[ecosystem] = meta
        print(
            "[%s] selected %d (%d skipped, %.1f MiB)"
            % (
                ecosystem,
                len(accepted),
                len(skipped),
                sum(item["size"] for item in accepted) / (1024.0 * 1024.0),
            ),
            flush=True,
        )

    document = {
        "schema": SCHEMA,
        "description": (
            "Pinned benign package corpus for the CREG validator sandbox "
            "(plan task P1-03). Artifacts are downloaded and verified, never "
            "executed, by gen-benign-corpus-lock.py and fetch-benign-corpus.py."
        ),
        "generated_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "generator": {
            "name": "gen-benign-corpus-lock.py",
            "user_agent": USER_AGENT,
            "artifact_max_bytes": args.max_bytes,
        },
        "dest_hint": "/var/lib/creg-sandbox/corpus",
        "ecosystems": sections,
        "totals": {
            "packages": len(packages),
            "bytes": sum(item["size"] for item in packages),
        },
        "packages": packages,
    }

    tmp_path = args.out + ".tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(document, handle, indent=2, sort_keys=False)
        handle.write("\n")
    os.replace(tmp_path, args.out)
    print(
        "wrote %s: %d packages, %.1f MiB"
        % (
            args.out,
            len(packages),
            document["totals"]["bytes"] / (1024.0 * 1024.0),
        ),
        flush=True,
    )
    return 0 if packages else 1


if __name__ == "__main__":
    sys.exit(main())
