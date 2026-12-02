# Benign corpus lockfile and fetcher (P1-03)

Pinned benign packages for the sandbox coverage and false-positive gates
(S2/S3) defined in the implementation plan. The repository holds **only the
lockfile**; the artifacts (currently 579 MiB) live on the dedicated test box
under `/var/lib/creg-sandbox/corpus` and never enter git.

| File | Role |
|---|---|
| `benign-corpus.lock.json` | 900 packages pinned by ecosystem, name, version, artifact URL, size and SHA-256 |
| `gen-benign-corpus-lock.py` | regenerates the lockfile from public registry metadata (quarterly refresh) |
| `fetch-benign-corpus.py` | downloads and verifies the artifacts; never unpacks or executes them |

## Safety

- Both tools only perform HTTPS GETs and file writes. No archive is unpacked,
  imported or executed on the host.
- The fetcher rejects absolute paths, `..`, ecosystem/path mismatches,
  duplicate artifacts, non-HTTPS URLs and malformed digests (exit code 2).
- Downloads are written to `*.part` and renamed only after the byte count and
  SHA-256 both match the lockfile. A corrupt existing file is re-downloaded.
- No registry credentials or tokens are used.

## Selection (v1, 2026-12-02)

| Ecosystem | Packages | Artifact | Ranking source |
|---|---:|---|---|
| npm | 200 | `.tgz` | registry search over a fixed keyword set, ranked by weekly downloads |
| PyPI | 200 | `.tar.gz` sdist (2 pure wheels) | `top-pypi-packages` 30-day downloads |
| crates.io | 200 | `.crate` | crates.io API, `sort=downloads` |
| RubyGems | 100 | `.gem` | `index.rubygems.org/stats`, all-time downloads |
| Maven Central | 200 | `.jar` | Zenodo top-500 aggregated artifacts per year (latest year in the dataset, 2020), by dependency count |

Notes on the sources:

- npm has no public "top N" endpoint. The generator merges the results of 30
  keyword searches (`keywords:javascript`, `keywords:react`, …) and ranks the
  union by the weekly-download field the search API returns.
- RubyGems' public ranking page exposes 100 gems (10 pages of 10); all 100 are
  used.
- Maven Central publishes no download ranking. The Zenodo dataset
  ([10.5281/zenodo.15093005](https://doi.org/10.5281/zenodo.15093005)) is a
  published usage study; the generator takes its latest year and the top
  artifacts that still have a JAR on Central. Pre-release versions (`-RC`,
  `-M`, `-alpha`, `-beta`, `-SNAPSHOT`, …) are skipped.
- The confirmed version is the ecosystem's latest stable version at generation
  time, except Maven where the newest stable version with a JAR is selected.
- Per-artifact cap is 64 MiB (D7 estimated 1–2 GB for the whole corpus). Size
  skips, if any, are recorded in the lockfile under `ecosystems.<eco>.skipped`.

## Fetch

On the test box (P1-00), as the owner of the corpus directory:

```bash
mkdir -p /var/lib/creg-sandbox/corpus
python3 fetch-benign-corpus.py \
  --lock benign-corpus.lock.json \
  --dest /var/lib/creg-sandbox/corpus \
  --jobs 8 \
  --report fetch-report.json
```

Offline re-verification (no network access):

```bash
python3 fetch-benign-corpus.py --verify-only
```

Exit codes: `0` all artifacts verified, `1` missing/corrupt/failed artifact,
`2` invalid lockfile or usage error. The tool is idempotent: valid existing
artifacts are hashed, not re-downloaded.

## Refresh (quarterly, per decision D7)

1. On the test box, run `gen-benign-corpus-lock.py` with the same limits and a
   fresh `--out` path. It resolves current top packages, downloads each
   artifact, and records the computed SHA-256 (plus the registry-provided
   SHA-256 for PyPI, crates.io and RubyGems).
2. Review the lockfile diff: package set, versions, artifact URLs, sizes.
   Commit only the lockfile; artifacts stay on the box.
3. Run `fetch-benign-corpus.py --verify-only` against the new lockfile and keep
   the JSON report with the release evidence.
4. Replace the corpus directory (or let the fetcher populate a new one) so the
   harness never mixes package sets between baselines.

## Layout

```
/var/lib/creg-sandbox/corpus/
  npm/<name>-<version>.tgz
  pypi/<name>-<version>.tar.gz | <name>-<version>-<tag>.whl
  crates/<name>-<version>.crate
  rubygems/<name>-<version>.gem
  maven/<artifact>-<version>.jar
```

The lockfile's `artifact` field is relative to the destination directory and is
validated before any file is opened. Artifacts remain under their upstream
licenses; the repository does not redistribute them.
