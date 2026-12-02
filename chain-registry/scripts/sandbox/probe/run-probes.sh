#!/usr/bin/env bash
# P1-01 probe-kit runner. Run ON the dedicated test box (P1-00):
#
#   sudo bash run-probes.sh [IMAGE] [OUT_DIR]
#
# Starts ONE disposable privileged container from the fleet node-runtime image
# (no keys, no Docker socket, no network), runs probes.sh inside it against the
# image's own nsjail config and rootfs trees, and writes probe-report.json +
# probe-summary.md plus raw per-probe logs into OUT_DIR.
set -euo pipefail
IMAGE="${1:-us-central1-docker.pkg.dev/gen-lang-client-0022105784/creg-testnet/creg-node:r7-p002-nosock-20261201}"
OUT_DIR="${2:-$PWD/probe-out}"
KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$OUT_DIR"
# The container may run as a non-root UID; make the report dir writable by it.
chmod -R a+rX "$KIT_DIR"
chmod 0777 "$OUT_DIR"

echo "image: $IMAGE"
# Pack fixtures on the host (npm layout needs a package/ top directory).
BUILT="$OUT_DIR/built"; mkdir -p "$BUILT"
stage_npm() { # src-dir out-tgz
  d="$(mktemp -d)"; mkdir -p "$d/package"; cp -r "$1/." "$d/package/"
  tar -czf "$2" -C "$d" package; rm -rf "$d"
}
stage_npm "$KIT_DIR/fixtures/npm-marker" "$BUILT/npm-marker.tgz"
stage_npm "$KIT_DIR/fixtures/npm-grandchild" "$BUILT/npm-grandchild.tgz"
tar -czf "$BUILT/pip-sdist.tgz" -C "$KIT_DIR/fixtures" pip-sdist
tar -czf "$BUILT/cargo-probe.tgz" -C "$KIT_DIR/fixtures" cargo-probe
( cd "$KIT_DIR/fixtures/pip-wheel" \
  && python3 -m zipfile -c "$BUILT/creg_probe_wheel-0.1-py3-none-any.whl" creg_probe_wheel creg_probe_wheel-0.1.dist-info )
chmod -R a+rX "$BUILT"

docker run --rm --privileged --network none --memory 6g --memory-swap 6g \
  --pids-limit 512 --cpus 2 \
  -v "$KIT_DIR:/kit:ro" -v "$BUILT:/built:ro" -v "$OUT_DIR:/out" \
  --entrypoint sh "$IMAGE" /kit/probes.sh

# Host-side census diff (needs the config from inside the image).
CFG_COPY="$OUT_DIR/raw/nsjail-seccomp.cfg"
docker run --rm --entrypoint sh "$IMAGE" -c 'cat /app/config/sandbox/nsjail-seccomp.cfg' > "$CFG_COPY" 2>/dev/null || true
if [ -s "$OUT_DIR/raw/p2-census.txt" ] && [ -s "$CFG_COPY" ]; then
  python3 "$KIT_DIR/census-diff.py" "$OUT_DIR/raw/p2-census.txt" "$CFG_COPY" > "$OUT_DIR/raw/p2-diff.txt" 2>&1 || true
fi

jq -s --arg image "$IMAGE" '{generated_at: (now | todateiso8601), image: $image, probes: .}' \
  "$OUT_DIR/probes.jsonl" > "$OUT_DIR/probe-report.json" 2>/dev/null \
  || cp "$OUT_DIR/probes.jsonl" "$OUT_DIR/probe-report.json"
{
  echo "# Probe summary ($(date -u +%FT%TZ))"
  echo
  echo "Image: \`$IMAGE\`"
  echo
  echo "| Probe | Verdict | Detail |"
  echo "|---|---|---|"
  jq -r '.[] | "| \(.id) | \(.verdict) | \(.detail) |"' "$OUT_DIR/probe-report.json" 2>/dev/null \
    || cat "$OUT_DIR/probes.jsonl"
} > "$OUT_DIR/probe-summary.md"
echo "PROBE-REPORT: $OUT_DIR/probe-report.json"
cat "$OUT_DIR/probe-summary.md"
