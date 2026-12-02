#!/usr/bin/env bash
# Run creg-sandbox-bench inside one disposable privileged container built from
# the fleet node-runtime image. Run this on the dedicated test box (P1-00).
#
#   sudo bash run-bench.sh IMAGE BENCH_BIN OUT_DIR [bench args...]
#
# Pass `--baseline` in the trailing args for a report-only run; without it the
# bench exits non-zero when a measurable gate fails (use this in P1-06 gates).
#
# The container gets no keys, no Docker socket, no network. The fleet image
# supplies nsjail, /app/config/sandbox/nsjail-seccomp.cfg and the digest-pinned
# npm/pip/cargo rootfs; the bench binary is mounted at /app/creg-sandbox-bench
# so SandboxConfig::default() finds them.
set -euo pipefail

IMAGE="${1:?usage: run-bench.sh IMAGE BENCH_BIN OUT_DIR [args...]}"
BENCH_BIN="${2:?usage: run-bench.sh IMAGE BENCH_BIN OUT_DIR [args...]}"
OUT_DIR="${3:?usage: run-bench.sh IMAGE BENCH_BIN OUT_DIR [args...]}"
shift 3

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$KIT_DIR/../../.." && pwd)"
CORPUS_DIR="${CREG_CORPUS_DIR:-$REPO_ROOT/crates/validator/tests/fixtures/sandbox-corpus}"
BENIGN_DIR="${CREG_BENIGN_DIR:-/var/lib/creg-sandbox/corpus}"
BENIGN_LOCK="${CREG_BENIGN_LOCK:-}"

test -f "$BENCH_BIN" || { echo "bench binary not found: $BENCH_BIN" >&2; exit 1; }
test -d "$CORPUS_DIR" || { echo "corpus not found: $CORPUS_DIR" >&2; exit 1; }
mkdir -p "$OUT_DIR"
chmod 0777 "$OUT_DIR"
chmod 0755 "$BENCH_BIN"

ARGS=(--corpus /corpus --benign-dir /benign --out /out/report.json --jsonl /out/cases.jsonl)
MOUNTS=(-v "$CORPUS_DIR:/corpus:ro" -v "$BENIGN_DIR:/benign:ro" -v "$OUT_DIR:/out")
if [ -n "$BENIGN_LOCK" ]; then
  test -f "$BENIGN_LOCK" || { echo "lockfile not found: $BENIGN_LOCK" >&2; exit 1; }
  MOUNTS+=(-v "$BENIGN_LOCK:/lock.json:ro")
  ARGS+=(--benign-lock /lock.json)
fi

echo "image: $IMAGE"
echo "bench: $BENCH_BIN"
echo "out:   $OUT_DIR"
docker run --rm --privileged --network none \
  --memory 6g --memory-swap 6g --pids-limit 512 --cpus 4 \
  --shm-size 1g \
  "${MOUNTS[@]}" \
  -v "$BENCH_BIN:/app/creg-sandbox-bench:ro" \
  --entrypoint /app/creg-sandbox-bench \
  "$IMAGE" \
  "${ARGS[@]}" "$@"
