#!/usr/bin/env bash
# P1-06 sandbox corpus gate.
#
# Runs the P1-02 malicious corpus and the P1-03 benign corpus through the real
# Stage 2 sandbox, then applies the baseline-mode thresholds in
# sandbox-thresholds.json. This is a release gate: run it on the dedicated test
# box (P1-00) against the exact node-runtime image being released.
#
#   CREG_BENCH_IMAGE=us-central1-docker.pkg.dev/.../creg-node:TAG \
#     bash scripts/gates/sandbox-corpus.sh
#
#   bash scripts/gates/sandbox-corpus.sh --quick 20     # smoke, npm only
#   bash scripts/gates/sandbox-corpus.sh --report /path/report.json  # re-check
#
# Output: <out>/sandbox-gate-summary.log (also copied to
# ~/.cargo-targets/sandbox-gate/sandbox-gate-summary.log), report.json,
# cases.jsonl and runner.log. The full run takes ~50 minutes.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CHECK="$SCRIPT_DIR/sandbox-corpus-check.py"
THRESHOLDS="$SCRIPT_DIR/sandbox-thresholds.json"
ENV_FILE="${CREG_SANDBOX_GATE_ENV:-$SCRIPT_DIR/sandbox-corpus.env}"

# Git Bash on Windows hands MSYS paths (/c/...) to a native python3, which
# reads them as C:\c\...; convert only when cygpath exists (no-op on Linux).
to_native() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -w "$1"
  else
    printf '%s' "$1"
  fi
}
CHECK_NATIVE="$(to_native "$CHECK")"
THRESHOLDS_NATIVE="$(to_native "$THRESHOLDS")"

if [[ -f "$ENV_FILE" ]]; then
  # Local, gitignored: CREG_BENCH_IMAGE=..., CREG_BENCH_BIN=..., etc.
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi

IMAGE="${CREG_BENCH_IMAGE:-}"
BENCH="${CREG_BENCH_BIN:-$HOME/creg-bench-target/release/creg-sandbox-bench}"
OUT="${CREG_SANDBOX_GATE_OUT:-}"
LOCK="${CREG_BENIGN_LOCK:-$REPO_ROOT/scripts/sandbox/benign-corpus.lock.json}"
BENIGN_DIR="${CREG_BENIGN_DIR:-/var/lib/creg-sandbox/corpus}"
QUICK=0
LIMIT=20
REPORT=""
BUILD=0
PULL=1

usage() {
  cat <<'EOF'
Usage: sandbox-corpus.sh [options]

Options:
  --image IMAGE       node-runtime image to test (or CREG_BENCH_IMAGE)
  --bench-bin PATH    creg-sandbox-bench binary (default ~/creg-bench-target/release/...)
  --out DIR           output directory (default ~/.cargo-targets/sandbox-gate/<UTC>)
  --quick [N]         smoke run: malicious corpus + first N npm packages (default 20)
  --report PATH       check an existing report; do not run the harness
  --build             build the bench binary if it is missing
  --no-pull           do not docker pull the image when it is absent
  -h, --help          this text

Environment:
  CREG_BENCH_IMAGE, CREG_BENCH_BIN, CREG_BENIGN_LOCK, CREG_BENIGN_DIR,
  CREG_SANDBOX_GATE_OUT, CREG_SANDBOX_GATE_ENV (default scripts/gates/sandbox-corpus.env).
EOF
}

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --image)
      IMAGE="${2:?--image needs a value}"
      shift 2
      ;;
    --bench-bin)
      BENCH="${2:?--bench-bin needs a value}"
      shift 2
      ;;
    --out)
      OUT="${2:?--out needs a value}"
      shift 2
      ;;
    --quick)
      QUICK=1
      if [[ "${2:-}" =~ ^[0-9]+$ ]]; then
        LIMIT="$2"
        shift 2
      else
        LIMIT=20
        shift
      fi
      ;;
    --report)
      REPORT="${2:?--report needs a value}"
      shift 2
      ;;
    --build)
      BUILD=1
      shift
      ;;
    --no-pull)
      PULL=0
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "sandbox-corpus: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -n "$REPORT" ]]; then
  [[ -f "$REPORT" ]] || { echo "sandbox-corpus: report not found: $REPORT" >&2; exit 2; }
  if [[ -z "$OUT" ]]; then
    OUT="$(cd "$(dirname "$REPORT")" && pwd)"
  fi
  mkdir -p "$OUT"
  SUMMARY="$OUT/sandbox-gate-summary.log"
  check_args=(--report "$(to_native "$REPORT")" --thresholds "$THRESHOLDS_NATIVE" --summary "$(to_native "$SUMMARY")" --image "$IMAGE" --bench "$(to_native "$BENCH")")
  if [[ "$QUICK" -eq 1 ]]; then
    check_args+=(--quick)
  fi
  python3 "$CHECK_NATIVE" "${check_args[@]}"
  exit $?
fi

[[ -n "$IMAGE" ]] || { echo "sandbox-corpus: CREG_BENCH_IMAGE (or --image) is required" >&2; exit 2; }
[[ -f "$LOCK" ]] || { echo "sandbox-corpus: benign lockfile not found: $LOCK" >&2; exit 2; }
[[ -d "$BENIGN_DIR" ]] || { echo "sandbox-corpus: benign corpus directory not found: $BENIGN_DIR" >&2; exit 2; }

if [[ ! -f "$BENCH" ]]; then
  if [[ "$BUILD" -eq 1 ]]; then
    echo "sandbox-corpus: building $BENCH"
    bash "$REPO_ROOT/scripts/sandbox/bench/build-bench.sh"
  else
    echo "sandbox-corpus: bench binary not found: $BENCH (use --build or --bench-bin)" >&2
    exit 2
  fi
fi
[[ -f "$BENCH" ]] || { echo "sandbox-corpus: bench binary still missing: $BENCH" >&2; exit 2; }

if [[ -z "$OUT" ]]; then
  OUT="$HOME/.cargo-targets/sandbox-gate/$(date -u +%Y%m%dT%H%M%SZ)"
fi
mkdir -p "$OUT"
SUMMARY="$OUT/sandbox-gate-summary.log"

FREE_KB="$(df -Pk "$OUT" | awk 'NR==2 {print $4}')"
FREE_KB="${FREE_KB:-0}"
if [[ "$FREE_KB" -lt 2097152 ]]; then
  echo "sandbox-corpus: need at least 2 GiB free under $OUT (have ${FREE_KB} KiB)" >&2
  exit 2
fi

DOCKER=(docker)
SUDO=()
if ! docker info >/dev/null 2>&1; then
  DOCKER=(sudo docker)
  SUDO=(sudo)
fi

if ! "${DOCKER[@]}" image inspect "$IMAGE" >/dev/null 2>&1; then
  if [[ "$PULL" -eq 1 ]]; then
    for attempt in 1 2 3; do
      echo "sandbox-corpus: pulling $IMAGE (attempt $attempt/3)"
      if "${DOCKER[@]}" pull "$IMAGE"; then
        break
      fi
      sleep 10
    done
  fi
fi
"${DOCKER[@]}" image inspect "$IMAGE" >/dev/null 2>&1 || {
  echo "sandbox-corpus: image not available locally: $IMAGE" >&2
  exit 2
}

BENCH_ARGS=(--baseline)
if [[ "$QUICK" -eq 1 ]]; then
  BENCH_ARGS+=(--benign-limit "$LIMIT" --benign-ecosystems npm)
fi

echo "sandbox-corpus: image=$IMAGE"
echo "sandbox-corpus: bench=$BENCH"
echo "sandbox-corpus: lock=$LOCK"
echo "sandbox-corpus: benign_dir=$BENIGN_DIR"
echo "sandbox-corpus: out=$OUT"
echo "sandbox-corpus: args=${BENCH_ARGS[*]}"

set +e
if [[ "${#SUDO[@]}" -gt 0 ]]; then
  "${SUDO[@]}" env "CREG_BENIGN_LOCK=$LOCK" "CREG_BENIGN_DIR=$BENIGN_DIR" \
    bash "$REPO_ROOT/scripts/sandbox/bench/run-bench.sh" "$IMAGE" "$BENCH" "$OUT" "${BENCH_ARGS[@]}" \
    2>&1 | tee "$OUT/runner.log"
else
  CREG_BENIGN_LOCK="$LOCK" CREG_BENIGN_DIR="$BENIGN_DIR" \
    bash "$REPO_ROOT/scripts/sandbox/bench/run-bench.sh" "$IMAGE" "$BENCH" "$OUT" "${BENCH_ARGS[@]}" \
    2>&1 | tee "$OUT/runner.log"
fi
RUNNER_RC=${PIPESTATUS[0]}
set -e

if [[ ! -f "$OUT/report.json" ]]; then
  {
    echo "SANDBOX GATE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "GATE sandbox-runner FAIL (run-bench.sh exit ${RUNNER_RC}; no report.json)"
    echo "SUMMARY: FAIL (1 gate(s) failed)"
  } | tee "$SUMMARY"
  exit 1
fi

check_args=(--report "$(to_native "$OUT/report.json")" --thresholds "$THRESHOLDS_NATIVE" --summary "$(to_native "$SUMMARY")"
  --image "$IMAGE" --bench "$(to_native "$BENCH")" --runner-rc "$RUNNER_RC")
if [[ "$QUICK" -eq 1 ]]; then
  check_args+=(--quick)
fi
set +e
python3 "$CHECK_NATIVE" "${check_args[@]}"
CHECK_RC=$?
set -e

LATEST_DIR="${CREG_SANDBOX_GATE_LATEST:-$HOME/.cargo-targets/sandbox-gate}"
mkdir -p "$LATEST_DIR"
cp "$SUMMARY" "$LATEST_DIR/sandbox-gate-summary.log"
echo "sandbox-corpus: summary=$SUMMARY"
echo "sandbox-corpus: latest=$LATEST_DIR/sandbox-gate-summary.log"
exit "$CHECK_RC"
