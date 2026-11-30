#!/usr/bin/env bash
# Canonical Linux gate runner for the CREG Rust workspace.
#
# Runs inside the creg-node-test image with the workspace bind-mounted at /src
# read-only (the container's CARGO_TARGET_DIR=/target and CARGO_HOME are
# writable volumes). Also runs directly on Linux/macOS from the repo.
#
# Usage:  bash chain-registry/scripts/gates/run-linux-gates.sh
# Output: "GATE <name> PASS|FAIL|SKIP" lines, then "SUMMARY: ..."
# Exit:   0 only when no gate failed.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

JOBS="${CARGO_BUILD_JOBS:-2}"
failures=0
results=()

run_gate() {
  local name="$1"
  shift
  echo "=== GATE ${name}: $*"
  if "$@"; then
    echo "GATE ${name} PASS"
    results+=("GATE ${name} PASS")
  else
    local status=$?
    echo "GATE ${name} FAIL (exit ${status})"
    results+=("GATE ${name} FAIL (exit ${status})")
    failures=$((failures + 1))
  fi
}

# 1. Security-freeze regression guard: identical command to the security-freeze
#    job in .github/workflows/rust-ci.yml (which runs from chain-registry/).
run_gate security-freeze bash scripts/check-security-freeze.sh

# 2. Formatting.
run_gate fmt cargo fmt --all -- --check

# 3. Workspace clippy. CI (rust-ci.yml, rust job) adds --keep-going and --locked.
run_gate clippy-workspace \
  cargo clippy --workspace --all-targets --locked --keep-going -j "${JOBS}" -- -D warnings

# 4. Production-feature clippy. Same package/feature set as the rust-ci.yml
#    phase-c-recovery job.
run_gate clippy-prod-node \
  cargo clippy --locked -j "${JOBS}" --package chain-registry-node --all-targets \
    --features phase-c-real-fleet -- -D warnings

# 5. Workspace tests. CI runs `cargo test --workspace --locked`; --no-fail-fast
#    is added here so one failing suite does not hide the later ones.
run_gate test-workspace \
  cargo test --workspace --locked --no-fail-fast -j "${JOBS}"

# 6. Production-feature node tests, single-threaded like the CI job (several
#    tests mutate process-global environment variables).
run_gate test-prod-node \
  cargo test --locked -j "${JOBS}" --package chain-registry-node \
    --features phase-c-real-fleet -- --test-threads=1

# 7. Dependency policy. CI installs cargo-deny on the fly; here it is optional.
if command -v cargo-deny >/dev/null 2>&1; then
  run_gate cargo-deny cargo deny --workspace check advisories bans sources
else
  echo "GATE cargo-deny SKIP (not installed)"
  results+=("GATE cargo-deny SKIP (not installed)")
fi

echo
echo "SUMMARY"
for line in "${results[@]}"; do
  echo "  ${line}"
done
if [ "${failures}" -ne 0 ]; then
  echo "SUMMARY: FAIL (${failures} gate(s) failed)"
  exit 1
fi
echo "SUMMARY: PASS"
