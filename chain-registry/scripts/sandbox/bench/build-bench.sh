#!/usr/bin/env bash
# Build the Linux creg-sandbox-bench binary. Run on the test box (P1-00) or any
# Linux host with the builder prerequisites listed in BENCH.md.
#
#   bash build-bench.sh
#
# Set CARGO_TARGET_DIR to reuse a warm target directory.
set -euo pipefail

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$KIT_DIR/../../.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/creg-bench-target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export LIBCLANG_PATH="${LIBCLANG_PATH:-/usr/lib/llvm-17/lib}"
export LLVM_CONFIG_PATH="${LLVM_CONFIG_PATH:-/usr/bin/llvm-config-17}"
export CLANG_PATH="${CLANG_PATH:-/usr/bin/clang-17}"

cd "$REPO_ROOT"
cargo build --release -p creg-sandbox-bench
echo "built: $CARGO_TARGET_DIR/release/creg-sandbox-bench"
