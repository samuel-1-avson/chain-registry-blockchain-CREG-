#!/usr/bin/env bash
# Close the #[cfg(unix)] gap: a test image with protoc/pkg-config/libssl baked in,
# then the zone-ipc suite on Linux. No apt at run time.
set -u
P4V=~/p4v
SRC="$P4V/fix-src/chain-registry"
D="sudo -n docker"
L="$P4V/unix6.log"
: > "$L"
exec >> "$L" 2>&1
echo "=== unix6 $(date -u +%FT%TZ)"
echo "source head: $(cd "$SRC" && git rev-parse --short HEAD 2>/dev/null || echo 'no git')"

mkdir -p "$P4V/rusttest"
cat > "$P4V/rusttest/Dockerfile" <<'DF'
FROM rust:1.98.1-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends pkg-config libssl-dev protobuf-compiler ca-certificates \
 && rm -rf /var/lib/apt/lists/*
DF

echo "=== image build"
$D build -t creg-rusttest:1 "$P4V/rusttest" 2>&1 | tail -4
echo "build rc=$?"
$D image inspect creg-rusttest:1 --format 'image {{.Id}}' 2>&1

echo "=== cargo test -p zone-ipc (linux)"
$D run --rm -v "$SRC:/src:ro" -w /src \
  -e CARGO_TARGET_DIR=/tmp/target -e CARGO_HOME=/tmp/cargo -e CARGO_TERM_COLOR=never \
  -e RUST_BACKTRACE=1 \
  -v p4v-rust-cargo:/tmp/cargo \
  creg-rusttest:1 bash -c 'cargo test -p zone-ipc --locked 2>&1 | tail -45; echo "TEST-RC=${PIPESTATUS[0]}"'

echo "=== unix-gated tests in the crate"
$D run --rm -v "$SRC:/src:ro" -w /src creg-rusttest:1 bash -c \
  'grep -rn "cfg(unix)" crates/zone-ipc/src/*.rs | cut -c1-120; echo "count=$(grep -rn "cfg(unix)" crates/zone-ipc/src/*.rs | wc -l)"'
echo "=== done $(date -u +%FT%TZ)"
