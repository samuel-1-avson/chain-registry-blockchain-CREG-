#!/usr/bin/env bash
# Close the #[cfg(unix)] gap: a test image with protoc/pkg-config/libssl baked in,
# then the zone-ipc suite on Linux, run as a NON-ROOT user. No apt at run time.
#
# Why non-root: peer_policy_allows_bound_sender_roundtrip and
# peer_policy_drops_valid_mac_when_declared_sender_is_not_bound_to_uid return
# early when euid == 0 (a policy cannot name UID 0; crates/zone-ipc/src/lib.rs
# non_root_test_uid). Run as root they report "ok" having tested nothing, so
# this script fails if any test printed the skip line or any of the seven
# unix-gated tests is missing from the "... ok" list.
# (Original version kept as unix6.orig.sh.)
set -uo pipefail
P4V=~/p4v
SRC="${SRC:-$P4V/fix-src/chain-registry}"
D="sudo -n docker"
L="$P4V/unix6.log"
OUT="$P4V/unix6-test-output.txt"
TEST_UID="${TEST_UID:-$(id -u)}"
[ "$TEST_UID" = "0" ] && TEST_UID=1000
TEST_GID="${TEST_GID:-$TEST_UID}"
UNIX_TESTS="unix_socket_enforces_0600_mode_and_peercred_uid_allowlist
peer_policy_socket_uses_parent_group_and_0660
peer_policy_allows_bound_sender_roundtrip
peer_policy_drops_valid_mac_when_declared_sender_is_not_bound_to_uid
peer_policy_drops_uid_outside_the_allowlist_before_handler
world_writable_non_sticky_socket_dir_is_refused
client_expected_server_uid_accepts_match_and_refuses_mismatch"
: > "$L"
exec >> "$L" 2>&1
echo "=== unix6 $(date -u +%FT%TZ)"
echo "source: ${SRC/#$HOME/\~} revision: $(cat "$SRC/../REVISION" 2>/dev/null || (cd "$SRC" && git rev-parse --short HEAD 2>/dev/null) || echo unknown)"

mkdir -p "$P4V/rusttest"
cat > "$P4V/rusttest/Dockerfile" <<'DF'
FROM rust:1.98.1-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends pkg-config libssl-dev protobuf-compiler ca-certificates \
 && rm -rf /var/lib/apt/lists/*
DF

echo "=== image build"
$D build -t creg-rusttest:1 "$P4V/rusttest" 2>&1 | tail -4
echo "build rc=${PIPESTATUS[0]}"
if ! $D image inspect creg-rusttest:1 --format 'image {{.Id}}'; then
  echo "RESULT FAIL (no test image)"
  exit 1
fi

echo "=== cargo home volume owned by ${TEST_UID}:${TEST_GID}"
$D run --rm -v p4v-rust-cargo:/tmp/cargo creg-rusttest:1 chown -R "${TEST_UID}:${TEST_GID}" /tmp/cargo
echo "chown rc=$?"

echo "=== cargo test -p zone-ipc (linux, non-root)"
$D run --rm --user "${TEST_UID}:${TEST_GID}" -v "$SRC:/src:ro" -w /src \
  -e HOME=/tmp -e CARGO_TARGET_DIR=/tmp/target -e CARGO_HOME=/tmp/cargo \
  -e CARGO_TERM_COLOR=never -e RUST_BACKTRACE=1 \
  -v p4v-rust-cargo:/tmp/cargo \
  creg-rusttest:1 bash -c 'echo "container-uid=$(id -u)"; exec cargo test -p zone-ipc --locked -- --show-output' \
  > "$OUT" 2>&1
rc=$?
echo "TEST-RC=$rc"
fail=0
[ "$rc" -eq 0 ] || fail=1
grep -E '^container-uid=' "$OUT"
grep -E '^container-uid=0$' "$OUT" >/dev/null && { echo "RAN-AS-ROOT"; fail=1; }
grep -E '^test result:' "$OUT"
skips=$(grep -c 'skipping peer-UID policy test' "$OUT" || true)
echo "SKIPPED-AS-ROOT=$skips"
[ "$skips" -eq 0 ] || fail=1
ok=0
for t in $UNIX_TESTS; do
  if grep -qE "^test tests::${t} \.\.\. ok$" "$OUT"; then
    echo "UNIX-OK $t"; ok=$((ok + 1))
  else
    echo "UNIX-MISSING $t"; fail=1
  fi
done
echo "--- last 45 lines of cargo output"
tail -45 "$OUT"
if [ "$fail" -eq 0 ]; then
  echo "RESULT PASS unix_tests_ok=${ok}/7"
else
  echo "RESULT FAIL unix_tests_ok=${ok}/7"
fi
echo "=== done $(date -u +%FT%TZ)"
