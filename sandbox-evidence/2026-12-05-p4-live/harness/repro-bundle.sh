#!/usr/bin/env bash
# Reproduce the rootfs-bundle stage from a clean cache: main (2aff374) vs the
# fix, each under BuildKit and the legacy builder. Runs detached; writes
# ~/p4v/out/*.json and ~/p4v/logs/*.log. Removes the images it creates.
set -u
D="sudo -n docker"
P4V=~/p4v
OUT=$P4V/out
LOGS=$P4V/logs
mkdir -p "$OUT" "$LOGS"
SUMMARY=$OUT/repro-summary.txt
: > "$SUMMARY"
note() { echo "$(date -u +%FT%TZ) $*" | tee -a "$SUMMARY"; }

note "START host=$(hostname -s) docker=$($D version --format '{{.Server.Version}}') buildx=$(docker buildx version | awk '{print $2}')"
note "disk-before $(df -h / | tail -1 | awk '{print $4" free of "$2}')"

# Clean BuildKit cache so nothing from earlier test-host builds is reused.
$D builder prune -af >/dev/null 2>&1
note "builder cache pruned; $($D system df --format '{{.Type}}={{.Size}}' | tr '\n' ' ')"

dangling() { $D images -f dangling=true -q --no-trunc | sort -u; }

build() { # src builder
  local src=$1 builder=$2 tag="creg-rootfs-bundle:p4v-$1-$2" log="$LOGS/build-$1-$2.log" rc before
  before=$(dangling)
  note "BUILD $src/$builder begin"
  if [ "$builder" = buildkit ]; then
    ( cd "$P4V/$src-src/chain-registry" && $D buildx build --load --no-cache --progress=plain \
        --target rootfs-bundle -t "$tag" . ) > "$log" 2>&1
  else
    ( cd "$P4V/$src-src/chain-registry" && sudo -n env DOCKER_BUILDKIT=0 docker build --no-cache \
        --target rootfs-bundle -t "$tag" . ) > "$log" 2>&1
  fi
  rc=$?
  note "BUILD $src/$builder exit=$rc"
  grep -E 'ROOTFS-DIGESTS|DEPRECATED|returned a non-zero code|ERROR|error:|test -s|Successfully built|naming to' "$log" | tail -8 | sed 's/^/    | /' | tee -a "$SUMMARY"
  if [ $rc -eq 0 ]; then
    $D run --rm --network none --entrypoint /bin/sh "$tag" -c \
      'ls -la /rootfs-out; if test -s /rootfs-out/rootfs-digests.json; then echo DIGEST-PRESENT; sha256sum /rootfs-out/rootfs-digests.json; else echo DIGEST-ABSENT; fi' \
      > "$OUT/ls-$src-$builder.txt" 2>&1
    grep -E 'DIGEST-|rootfs-digests' "$OUT/ls-$src-$builder.txt" | sed 's/^/    | /' | tee -a "$SUMMARY"
    $D run --rm --network none --entrypoint /bin/cat "$tag" /rootfs-out/rootfs-digests.json \
      > "$OUT/manifest-$src-$builder.json" 2>/dev/null || rm -f "$OUT/manifest-$src-$builder.json"
    # Equivalence: the committed generator must verify main's heredoc output.
    $D run --rm --network none -v "$P4V/fix-src/chain-registry/config/sandbox/rootfs-digests.py:/tmp/rd.py:ro" \
      --entrypoint python3 "$tag" /tmp/rd.py verify /rootfs-out > "$OUT/crossverify-$src-$builder.txt" 2>&1
    note "CROSSVERIFY $src/$builder exit=$? $(tail -1 "$OUT/crossverify-$src-$builder.txt" | cut -c1-200)"
  fi
  $D image rm "$tag" >/dev/null 2>&1
  # Remove only dangling images this build created (legacy intermediates);
  # pre-existing untagged images on the box are left alone.
  comm -13 <(echo "$before") <(dangling) | while read -r id; do
    [ -n "$id" ] && $D image rm "$id" >/dev/null 2>&1
  done
  $D builder prune -af >/dev/null 2>&1
  note "disk-after $src/$builder $(df -h / | tail -1 | awk '{print $4" free"}')"
}

build main buildkit
build main legacy
build fix buildkit
build fix legacy

note "COMPARE manifests"
for f in "$OUT"/manifest-*.json; do note "  $(sha256sum "$f" | awk '{print $1}') $(basename "$f")"; done
if [ -f "$OUT/manifest-main-buildkit.json" ] && [ -f "$OUT/manifest-fix-buildkit.json" ]; then
  if cmp -s "$OUT/manifest-main-buildkit.json" "$OUT/manifest-fix-buildkit.json"; then
    note "MANIFEST main-buildkit == fix-buildkit (byte-identical)"
  else
    note "MANIFEST main-buildkit != fix-buildkit"; diff "$OUT/manifest-main-buildkit.json" "$OUT/manifest-fix-buildkit.json" | tee -a "$SUMMARY"
  fi
fi
if [ -f "$OUT/manifest-fix-legacy.json" ] && [ -f "$OUT/manifest-fix-buildkit.json" ]; then
  cmp -s "$OUT/manifest-fix-legacy.json" "$OUT/manifest-fix-buildkit.json" \
    && note "MANIFEST fix-legacy == fix-buildkit (byte-identical)" \
    || note "MANIFEST fix-legacy != fix-buildkit"
fi
note "END"
