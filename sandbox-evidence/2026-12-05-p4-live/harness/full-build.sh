#!/usr/bin/env bash
# Clean full build of the P4 images from the staged fix source (detached).
# Usage: full-build.sh <full-commit-sha>
# Builds creg-sandboxd with --no-cache first (clean), then creg-consensusd and
# node-runtime reusing only the cache that clean build produced.
set -u
REV="${1:?commit sha required}"
P4V=~/p4v
SRC="$P4V/fix-src/chain-registry"
OUT="$P4V/out"
LOGS="$P4V/logs"
SUM="$OUT/full-build-summary.txt"
mkdir -p "$OUT" "$LOGS"
: > "$SUM"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$SUM"; }
D="sudo -n docker"

log "START host=$(hostname -s) rev=$REV docker=$($D version --format '{{.Server.Version}}') nproc=$(nproc) mem=$(free -g | awk '/Mem:/{print $2}')G"
log "disk-before $(df -h / | awk 'NR==2{print $4}') free"
log "builder-cache-before $($D system df --format '{{.Type}}={{.Size}}' | tr '\n' ' ')"

build() { # target tag extra-flags...
  local target="$1" tag="$2"; shift 2
  log "BUILD $target -> $tag begin flags=[$*]"
  local t0=$(date +%s)
  ( cd "$SRC" && $D buildx build --load --progress=plain "$@" \
      --build-arg SOURCE_REVISION="$REV" --build-arg CARGO_BUILD_JOBS=4 \
      --target "$target" -t "$tag" . ) > "$LOGS/full-$target.log" 2>&1
  local rc=$?
  log "BUILD $target exit=$rc secs=$(( $(date +%s) - t0 ))"
  tail -3 "$LOGS/full-$target.log" | sed 's/^/    | /' | tee -a "$SUM"
  return $rc
}

build creg-sandboxd creg-validator-sandboxd:v2 --no-cache || { log "ABORT sandboxd build failed"; exit 1; }
grep -E 'ROOTFS-DIGESTS-(WRITTEN|VERIFIED)' "$LOGS/full-creg-sandboxd.log" | sed 's/^/    | /' | tee -a "$SUM"
build creg-consensusd creg-validator-consensusd:v2 || log "WARN consensusd build failed"
build node-runtime creg-node:p4v || log "WARN node-runtime build failed"

for img in creg-validator-sandboxd:v2 creg-validator-consensusd:v2 creg-node:p4v; do
  log "IMAGE $img id=$($D image inspect -f '{{.Id}}' "$img" 2>/dev/null) revision=$($D image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$img" 2>/dev/null) user=$($D image inspect -f '{{.Config.User}}' "$img" 2>/dev/null) size=$($D image inspect -f '{{.Size}}' "$img" 2>/dev/null)"
done

log "ROOTFS in creg-validator-sandboxd:v2"
$D run --rm --network none --entrypoint sh creg-validator-sandboxd:v2 -c '
  ls -la /var/lib/creg-rootfs;
  sha256sum /var/lib/creg-rootfs/rootfs-digests.json;
  for e in npm pip cargo rubygems maven; do printf "%s files=%s\n" "$e" "$(find /var/lib/creg-rootfs/$e -type f | wc -l)"; done;
  /usr/bin/nsjail --help 2>&1 | head -1' 2>&1 | sed 's/^/    | /' | tee -a "$SUM"
$D run --rm --network none --entrypoint cat creg-validator-sandboxd:v2 /var/lib/creg-rootfs/rootfs-digests.json > "$OUT/manifest-full-sandboxd.json" 2>&1
log "manifest vs fix/buildkit bundle: $(cmp -s "$OUT/manifest-full-sandboxd.json" "$OUT/manifest-fix-buildkit.json" && echo IDENTICAL || echo DIFFERENT)"
log "disk-after $(df -h / | awk 'NR==2{print $4}') free"
log "DONE"
