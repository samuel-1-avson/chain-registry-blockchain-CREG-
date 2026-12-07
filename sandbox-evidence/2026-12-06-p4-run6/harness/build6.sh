#!/usr/bin/env bash
# P4 run 6 follow-up: rebuild the four v2 images at the merged commit.
# creg-sandboxd is built --no-cache (clean); the other three reuse the stages
# that build produced. Detached by launch-build6.sh; read build6.log.
set -u
P6="$HOME/p4v6"
SRC="$P6/src-fix/chain-registry"
LOG="$P6/build6.log"
D="sudo -n docker"
REV="${1:?commit sha required}"

: > "$LOG"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$LOG"; }

[ -f "$SRC/Dockerfile" ] || { log "REFUSE no Dockerfile under src-fix"; exit 1; }
log "START rev=$REV host=$(hostname -s) docker=$($D version --format '{{.Server.Version}}') nproc=$(nproc)"
log "disk-before avail=$(df -h / | awk 'NR==2{print $4}')"

build() { # target tag extra-flags...
  local target="$1" tag="$2"; shift 2
  local t0
  t0=$(date +%s)
  log "BUILD $target -> $tag begin [$*]"
  ( cd "$SRC" && $D buildx build --load --progress=plain "$@" \
      --build-arg SOURCE_REVISION="$REV" --build-arg CARGO_BUILD_JOBS=4 \
      --target "$target" -t "$tag" . ) > "$P6/build6-$target.log" 2>&1
  local rc=$?
  log "BUILD $target exit=$rc secs=$(( $(date +%s) - t0 ))"
  tail -3 "$P6/build6-$target.log" | sed 's/^/    | /' | tee -a "$LOG"
  [ "$rc" -eq 0 ] || { log "ABORT $target failed"; exit 1; }
}

build creg-sandboxd creg-validator-sandboxd:v2 --no-cache
grep -E 'ROOTFS-DIGESTS-(WRITTEN|VERIFIED)' "$P6/build6-creg-sandboxd.log" | sed 's/^/    | /' | tee -a "$LOG"
build creg-gateway creg-validator-gateway:v2
build creg-consensusd creg-validator-consensusd:v2
build creg-agent-runner creg-validator-agent-runner:v2

for svc in gateway consensusd sandboxd agent-runner; do
  t="creg-validator-$svc:v2"
  log "IMAGE $t id=$($D image inspect -f '{{.Id}}' "$t" 2>/dev/null) revision=$($D image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$t" 2>/dev/null) user=$($D image inspect -f '{{.Config.User}}' "$t" 2>/dev/null) size=$($D image inspect -f '{{.Size}}' "$t" 2>/dev/null)"
done
log "cfg-in-image:"
$D run --rm --network none --entrypoint sh creg-validator-sandboxd:v2 -c 'grep -A3 "src: \"/dev\"" /app/config/sandbox/nsjail-seccomp.cfg' 2>&1 | sed 's/^/    | /' | tee -a "$LOG"
log "disk-after avail=$(df -h / | awk 'NR==2{print $4}')"
log "DONE"
