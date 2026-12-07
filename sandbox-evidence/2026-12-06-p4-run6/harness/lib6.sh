# shellcheck shell=bash
# Shared helpers for the P4 run-6 scripts. Test box only; sourced, not run.
#
# Everything this session creates lives under project `creg-shadow` and
# ~/p4v6. Nothing here touches other containers on the box (the r8* stack),
# and nothing ever runs `down -v` without `-p creg-shadow`.
P6="$HOME/p4v6"
LIVE="$P6/live"
RAW="$LIVE/raw"
SECRET="$P6/secret/zone.env"
D="sudo -n docker"
PROJECT=creg-shadow
SRC="${SRC:-$P6/src-main/chain-registry}"
PROBE_DIR="$P6/probe"
CASES="$P6/cases"
OVERRIDE="$P6/compose.shadow.yml"
PYIMG="python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
SBX="${PROJECT}-creg-sandboxd-1"
CNS="${PROJECT}-creg-consensusd-1"
GW="${PROJECT}-creg-gateway-1"
AGR="${PROJECT}-creg-agent-runner-1"
# Run 5's images (7f13c54) carry exactly main's runtime (13b6f82 adds docs only).
# The run-6 follow-up rebuilds all four at the merged 6297e0b, which includes the
# container-/dev fix; that revision is accepted for the post-fix verification.
ACCEPT_REVS="7f13c540866016d4f42e5cce2a24d52f5ace776e 13b6f82eaa39219bdb6cc13da92e8492be54c432 6297e0bc654d7841d93ec15b952a521b45d26ef5"
IMAGES="creg-validator-gateway:v2 creg-validator-consensusd:v2 creg-validator-sandboxd:v2 creg-validator-agent-runner:v2"
mkdir -p "$RAW" "$PROBE_DIR" "$CASES"
HOST="$(hostname -s)"
REV="$(cat "${SRC%/chain-registry}/REVISION" 2>/dev/null || echo unknown)"
FAILS=0

ts() { date -u +%FT%TZ; }
note() { echo "$(ts) $*" | tee -a "$LIVE/run.log"; }

# record CHECK RESULT IMAGE "COMMAND" RAWFILE   (run-5 checks.jsonl schema)
record() {
  python3 - "$1" "$2" "$3" "$4" "$5" "$REV" "$HOST" >> "$LIVE/checks.jsonl" <<'PY'
import json, sys, datetime
check, result, image, cmd, raw, rev, host = sys.argv[1:8]
try:
    lines = open(raw, errors="replace").read().splitlines()
except OSError:
    lines = []
print(json.dumps({
    "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "check": check, "result": result, "host": host, "image": image,
    "commit": rev, "command": cmd, "raw": raw.rsplit("/", 1)[-1],
    "excerpt": lines[-25:],
}, sort_keys=True))
PY
  note "CHECK $1 => $2"
  [ "$2" = fail ] && FAILS=$((FAILS + 1))
  return 0
}

# compose ARGS...   always -p creg-shadow, the shadow override, the test secret
compose() {
  ( cd "$SRC" && $D compose -p "$PROJECT" -f docker-compose.validator-v2.yml \
      -f "$OVERRIDE" --env-file "$SECRET" ${EXTRA_ENV:+--env-file "$EXTRA_ENV"} "$@" )
}

# probe UID:GID "G1,G2" ARGS...   zone3_probe.py in a locked-down container
probe() {
  local user="$1" groups="$2" g; shift 2
  local ga=()
  for g in ${groups//,/ }; do ga+=(--group-add "$g"); done
  $D run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user "$user" "${ga[@]}" --tmpfs /tmp --env-file "$SECRET" \
    -v "${PROJECT}_creg_zone_ipc:/run/creg-ipc" \
    -v "${PROJECT}_creg_sandbox_inbox:/var/lib/creg-sandbox/inbox" \
    -v "$PROBE_DIR:/probe:ro" \
    -v "$SRC/crates/validator/tests/fixtures/sandbox-corpus:/corpus:ro" \
    -v "$CASES:/cases:ro" \
    "$PYIMG" python3 -I -B /probe/zone3_probe.py "$@"
}

# ipc_ls: numeric listing of the IPC volume (read-only mount, no network)
ipc_ls() {
  $D run --rm --network none -v "${PROJECT}_creg_zone_ipc:/ipc:ro" "$PYIMG" \
    sh -c 'stat -c "%a %u %g %n" /ipc; for s in /ipc/*.sock; do stat -c "%A %u %g %n" "$s"; done'
}

# env_line CONTAINER NAME: print one env var of a container, never the others
env_line() {
  $D inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$1" | grep "^$2=" || echo "$2=<unset>"
}

# wait_stable: all four zones running, no restarts, for 20 s in a row (max 120 s)
wait_stable() {
  local i ok c st
  for i in $(seq 1 24); do
    ok=1
    for c in "$GW" "$CNS" "$SBX" "$AGR"; do
      st="$($D inspect -f '{{.State.Status}} {{.RestartCount}}' "$c" 2>&1)"
      [ "$st" = "running 0" ] || ok=0
    done
    if [ "$ok" = 1 ]; then
      sleep 20
      for c in "$GW" "$CNS" "$SBX" "$AGR"; do
        st="$($D inspect -f '{{.State.Status}} {{.RestartCount}}' "$c" 2>&1)"
        [ "$st" = "running 0" ] || ok=0
      done
      [ "$ok" = 1 ] && return 0
    fi
    sleep 5
  done
  return 1
}

zone_states() {
  local c
  for c in "$GW" "$CNS" "$SBX" "$AGR"; do
    echo "$c: $($D inspect -f '{{.State.Status}} exit={{.State.ExitCode}} restarts={{.RestartCount}}' "$c" 2>&1)"
  done
}

finish() {
  note "DONE $(basename "$0") fails=$FAILS"
  [ "$FAILS" -eq 0 ]
}
