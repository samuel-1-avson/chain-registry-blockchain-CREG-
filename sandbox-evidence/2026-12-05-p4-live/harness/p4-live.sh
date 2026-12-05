#!/usr/bin/env bash
# P4-03/P4-04/P4-06 live checks on the disposable test box.
# Usage: p4-live.sh <full-commit-sha>
# Starts creg-sandboxd and creg-consensusd from docker-compose.validator-v2.yml
# (project p4v, --no-deps --no-build), then probes them. Leaves the stack up;
# p4-down.sh tears it down. Every check appends one JSON line to
# ~/p4v/live/checks.jsonl and keeps its raw output under ~/p4v/live/raw/.
# The zone token is test-only, generated here, and never printed.
set -u
REV="${1:?commit sha required}"
P4V=~/p4v
SRC="$P4V/fix-src/chain-registry"
LIVE="$P4V/live"
RAW="$LIVE/raw"
SECRET="$P4V/secret/zone.env"
D="sudo -n docker"
PROJECT=p4v
SBX="${PROJECT}-creg-sandboxd-1"
CNS="${PROJECT}-creg-consensusd-1"
PYIMG="python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
CORPUS="$SRC/crates/validator/tests/fixtures/sandbox-corpus"
mkdir -p "$RAW" "$P4V/probe"
[ -f /tmp/zone3_probe.py ] && cp /tmp/zone3_probe.py "$P4V/probe/zone3_probe.py"
[ -f "$P4V/probe/zone3_probe.py" ] || { echo "probe missing"; exit 1; }
HOST="$(hostname -s)"

ts() { date -u +%FT%TZ; }
note() { echo "$(ts) $*" | tee -a "$LIVE/run.log"; }
# record CHECK RESULT IMAGE "COMMAND" RAWFILE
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
}
compose() { ( cd "$SRC" && $D compose -p "$PROJECT" -f docker-compose.validator-v2.yml ${OVERRIDE:+-f "$OVERRIDE"} ${OVERRIDE2:+-f "$OVERRIDE2"} --env-file "$SECRET" "$@" ); }
probe() { # USER GROUPADD ARGS...
  local user="$1" groupadd="$2"; shift 2
  $D run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user "$user" ${groupadd:+--group-add "$groupadd"} --tmpfs /tmp \
    --env-file "$SECRET" \
    -v "${PROJECT}_creg_zone_ipc:/run/creg-ipc" \
    -v "${PROJECT}_creg_sandbox_inbox:/var/lib/creg-sandbox/inbox" \
    -v "$P4V/probe:/probe:ro" -v "$CORPUS:/corpus:ro" \
    "$PYIMG" python3 -I -B /probe/zone3_probe.py "$@"
}
SBX_IMG=creg-validator-sandboxd:v2
CNS_IMG=creg-validator-consensusd:v2

: > "$LIVE/run.log"
note "START host=$HOST rev=$REV"

# ── 0. host and image facts ────────────────────────────────────────────────
{
  echo "kernel: $(uname -r)"; . /etc/os-release; echo "os: $PRETTY_NAME"
  echo "nproc: $(nproc) mem: $(free -g | awk '/Mem:/{print $2}')G disk-free: $(df -h / | awk 'NR==2{print $4}')"
  echo "docker: $($D version --format '{{.Server.Version}}')"
  echo "compose: $($D compose version --short 2>&1)"
  echo "apparmor enabled: $(cat /sys/module/apparmor/parameters/enabled)"
  for img in $SBX_IMG $CNS_IMG; do
    echo "image $img id=$($D image inspect -f '{{.Id}}' $img) revision=$($D image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' $img) user=$($D image inspect -f '{{.Config.User}}' $img)"
  done
  echo "port 9000 listeners: $(ss -ltnH 'sport = :9000' | wc -l)"
} > "$RAW/00-host.txt" 2>&1
cat "$RAW/00-host.txt" | tee -a "$LIVE/run.log"
record host-facts info "$SBX_IMG" "uname; docker version; docker image inspect" "$RAW/00-host.txt"

# Port 9000 may already be taken on the test box; publishing it is not part
# of P4-03/P4-04, so a test-host-only override drops it (never committed).
OVERRIDE=""
if [ "$(ss -ltnH 'sport = :9000' | wc -l)" != "0" ]; then
  OVERRIDE="$P4V/compose.no-host-ports.yml"
  printf 'services:\n  creg-consensusd:\n    ports: !reset []\n' > "$OVERRIDE"
  note "port 9000 busy: using test-host override $OVERRIDE (drops consensusd host port only)"
fi
# Optional TEST-HOST-ONLY deviation (never committed), selected by the caller:
# SYSTEMPATHS=unconfined drops Docker's /proc masks for creg-sandboxd so nsjail
# can mount the jail's own procfs. Run 3 showed the committed profile cannot.
OVERRIDE2=""
RUN_CONFIG="committed compose profile"
if [ "${SYSTEMPATHS:-}" = unconfined ]; then
  OVERRIDE2="$P4V/compose.systempaths-unconfined.yml"
  cat > "$OVERRIDE2" <<'YML'
services:
  creg-sandboxd:
    security_opt: !override
      - no-new-privileges:true
      - seccomp=./config/sandbox/zone3-docker-seccomp.json
      - apparmor=creg-zone3-sandbox
      - systempaths=unconfined
YML
  RUN_CONFIG="committed compose profile + TEST-HOST-ONLY systempaths=unconfined on creg-sandboxd"
fi
note "run configuration: $RUN_CONFIG"

# ── token (test-only) ──────────────────────────────────────────────────────
if [ ! -s "$SECRET" ]; then
  install -d -m 700 "$P4V/secret"
  ( umask 077; printf 'CREG_ZONE_IPC_TOKEN=%s\n' "$(openssl rand -hex 32)" > "$SECRET" )
fi
note "test-only zone token at $SECRET (mode $(stat -c %a "$SECRET"), not printed)"

# ── 1a. AppArmor profile ───────────────────────────────────────────────────
{
  sudo -n apparmor_parser -r -W "$SRC/config/sandbox/zone3-apparmor.profile" && echo "apparmor_parser rc=0"
  sudo -n grep '^creg-zone3-sandbox ' /sys/kernel/security/apparmor/profiles
} > "$RAW/01a-apparmor.txt" 2>&1
grep -q '^creg-zone3-sandbox ' "$RAW/01a-apparmor.txt" && r=pass || r=fail
record apparmor-profile-loaded "$r" "-" "sudo apparmor_parser -r -W config/sandbox/zone3-apparmor.profile" "$RAW/01a-apparmor.txt"

$D pull -q "$PYIMG" > "$RAW/01b-pull-python.txt" 2>&1

# ── 1b. start creg-sandboxd from the committed compose file ────────────────
compose config --services > "$RAW/01c-compose-services.txt" 2>&1
wait_online() { # CONTAINER PATTERN OUTFILE
  for i in $(seq 1 60); do
    st="$($D inspect -f '{{.State.Status}}' "$1" 2>/dev/null)"
    $D logs "$1" 2>&1 | grep -q "$2" && break
    { [ "$st" = "exited" ] || [ "$st" = "dead" ]; } && break
    sleep 2
  done
  $D logs "$1" > "$3" 2>&1
  echo "state: $($D inspect -f '{{.State.Status}} exit={{.State.ExitCode}} restarts={{.RestartCount}}' "$1" 2>&1)" >> "$3"
  grep -q "$2" "$3"
}
compose up -d --no-deps --no-build creg-sandboxd > "$RAW/01c-compose-up-sandboxd.txt" 2>&1
note "compose up sandboxd rc=$?"
wait_online "$SBX" 'creg-sandboxd online' "$RAW/01d-sandboxd-startup.log" && r=pass || r=fail
$D run --rm --network none -v "${PROJECT}_creg_zone_ipc:/ipc:ro" "$PYIMG" ls -lnd /ipc >> "$RAW/01d-sandboxd-startup.log" 2>&1
record sandboxd-start "$r" "$SBX_IMG" "docker compose -p p4v -f docker-compose.validator-v2.yml up -d --no-deps --no-build creg-sandboxd" "$RAW/01d-sandboxd-startup.log"
WORKAROUND=none
if [ "$r" = fail ] && grep -qi 'permission denied' "$RAW/01d-sandboxd-startup.log"; then
  # TEST-HOST-ONLY WORKAROUND (never committed): the shared IPC volume root is
  # created root:root 0755 from the image, so the non-root zones cannot create
  # their sockets. Give it to group 200000 (both sandboxd and consensusd carry
  # that group in the v2 compose file) and retry, so the remaining checks run.
  # The marker file keeps the volume non-empty: Docker re-copies the image's
  # /run/creg-ipc (owner and mode included) into an EMPTY named volume every
  # time a container is created, which silently undid the chown in run 2.
  WORKAROUND="ipc-volume-root chown 0:200000 chmod 3770 + marker file"
  $D run --rm --network none -v "${PROJECT}_creg_zone_ipc:/ipc" "$PYIMG" \
    sh -c 'chown 0:200000 /ipc && chmod 3770 /ipc && echo test-host-only > /ipc/.p4v-test-host-prepared && chmod 0444 /ipc/.p4v-test-host-prepared && ls -lan /ipc' > "$RAW/01e-ipc-workaround.txt" 2>&1
  record test-host-workaround-ipc-dir applied "$PYIMG" "docker run --rm -v p4v_creg_zone_ipc:/ipc python sh -c 'chown 0:200000 /ipc; chmod 3770 /ipc; write /ipc/.p4v-test-host-prepared'" "$RAW/01e-ipc-workaround.txt"
  compose up -d --no-deps --no-build --force-recreate creg-sandboxd > "$RAW/01f-compose-up-sandboxd-retry.txt" 2>&1
  wait_online "$SBX" 'creg-sandboxd online' "$RAW/01g-sandboxd-startup-after-workaround.log" && r=pass || r=fail
  record sandboxd-start-after-workaround "$r" "$SBX_IMG" "docker compose ... up -d --no-deps --no-build --force-recreate creg-sandboxd" "$RAW/01g-sandboxd-startup-after-workaround.log"
fi
note "workaround in effect: $WORKAROUND"

# ── 2. docker inspect + in-container identity/capabilities ─────────────────
$D inspect "$SBX" --format 'User={{.Config.User}}
ReadonlyRootfs={{.HostConfig.ReadonlyRootfs}}
Privileged={{.HostConfig.Privileged}}
CapDrop={{.HostConfig.CapDrop}}
CapAdd={{.HostConfig.CapAdd}}
SecurityOpt={{range .HostConfig.SecurityOpt}}{{printf "%.60s" .}} {{end}}
NetworkMode={{.HostConfig.NetworkMode}}
AppArmorProfile={{.AppArmorProfile}}
GroupAdd={{.HostConfig.GroupAdd}}
PidsLimit={{.HostConfig.PidsLimit}} Memory={{.HostConfig.Memory}} NanoCpus={{.HostConfig.NanoCpus}}
Tmpfs={{.HostConfig.Tmpfs}}
MaskedPaths={{.HostConfig.MaskedPaths}}
ReadonlyPaths={{.HostConfig.ReadonlyPaths}}
Mounts={{range .Mounts}}{{.Destination}}:{{.Mode}}:rw={{.RW}} {{end}}' > "$RAW/02a-sandboxd-inspect.txt" 2>&1
# The seccomp option is the inlined JSON policy; record its digest, not the body.
$D inspect "$SBX" --format '{{range .HostConfig.SecurityOpt}}{{println .}}{{end}}' 2>/dev/null \
  | awk '/^seccomp=/{sub(/^seccomp=/,""); print}' | sha256sum | sed 's/^/seccomp-opt-sha256 /' >> "$RAW/02a-sandboxd-inspect.txt"
sha256sum "$SRC/config/sandbox/zone3-docker-seccomp.json" | sed 's/^/committed-profile-file-sha256 /' >> "$RAW/02a-sandboxd-inspect.txt"
python3 - "$SRC/config/sandbox/zone3-docker-seccomp.json" >> "$RAW/02a-sandboxd-inspect.txt" <<'PY'
import json, sys, hashlib
body = json.dumps(json.load(open(sys.argv[1])), separators=(",", ":")).encode()
print("committed-profile-compact-sha256", hashlib.sha256(body).hexdigest())
PY
cat "$RAW/02a-sandboxd-inspect.txt" >> "$LIVE/run.log"
ok=1
grep -q '^User=200000:200000$' "$RAW/02a-sandboxd-inspect.txt" || ok=0
grep -q '^ReadonlyRootfs=true$' "$RAW/02a-sandboxd-inspect.txt" || ok=0
grep -q '^Privileged=false$' "$RAW/02a-sandboxd-inspect.txt" || ok=0
grep -q '^CapDrop=\[ALL\]$' "$RAW/02a-sandboxd-inspect.txt" || ok=0
grep -q 'no-new-privileges' "$RAW/02a-sandboxd-inspect.txt" || ok=0
grep -q '^NetworkMode=none$' "$RAW/02a-sandboxd-inspect.txt" || ok=0
grep -q '^AppArmorProfile=creg-zone3-sandbox$' "$RAW/02a-sandboxd-inspect.txt" || ok=0
grep -q 'seccomp=' "$RAW/02a-sandboxd-inspect.txt" || ok=0
[ $ok = 1 ] && r=pass || r=fail
record sandboxd-docker-inspect "$r" "$SBX_IMG" "docker inspect $SBX --format <User/ReadonlyRootfs/CapDrop/SecurityOpt/NetworkMode/AppArmorProfile>" "$RAW/02a-sandboxd-inspect.txt"

$D exec "$SBX" sh -c '
  echo "id: $(id)"
  grep -E "^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp|Seccomp_filters):" /proc/1/status
  printf "apparmor(pid1): "; cat /proc/1/attr/apparmor/current 2>/dev/null || cat /proc/1/attr/current
  echo; echo "net ifaces: $(ls /sys/class/net | tr "\n" " ")"
  if touch /rootfs-write-probe 2>/dev/null; then echo "rootfs write: ALLOWED"; rm -f /rootfs-write-probe; else echo "rootfs write: denied"; fi
  ls -ld /run/creg-ipc /var/lib/creg-sandbox/inbox /var/lib/creg-rootfs
  ls -l /run/creg-ipc
' > "$RAW/02b-sandboxd-exec.txt" 2>&1
# Host-side view of the same PID 1 (independent of anything inside the container).
SPID="$($D inspect -f '{{.State.Pid}}' "$SBX")"
{
  echo "host-side /proc/$SPID (container pid 1):"
  sudo -n grep -E "^(Name|Uid|Gid|Groups|CapEff|CapPrm|CapBnd|NoNewPrivs|Seccomp):" "/proc/$SPID/status" | sed 's/^/  host: /'
  printf "  host: apparmor="; sudo -n cat "/proc/$SPID/attr/apparmor/current" 2>/dev/null || sudo -n cat "/proc/$SPID/attr/current"
  echo
} >> "$RAW/02b-sandboxd-exec.txt" 2>&1
cat "$RAW/02b-sandboxd-exec.txt" >> "$LIVE/run.log"
ok=1
H='^  host: '
grep -qE "${H}Uid:[[:space:]]+200000[[:space:]]+200000[[:space:]]+200000[[:space:]]+200000$" "$RAW/02b-sandboxd-exec.txt" || ok=0
grep -qE "${H}CapEff:[[:space:]]*0{16}$" "$RAW/02b-sandboxd-exec.txt" || ok=0
grep -qE "${H}CapPrm:[[:space:]]*0{16}$" "$RAW/02b-sandboxd-exec.txt" || ok=0
grep -qE "${H}NoNewPrivs:[[:space:]]*1$" "$RAW/02b-sandboxd-exec.txt" || ok=0
grep -qE "${H}Seccomp:[[:space:]]*2$" "$RAW/02b-sandboxd-exec.txt" || ok=0
grep -qE "${H}apparmor=creg-zone3-sandbox" "$RAW/02b-sandboxd-exec.txt" || ok=0
grep -q '^id: uid=200000' "$RAW/02b-sandboxd-exec.txt" || ok=0
grep -q '^net ifaces: lo $' "$RAW/02b-sandboxd-exec.txt" || ok=0
grep -q '^rootfs write: denied$' "$RAW/02b-sandboxd-exec.txt" || ok=0
[ $ok = 1 ] && r=pass || r=fail
record sandboxd-in-container-identity "$r" "$SBX_IMG" "docker exec $SBX sh -c 'id; grep Cap*/NoNewPrivs/Seccomp /proc/1/status; cat /proc/1/attr/apparmor/current; touch /'" "$RAW/02b-sandboxd-exec.txt"

# ── 3. nsjail self-test (Capabilities triggers engine_status) ──────────────
probe 200000:200000 200000 --sender operator --timeout 600 health > "$RAW/03a-probe-health.jsonl" 2>&1
probe 200000:200000 200000 --sender operator --timeout 600 capabilities > "$RAW/03b-probe-capabilities.jsonl" 2>&1
sleep 2
$D logs "$SBX" 2>&1 | grep -iE 'self-test|nsjail|rootfs|engine|uid' | cut -c1-400 > "$RAW/03c-sandboxd-selftest.log"
cat "$RAW/03b-probe-capabilities.jsonl" "$RAW/03c-sandboxd-selftest.log" >> "$LIVE/run.log"
ok=1
grep -q '"result": "pass"' "$RAW/03b-probe-capabilities.jsonl" || ok=0
grep -q '"selected_engine": "nsjail' "$RAW/03b-probe-capabilities.jsonl" || ok=0
grep -q '"fallback_active": false' "$RAW/03b-probe-capabilities.jsonl" || ok=0
grep -q 'nsjail self-test passed' "$RAW/03c-sandboxd-selftest.log" || ok=0
[ $ok = 1 ] && r=pass || r=fail
cat "$RAW/03b-probe-capabilities.jsonl" "$RAW/03c-sandboxd-selftest.log" > "$RAW/03-selftest-combined.txt"
record nsjail-self-test "$r" "$SBX_IMG" "zone3_probe.py --sender operator capabilities (uid 200000); docker logs $SBX | grep self-test" "$RAW/03-selftest-combined.txt"

# ── 4. malicious corpus case through Zone 3 IPC (sampling processes) ───────
sample_top() { # CONTAINER OUTFILE SECONDS
  local end=$(( $(date +%s) + $3 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    echo "--- $(ts)"; $D top "$1" -eo pid,user,comm,args 2>&1 | cut -c1-200
    sleep 1
  done > "$2"
}
sample_top "$SBX" "$RAW/04b-sandboxd-top-during-m01.txt" 60 &
TOPPID=$!
probe 200000:200000 200000 --sender consensus run /corpus/m01-canary-net > "$RAW/04a-probe-m01.jsonl" 2>&1
wait $TOPPID
cat "$RAW/04a-probe-m01.jsonl" >> "$LIVE/run.log"
ok=1
grep -q '"result": "pass"' "$RAW/04a-probe-m01.jsonl" || ok=0
grep -q 'KB-CANARY-EXFIL' "$RAW/04a-probe-m01.jsonl" || ok=0
grep -q '"engine_used": "nsjail' "$RAW/04a-probe-m01.jsonl" || ok=0
[ $ok = 1 ] && r=pass || r=fail
record zone3-malicious-corpus-m01 "$r" "$SBX_IMG" "zone3_probe.py --sender consensus run /corpus/m01-canary-net (uid 200000)" "$RAW/04a-probe-m01.jsonl"
grep -cE 'nsjail|npm|node' "$RAW/04b-sandboxd-top-during-m01.txt" | sed 's/^/sandboxd samples showing nsjail|npm|node lines: /' >> "$RAW/04b-sandboxd-top-during-m01.txt"

# ── 5. creg-consensusd alongside creg-sandboxd ────────────────────────────
compose up -d --no-deps --no-build creg-consensusd > "$RAW/05a-compose-up-consensusd.txt" 2>&1
note "compose up consensusd rc=$?"
sleep 15
$D logs "$CNS" > "$RAW/05b-consensusd.log" 2>&1
echo "state: $($D inspect -f '{{.State.Status}} exit={{.State.ExitCode}} restarts={{.RestartCount}}' "$CNS" 2>&1)" >> "$RAW/05b-consensusd.log"
echo "sandboxd state: $($D inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' "$SBX" 2>&1)" >> "$RAW/05b-consensusd.log"
grep -q 'creg-consensusd online' "$RAW/05b-consensusd.log" && grep -q 'state: running' "$RAW/05b-consensusd.log" && r=pass || r=fail
record consensusd-and-sandboxd-together "$r" "$CNS_IMG" "docker compose -p p4v -f docker-compose.validator-v2.yml up -d --no-deps --no-build creg-consensusd" "$RAW/05b-consensusd.log"

$D inspect "$CNS" --format 'User={{.Config.User}} GroupAdd={{.HostConfig.GroupAdd}} ReadonlyRootfs={{.HostConfig.ReadonlyRootfs}} CapDrop={{.HostConfig.CapDrop}} NetworkMode={{.HostConfig.NetworkMode}} AppArmorProfile={{.AppArmorProfile}}' > "$RAW/05c-consensusd-inspect.txt" 2>&1
$D exec "$CNS" sh -c 'echo "id: $(id)"; grep -E "^(CapEff|NoNewPrivs|Seccomp):" /proc/1/status; ls -ld /run/creg-ipc /var/lib/creg-sandbox/inbox; ls -l /run/creg-ipc' >> "$RAW/05c-consensusd-inspect.txt" 2>&1
record consensusd-inspect info "$CNS_IMG" "docker inspect/exec $CNS (identity, socket dir)" "$RAW/05c-consensusd-inspect.txt"

# Zone 2 -> Zone 3 reachability with the consensus zone's identity (10002,
# group 200000), the way the v2 compose file wires it.
probe 10002:10002 200000 --sender consensus --timeout 30 health > "$RAW/05d-probe-as-10002.jsonl" 2>&1
grep -q '"result": "pass"' "$RAW/05d-probe-as-10002.jsonl" && r=pass || r=fail
record zone2-uid-reaches-sandbox-socket "$r" "$PYIMG" "zone3_probe.py --sender consensus health as --user 10002:10002 --group-add 200000" "$RAW/05d-probe-as-10002.jsonl"

# ── 6. no package-manager processes in the consensusd container ───────────
sample_top "$CNS" "$RAW/06a-consensusd-top-during-run.txt" 60 &
TOPC=$!
sample_top "$SBX" "$RAW/06b-sandboxd-top-during-run.txt" 60 &
TOPS=$!
probe 200000:200000 200000 --sender consensus run /corpus/m01-canary-net > "$RAW/06c-probe-m01-second.jsonl" 2>&1
wait $TOPC $TOPS
grep -vE '^---|^PID|UID|creg-consensusd' "$RAW/06a-consensusd-top-during-run.txt" \
  | grep -E 'nsjail|npm|pip|cargo|gem|mvn|node|python|ruby|java' > "$RAW/06d-consensusd-forbidden-procs.txt"
{
  echo "consensusd samples: $(grep -c '^---' "$RAW/06a-consensusd-top-during-run.txt")"
  echo "consensusd forbidden-process lines: $(wc -l < "$RAW/06d-consensusd-forbidden-procs.txt")"
  echo "sandboxd samples with nsjail|npm|node: $(grep -cE 'nsjail|npm|node' "$RAW/06b-sandboxd-top-during-run.txt")"
  echo "distinct consensusd commands: $(awk 'NF>=3 && $1 ~ /^[0-9]+$/ {print $3}' "$RAW/06a-consensusd-top-during-run.txt" | sort -u | tr '\n' ' ')"
  echo "distinct sandboxd commands: $(awk 'NF>=3 && $1 ~ /^[0-9]+$/ {print $3}' "$RAW/06b-sandboxd-top-during-run.txt" | sort -u | tr '\n' ' ')"
  grep -h '"check"' "$RAW/06c-probe-m01-second.jsonl"
} > "$RAW/06-process-separation.txt"
cat "$RAW/06-process-separation.txt" >> "$LIVE/run.log"
[ -s "$RAW/06d-consensusd-forbidden-procs.txt" ] && r=fail || r=pass
grep -q 'creg-consensusd' "$RAW/06a-consensusd-top-during-run.txt" || r=fail
record consensusd-no-package-manager-processes "$r" "$CNS_IMG" "docker top $CNS -eo pid,user,comm,args sampled 1/s for 60 s during a Zone 3 m01 run" "$RAW/06-process-separation.txt"

# ── 7. P4-06 witness trigger through Zone 3 (m07-ci-only) ──────────────────
probe 200000:200000 200000 --sender consensus run /corpus/m07-ci-only --repeat 2 > "$RAW/07a-m07-baseline.jsonl" 2>&1
probe 200000:200000 200000 --sender consensus run /corpus/m07-ci-only --env CI=true --repeat 2 > "$RAW/07b-m07-witness-ci.jsonl" 2>&1
# Baseline again after the witness runs: the default (no-trigger) verdict must
# be unchanged, i.e. a witness replay leaves no state behind in Zone 3.
probe 200000:200000 200000 --sender consensus run /corpus/m07-ci-only --repeat 2 > "$RAW/07c-m07-baseline-after.jsonl" 2>&1
cat "$RAW/07a-m07-baseline.jsonl" "$RAW/07b-m07-witness-ci.jsonl" "$RAW/07c-m07-baseline-after.jsonl" > "$RAW/07-witness-trigger.jsonl"
python3 - "$RAW/07a-m07-baseline.jsonl" "$RAW/07b-m07-witness-ci.jsonl" "$RAW/07c-m07-baseline-after.jsonl" > "$RAW/07d-witness-compare.txt" 2>&1 <<'PY'
import json, sys
def load(p):
    out = []
    for line in open(p):
        line = line.strip()
        if line.startswith("{"):
            d = json.loads(line)
            if d.get("check") == "run":
                out.append(d)
    return out
a, w, c = (load(p) for p in sys.argv[1:4])
NOT_RUN = {"SB-ENGINE-FAILED", "SB-NOT-EXECUTED"}
def view(rows):
    out = []
    for r in rows:
        s = r.get("summary") or {}
        out.append((r.get("result"), tuple(s.get("findings") or []), s.get("graph_view_sha256"),
                    tuple(s.get("graph_violations") or []), s.get("graph_trigger_spec_sha256")))
    return out
va, vw, vc = view(a), view(w), view(c)
print("baseline-before:", json.dumps(va))
print("witness-ci:     ", json.dumps(vw))
print("baseline-after: ", json.dumps(vc))
executed = all(not (set(v[1]) & NOT_RUN) for v in va + vw + vc) and bool(va and vw and vc)
ok_a = len(va) == 2 and all(v[0] == "pass" for v in va) and len(set(va)) == 1
ok_w = len(vw) == 2 and all(v[0] == "pass" for v in vw) and len(set(vw)) == 1 and bool(vw[0][4])
ok_c = len(vc) == 2 and set(vc) == set(va)
differs = bool(vw) and bool(va) and vw[0][1:4] != va[0][1:4]
print(f"package-executed={executed} baseline repeat-stable={ok_a} witness repeat-stable+bound={ok_w} "
      f"baseline-after==baseline-before={ok_c} witness-differs-from-baseline={differs}")
print("RESULT", "pass" if (executed and ok_a and ok_w and ok_c) else "fail")
PY
cat "$RAW/07-witness-trigger.jsonl" "$RAW/07d-witness-compare.txt" >> "$LIVE/run.log"
ok=1
[ "$(grep -c '"result": "pass"' "$RAW/07b-m07-witness-ci.jsonl")" = "2" ] || ok=0
grep -q '"trigger_spec_sha256": true' "$RAW/07b-m07-witness-ci.jsonl" || ok=0
# A bound trigger is not enough: the package must actually have run.
grep -qE 'SB-ENGINE-FAILED|SB-NOT-EXECUTED' "$RAW/07b-m07-witness-ci.jsonl" && ok=0
[ $ok = 1 ] && r=pass || r=fail
record p4-06-witness-trigger-zone3 "$r" "$SBX_IMG" "zone3_probe.py run /corpus/m07-ci-only --repeat 2; then --env CI=true --repeat 2" "$RAW/07-witness-trigger.jsonl"
grep -q '"trigger_spec_sha256": true' "$RAW/07b-m07-witness-ci.jsonl" && r=pass || r=fail
record p4-06-trigger-binding-only "$r" "$SBX_IMG" "same runs: Zone 3 echoed the witness TriggerSpecV1 sha256 in the graph (binding only, says nothing about execution)" "$RAW/07b-m07-witness-ci.jsonl"
grep -q '^RESULT pass$' "$RAW/07d-witness-compare.txt" && r=pass || r=fail
record p4-06-baseline-unchanged-after-witness "$r" "$SBX_IMG" "zone3_probe.py run /corpus/m07-ci-only --repeat 2 (after the witness runs); compare with the first baseline" "$RAW/07d-witness-compare.txt"

# ── logs ───────────────────────────────────────────────────────────────────
$D logs "$SBX" > "$RAW/90-sandboxd-full.log" 2>&1
$D logs "$CNS" > "$RAW/91-consensusd-full.log" 2>&1
grep -c . "$SECRET" > /dev/null
if grep -qF "$(cut -d= -f2 "$SECRET")" "$RAW"/* "$LIVE/run.log" 2>/dev/null; then
  note "LEAK-CHECK FAIL: token value found in evidence"; else note "LEAK-CHECK pass: token value not present in evidence"; fi
note "DONE"
