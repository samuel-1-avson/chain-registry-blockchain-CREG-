#!/usr/bin/env bash
# P4 run 6, T3: FLEET-ROLLOUT-4A-4B Stage 1 ("shadow") on the test box.
# Brings up project creg-shadow from main's compose with run 5's images
# (runtime-identical to main), fresh volumes, NO published ports and
# internal-only networks (its consensusd cannot reach the live testnet).
# Leaves the stack up for jailprobe2/devnull6/rollback6; teardown6 removes it.
set -u
. "$(dirname "$0")/lib6.sh"
: > "$LIVE/run.log"
note "START stage1 host=$HOST rev=$REV src=${SRC/#$HOME/\~}"

# ── test-only secrets (never printed) ──────────────────────────────────────
if [ ! -s "$SECRET" ]; then
  install -d -m 700 "$P6/secret"
  ( umask 077
    printf 'CREG_ZONE_IPC_TOKEN=%s\nCREG_GATEWAY_ADMIN_TOKEN=%s\n' \
      "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > "$SECRET" )
fi
note "test-only secrets at ~/p4v6/secret (mode $(stat -c %a "$SECRET"), not printed)"

# ── shadow override: no host ports, no egress ──────────────────────────────
cat > "$OVERRIDE" <<'YML'
# TEST-HOST-ONLY (P4 run 6): the shadow stack publishes nothing and cannot
# reach the internet, so its consensusd cannot dial live testnet peers.
services:
  creg-gateway:
    ports: !reset []
  creg-consensusd:
    ports: !reset []
networks:
  creg_zone_dmz:
    internal: true
  creg_zone_p2p:
    internal: true
  creg_zone_agent_egress:
    internal: true
YML

# ── S0 images: present, revision accepted ──────────────────────────────────
{ ok=1
  for img in $IMAGES; do
    rev="$($D image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$img" 2>&1)"
    echo "$img id=$($D image inspect -f '{{.Id}}' "$img" 2>&1) revision=$rev"
    case " $ACCEPT_REVS " in *" $rev "*) ;; *) ok=0 ;; esac
  done
  echo "accepted=$ok"; } > "$RAW/s0-images.txt" 2>&1
grep -q '^accepted=1$' "$RAW/s0-images.txt" && r=pass || r=fail
record image-revisions-accepted "$r" "-" "docker image inspect (4 images)" "$RAW/s0-images.txt"
[ "$r" = fail ] && { note "STOP: images not acceptable"; finish; exit 1; }

# ── S1 static verifier on main's tree ──────────────────────────────────────
python3 "$SRC/scripts/sandbox/verify-zone3-profiles.py" > "$RAW/s1-verifier.txt" 2>&1
grep -q 'PASS' "$RAW/s1-verifier.txt" && r=pass || r=fail
record verify-zone3-profiles "$r" "-" "python3 scripts/sandbox/verify-zone3-profiles.py" "$RAW/s1-verifier.txt"

# ── S2 AppArmor profile (load/replace; never unloaded by this session) ─────
{ if sudo -n grep -q '^creg-zone3-sandbox ' /sys/kernel/security/apparmor/profiles; then echo "before: loaded"; else echo "before: not loaded"; fi
  sudo -n apparmor_parser -r -W "$SRC/config/sandbox/zone3-apparmor.profile" && echo "apparmor_parser rc=0"
  sudo -n grep '^creg-zone3-sandbox ' /sys/kernel/security/apparmor/profiles; } > "$RAW/s2-apparmor.txt" 2>&1
grep -q '^creg-zone3-sandbox ' "$RAW/s2-apparmor.txt" && r=pass || r=fail
record apparmor-profile-loaded "$r" "-" "sudo apparmor_parser -r -W config/sandbox/zone3-apparmor.profile" "$RAW/s2-apparmor.txt"

$D pull -q "$PYIMG" > "$RAW/s2b-pull-python.txt" 2>&1

# ── S3 four zones start from main's compose ────────────────────────────────
compose config --services > "$RAW/s3-services.txt" 2>&1
compose up -d --no-build > "$RAW/s3-up.txt" 2>&1
note "compose up rc=$?"
if wait_stable; then r=pass; else r=fail; fi
zone_states > "$RAW/s3-states.txt" 2>&1
for c in "$GW" "$CNS" "$SBX" "$AGR"; do
  echo "--- $c (last 15 log lines)"; $D logs --tail 15 "$c" 2>&1
done >> "$RAW/s3-states.txt"
record all-four-zones-start "$r" "-" "compose -p creg-shadow up -d --no-build; 20 s stable" "$RAW/s3-states.txt"
[ "$r" = fail ] && { note "STOP: stack did not come up"; finish; exit 1; }

# ── S4/S5 IPC directory and sockets ────────────────────────────────────────
ipc_ls > "$RAW/s4-ipc.txt" 2>&1
grep -qE '^3770 0 10010 /ipc$' "$RAW/s4-ipc.txt" && r=pass || r=fail
record ipc-dir-mode-and-owner "$r" "$PYIMG" "stat -c '%a %u %g' /run/creg-ipc (volume, ro)" "$RAW/s4-ipc.txt"
ok=1
for want in "srw-rw---- 10002 10010 /ipc/consensus.sock" "srw-rw---- 200000 10010 /ipc/sandbox.sock" "srw-rw---- 10004 10010 /ipc/agent.sock"; do
  grep -qxF "$want" "$RAW/s4-ipc.txt" || ok=0
done
[ "$ok" = 1 ] && r=pass || r=fail
record ipc-socket-modes-owners-group "$r" "$PYIMG" "stat each /run/creg-ipc/*.sock" "$RAW/s4-ipc.txt"

# ── S6 row 8: UID 10002 reaches sandbox.sock ───────────────────────────────
probe 10002:10002 10010,200000 --sender consensus health > "$RAW/s6-health-10002.jsonl" 2>&1
grep -q '"result": "pass"' "$RAW/s6-health-10002.jsonl" && r=pass || r=fail
record zone2-uid-reaches-sandbox-socket "$r" "$PYIMG" "zone3_probe.py --sender consensus health (uid 10002)" "$RAW/s6-health-10002.jsonl"

# ── S7 self-test: nsjail selected, no fallback ─────────────────────────────
probe 10002:10002 10010,200000 --sender consensus capabilities > "$RAW/s7-capabilities.jsonl" 2>&1
python3 - "$RAW/s7-capabilities.jsonl" > "$RAW/s7-verdict.txt" 2>&1 <<'PY'
import json, sys
line = [l for l in open(sys.argv[1]) if l.startswith("{")][-1]
rep = json.loads(line).get("reply", {}).get("report", {})
def find(d, key):
    if isinstance(d, dict):
        if key in d: return d[key]
        for v in d.values():
            r = find(v, key)
            if r is not None: return r
    return None
fb, eng = find(rep, "fallback_active"), find(rep, "selected_engine")
print(f"fallback_active={fb} selected_engine={eng}")
print("verdict=" + ("pass" if fb is False and eng == "nsjail" else "fail"))
PY
cat "$RAW/s7-verdict.txt" >> "$RAW/s7-capabilities.jsonl"
grep -q '^verdict=pass$' "$RAW/s7-verdict.txt" && r=pass || r=fail
record nsjail-self-test-fallback-inactive "$r" "$PYIMG" "zone3_probe.py capabilities (uid 10002)" "$RAW/s7-capabilities.jsonl"

# ── S8 m01 executes ────────────────────────────────────────────────────────
probe 10002:10002 10010,200000 --sender consensus run /corpus/m01-canary-net > "$RAW/s8-m01.jsonl" 2>&1
python3 - "$RAW/s8-m01.jsonl" > "$RAW/s8-verdict.txt" 2>&1 <<'PY'
import json, sys
line = [l for l in open(sys.argv[1]) if l.startswith("{")][-1]
s = json.loads(line).get("summary", {})
f = set(s.get("findings") or [])
print(f"exit_code={s.get('exit_code')} findings={sorted(f)}")
print(f"net_undeclared={'KB-NET-UNDECLARED' in f} install_failed_expected={'SB-INSTALL-FAILED' in f}")
print("verdict=" + ("pass" if "KB-CANARY-EXFIL" in f and s.get("engine_used") == "nsjail" else "fail"))
PY
cat "$RAW/s8-verdict.txt" >> "$RAW/s8-m01.jsonl"
grep -q '^verdict=pass$' "$RAW/s8-verdict.txt" && r=pass || r=fail
record zone3-malicious-corpus-m01 "$r" "$PYIMG" "zone3_probe.py run /corpus/m01-canary-net (uid 10002)" "$RAW/s8-m01.jsonl"

# ── S9 the four negatives are refused ──────────────────────────────────────
neg() { # NAME UID:GID GROUPS SENDER
  probe "$2" "$3" --sender "$4" health > "$RAW/s9-neg-$1.jsonl" 2>&1
  if grep -q '"result": "fail"' "$RAW/s9-neg-$1.jsonl" && ! grep -q '"result": "pass"' "$RAW/s9-neg-$1.jsonl"; then r=pass; else r=fail; fi
  record "negative-$1-refused" "$r" "$PYIMG" "zone3_probe.py --sender $4 health (uid $2, groups $3)" "$RAW/s9-neg-$1.jsonl"
}
neg uid-10001 10001:10001 10010 consensus
neg sender-spoof 10002:10002 10010,200000 agent_runner
neg uid-200000 200000:200000 10010 consensus
neg not-in-group 10002:10002 200000 consensus

finish
