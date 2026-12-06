#!/usr/bin/env bash
# P4 run 6 follow-up: A/B proof that the /dev/null fix removes the false
# SB-INSTALL-FAILED. Brings the shadow stack up with the patched cfg
# bind-mounted over the image copy, then runs the same box-only case through
# the product's RunSandbox path. Records nothing into live/ (run-6 evidence is
# already packed); all output goes to ~/p4v6/fixproof.
set -u
P6="$HOME/p4v6"
SRC="$P6/src-fix/chain-registry"
. "$(dirname "$0")/lib6.sh"
OUT="$P6/fixproof"
RAW="$OUT/raw"
mkdir -p "$RAW"
CFG="$SRC/config/sandbox/nsjail-seccomp.cfg"
AA="$SRC/config/sandbox/zone3-apparmor.profile"
C="$CASES/x01-devnull"
rc=0

echo "=== unpack src-fix"
rm -rf "$P6/src-fix"
tar -xzf "$HOME/p4v/incoming/src-fix.tar.gz" -C "$P6" || { echo "REFUSE: extract failed"; exit 1; }
cp "$HOME/p4v/incoming/src-fix.rev" "$P6/src-fix/REVISION" 2>/dev/null || echo unknown > "$P6/src-fix/REVISION"

echo "=== preflight"
[ -f "$CFG" ] || { echo "REFUSE: no patched cfg at ${CFG/#$HOME/~}"; exit 1; }
echo "rev=$(cat "$P6/src-fix/REVISION" 2>/dev/null || echo unknown)"
grep -A3 'src: "/dev/null"' "$CFG" | head -5

echo "=== test-only secret"
if [ ! -s "$SECRET" ]; then
  install -d -m 700 "$P6/secret"
  key=$(printf 'CREG_ZONE_IPC_%s' TOKEN)
  ( umask 077; printf '%s=%s\n' "$key" "$(openssl rand -hex 32)" > "$SECRET" )
fi
echo "secret mode=$(stat -c %a "$SECRET")"

echo "=== compose override (patched cfg over the image copy, no host ports, no egress)"
cat > "$OVERRIDE" <<YML
services:
  creg-gateway:
    ports: !reset []
  creg-consensusd:
    ports: !reset []
  creg-sandboxd:
    volumes:
      - $CFG:/app/config/sandbox/nsjail-seccomp.cfg:ro
  creg-agent-runner:
    ports: !reset []
networks:
  creg_zone_dmz:
    internal: true
  creg_zone_p2p:
    internal: true
  creg_zone_agent_egress:
    internal: true
YML

echo "=== apparmor (patched profile)"
sudo -n apparmor_parser -r -W "$AA" && echo "apparmor rc=0"
echo "apparmor-count=$(sudo -n sh -c 'grep -c "^creg-zone3-sandbox " /sys/kernel/security/apparmor/profiles')"

echo "=== stack cycle"
compose down > "$RAW/cycle.txt" 2>&1; echo "down rc=$?" >> "$RAW/cycle.txt"
$D volume rm "${PROJECT}_creg_zone_ipc" >> "$RAW/cycle.txt" 2>&1; echo "volume rm rc=$?" >> "$RAW/cycle.txt"
compose up -d --no-build >> "$RAW/cycle.txt" 2>&1; echo "up rc=$?" >> "$RAW/cycle.txt"
if wait_stable; then echo "stable=yes" >> "$RAW/cycle.txt"; else echo "stable=no" >> "$RAW/cycle.txt"; rc=1; fi
zone_states >> "$RAW/cycle.txt" 2>&1
tail -8 "$RAW/cycle.txt"

echo "=== cfg actually mounted"
mounts=$($D inspect -f '{{range .Mounts}}{{println .Destination}}{{end}}' "$SBX" 2>&1)
echo "$mounts" | grep -qx '/app/config/sandbox/nsjail-seccomp.cfg' \
  && echo "cfg-mount=present" || { echo "REFUSE: cfg not mounted in sandboxd"; echo "$mounts"; exit 1; }
$D exec "$SBX" grep -A3 'src: "/dev/null"' /app/config/sandbox/nsjail-seccomp.cfg > "$RAW/in-container-cfg.txt" 2>&1
cat "$RAW/in-container-cfg.txt"

echo "=== direct jail probe with the patched cfg"
$D exec -i "$SBX" sh -c 'umask 022; cat > /tmp/dnprobe.sh' < "$(dirname "$0")/dnprobe-inner.sh"
$D exec "$SBX" nsjail -Mo --config /app/config/sandbox/nsjail-seccomp.cfg \
  --chroot /var/lib/creg-rootfs/npm --cwd / \
  --bindmount_ro /tmp/dnprobe.sh:/tmp/probe.sh \
  --env PATH=/usr/local/bin:/usr/bin:/bin \
  -- /bin/sh /tmp/probe.sh > "$RAW/jail-devnull.txt" 2> "$RAW/jail-nsjail.log"
echo "nsjail rc=$?" >> "$RAW/jail-devnull.txt"
grep '^RESULT devfix' "$RAW/jail-devnull.txt" || rc=1
$D exec "$SBX" sh -c 'test -e /dev/shm/creg-jail-marker && echo "shm-visible-in-container=YES" || echo "shm-visible-in-container=no"' >> "$RAW/jail-devnull.txt" 2>&1
grep -q 'shm-visible-in-container=no' "$RAW/jail-devnull.txt" || { echo "REFUSE: /dev/shm is shared with the container"; rc=1; }
grep -E '^\[(E|F)\]' "$RAW/jail-nsjail.log" | cut -c1-200 || true

echo "=== product path: RunSandbox with the same case as run 6"
mkdir -p "$C/pkg"
cat > "$C/case.json" <<'JSON'
{"id":"x01-devnull","ecosystem":"npm","artifact":"tarball","phase":"install","description":"P4 run 6 box-only probe: lifecycle code uses /dev/null","expected_findings":[],"covered_findings":[]}
JSON
cat > "$C/pkg/package.json" <<'JSON'
{
  "name": "creg-probe-devnull",
  "version": "0.1.0",
  "description": "P4 run 6 box-only probe. Not a corpus case.",
  "main": "index.js",
  "scripts": { "postinstall": "node postinstall.js" },
  "license": "MIT"
}
JSON
echo 'module.exports = {};' > "$C/pkg/index.js"
cat > "$C/pkg/postinstall.js" <<'JS'
// P4 run 6 box-only probe: can lifecycle code use /dev/null inside the jail?
const fs = require('fs');
const cp = require('child_process');
let mask = 0;
try { fs.writeFileSync('/dev/null', 'x'); } catch (e) { mask |= 1; console.error('fs-write', e.code); }
const sh = cp.spawnSync('/bin/sh', ['-c', 'echo x > /dev/null']);
if (sh.error || sh.status !== 0) { mask |= 2; console.error('sh-redirect', sh.status, String(sh.stderr)); }
const ig = cp.spawnSync('/bin/sh', ['-c', 'true'], { stdio: 'ignore' });
if (ig.error || ig.status !== 0) { mask |= 4; console.error('spawn-ignore', ig.error && ig.error.code, ig.status); }
process.exit(mask === 0 ? 0 : 64 + mask);
JS

probe 10002:10002 10010,200000 --sender consensus run /cases/x01-devnull > "$RAW/product-devnull.jsonl" 2>&1
python3 - "$RAW/product-devnull.jsonl" > "$RAW/product-verdict.txt" 2>&1 <<'PY'
import json, sys
lines = [l for l in open(sys.argv[1]) if l.startswith("{")]
if not lines:
    print("verdict=fail (no probe output)"); sys.exit()
s = json.loads(lines[-1]).get("summary", {})
code, f = s.get("exit_code"), sorted(set(s.get("findings") or []))
print(f"engine={s.get('engine_used')} exit_code={code} findings={f}")
print("verdict=" + ("pass" if code == 0 and "SB-INSTALL-FAILED" not in f else "fail"))
PY
cat "$RAW/product-verdict.txt"
grep -q '^verdict=pass$' "$RAW/product-verdict.txt" || rc=1

echo "=== sanitize + bundle"
find "$OUT" -type f -print0 | while IFS= read -r -d '' f; do
  sed -i -e "s#$HOME#~#g" -e "s#\b$HOST\b#test-box#g" "$f"
done
if grep -rIl "$HOST" "$OUT" > /dev/null 2>&1; then echo "REFUSE: host name survived"; rc=1; fi
tar -czf "$P6/fixproof.tar.gz" -C "$P6" fixproof
echo "bundle: ~/p4v6/fixproof.tar.gz $(du -h "$P6/fixproof.tar.gz" | cut -f1)"
echo "RESULT fixproof rc=$rc"
exit "$rc"
