#!/usr/bin/env bash
# P4 run 6: can package code use /dev/null in a REAL phase (Zone 3 IPC,
# RunSandbox, the production phase plan)? nsjail-seccomp.cfg binds /dev/null
# with rw:false and run 5's probe could not write it. If lifecycle code can't
# either, benign installs that redirect to /dev/null would report
# SB-INSTALL-FAILED.
# The probe package exits 0 when all three uses work, else 64 + bitmask:
#   1 = fs.writeFileSync('/dev/null')  2 = sh 'echo x > /dev/null'
#   4 = spawnSync with stdio 'ignore'
# Needs the creg-shadow stack from stage1-shadow.sh. Box-only case, not corpus.
set -u
. "$(dirname "$0")/lib6.sh"
note "START devnull6"
C="$CASES/x01-devnull"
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

probe 10002:10002 10010,200000 --sender consensus run /cases/x01-devnull > "$RAW/d1-devnull-phase.jsonl" 2>&1
python3 - "$RAW/d1-devnull-phase.jsonl" > "$RAW/d1-verdict.txt" 2>&1 <<'PY'
import json, sys
lines = [l for l in open(sys.argv[1]) if l.startswith("{")]
if not lines:
    print("verdict=fail (no probe output)"); sys.exit()
s = json.loads(lines[-1]).get("summary", {})
code, f = s.get("exit_code"), sorted(set(s.get("findings") or []))
print(f"engine={s.get('engine_used')} exit_code={code} findings={f}")
if isinstance(code, int) and 64 <= code < 72:
    m = code - 64
    print("failed_uses=" + ",".join(n for b, n in ((1, "fs-write"), (2, "sh-redirect"), (4, "spawn-ignore")) if m & b))
ok = code == 0 and "SB-INSTALL-FAILED" not in f and s.get("engine_used") == "nsjail"
print("verdict=" + ("pass" if ok else "fail"))
PY
cat "$RAW/d1-verdict.txt" >> "$RAW/d1-devnull-phase.jsonl"
grep -q '^verdict=pass$' "$RAW/d1-verdict.txt" && r=pass || r=fail
record devnull-usable-in-real-phase "$r" "$PYIMG" "zone3_probe.py run /cases/x01-devnull (uid 10002)" "$RAW/d1-devnull-phase.jsonl"
finish
