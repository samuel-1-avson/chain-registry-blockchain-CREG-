#!/usr/bin/env bash
# Build the rootfs-pip stage twice from a clean cache (--no-cache) for the old
# Dockerfile (07ff4ff) and the --no-compile Dockerfile, export each stage tree,
# apply the rootfs-bundle chmods, and hash it with the committed
# CREG-ROOTFS-TREE-V2 function (config/sandbox/rootfs-digests.py).
# Writes ~/p4v/pipdet/summary.txt; exported trees are removed at the end.
set -u
P4V=~/p4v
OUT="$P4V/pipdet"
D="sudo -n docker"
OLD_DF="$P4V/fix-src/chain-registry/Dockerfile"
NEW_DF=/tmp/Dockerfile.nocompile
DIGEST_PY="$P4V/fix-src/chain-registry/config/sandbox/rootfs-digests.py"
echo "=== pip-determinism $(date -u +%FT%TZ)"
if pgrep -f "$P4V/p4-live.sh" >/dev/null; then echo "REFUSE p4-live running"; exit 1; fi
sudo -n rm -rf "$OUT"; mkdir -p "$OUT"
{
  echo "started: $(date -u +%FT%TZ)"
  echo "docker: $($D version --format '{{.Server.Version}}') buildx: $($D buildx version 2>&1 | head -1)"
  sha256sum "$OLD_DF" "$NEW_DF" "$DIGEST_PY"
  echo "git blob ids: old=$(git hash-object "$OLD_DF") new=$(git hash-object "$NEW_DF")"
  echo "pip install lines:"; grep -n -A1 'pip install' "$OLD_DF" "$NEW_DF"
} > "$OUT/summary.txt" 2>&1
for v in old new; do
  df="$OLD_DF"; [ "$v" = new ] && df="$NEW_DF"
  mkdir -p "$OUT/ctx-$v"; cp "$df" "$OUT/ctx-$v/Dockerfile"
  for i in 1 2; do
    t0=$(date +%s)
    $D buildx build --no-cache --progress plain --target rootfs-pip --build-arg SOURCE_DATE_EPOCH=0 \
      -o type=local,dest="$OUT/$v-$i" "$OUT/ctx-$v" > "$OUT/build-$v-$i.log" 2>&1
    rc=$?
    echo "build $v-$i rc=$rc secs=$(( $(date +%s) - t0 ))" | tee -a "$OUT/summary.txt"
    [ $rc = 0 ] || { tail -15 "$OUT/build-$v-$i.log"; continue; }
    # Same permission normalisation as the rootfs-bundle stage, before hashing.
    sudo -n chmod -R a-w "$OUT/$v-$i" && sudo -n chmod -R a+rX "$OUT/$v-$i"
  done
done
sudo -n python3 -I - "$DIGEST_PY" "$OUT" >> "$OUT/summary.txt" 2>&1 <<'PY'
import hashlib, importlib.util, os, stat, sys
spec = importlib.util.spec_from_file_location("rootfs_digests", sys.argv[1])
rd = importlib.util.module_from_spec(spec); spec.loader.exec_module(rd)
out = sys.argv[2]
def files(root):
    m = {}
    for cur, dirs, names in os.walk(root):
        for n in names:
            p = os.path.join(cur, n); st = os.lstat(p)
            if stat.S_ISREG(st.st_mode):
                m[os.path.relpath(p, root)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    return m
res = {}
for tag in ("old-1", "old-2", "new-1", "new-2"):
    root = os.path.join(out, tag)
    if not os.path.isdir(root):
        print(f"{tag}: MISSING"); continue
    sha, count = rd.tree_digest(root)
    fm = files(root)
    pyc = [k for k in fm if k.endswith(".pyc")]
    site = [k for k in pyc if "/site-packages/" in "/" + k]
    res[tag] = (sha, fm)
    print(f"{tag}: CREG-ROOTFS-TREE-V2 sha256={sha} files={count} pyc_total={len(pyc)} pyc_in_site_packages={len(site)}")
for v in ("old", "new"):
    a, b = res.get(f"{v}-1"), res.get(f"{v}-2")
    if not (a and b):
        continue
    diff = sorted(k for k in set(a[1]) | set(b[1]) if a[1].get(k) != b[1].get(k))
    print(f"{v}: two clean builds identical={a[0] == b[0]} differing_files={len(diff)}")
    for k in diff[:8]:
        print(f"  differs: {k}")
if res.get("old-1") and res.get("new-1"):
    only_old = sorted(set(res["old-1"][1]) - set(res["new-1"][1]))
    print(f"files only in the old tree: {len(only_old)} (all .pyc: {all(k.endswith('.pyc') for k in only_old)})")
PY
echo "finished: $(date -u +%FT%TZ)" >> "$OUT/summary.txt"
cat "$OUT/summary.txt"
sudo -n rm -rf "$OUT"/old-1 "$OUT"/old-2 "$OUT"/new-1 "$OUT"/new-2
df -h / | tail -1
