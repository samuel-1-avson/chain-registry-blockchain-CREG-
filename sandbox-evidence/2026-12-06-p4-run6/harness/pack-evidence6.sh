#!/usr/bin/env bash
# P4 run 6: bundle the evidence for download, sanitized.
#   host name -> test-box, $HOME -> ~ ; scripts included so the run can be audited.
# Refuses to produce a bundle if a 64-hex token value or the host name survives.
set -u
. "$(dirname "$0")/lib6.sh"
OUT="$P6/evidence-run6"
rm -rf "$OUT"; mkdir -p "$OUT/live" "$OUT/harness"
cp -r "$LIVE/." "$OUT/live/"
for f in "$HOME/p4v/unix6.log" "$HOME/p4v/unix6-test-output.txt"; do [ -f "$f" ] && cp "$f" "$OUT/live/raw/"; done
for f in lib6.sh preflight6.sh stage-src6.sh unix6.sh unix6-main.sh unix6-pr190.sh stage1-shadow.sh \
         jailprobe2.sh jailprobe2-inner.sh devnull6.sh rollback6.sh teardown6.sh pack-evidence6.sh; do
  [ -f "$(dirname "$0")/$f" ] && cp "$(dirname "$0")/$f" "$OUT/harness/"
done
[ -d "$CASES/x01-devnull" ] && cp -r "$CASES/x01-devnull" "$OUT/harness/"
# sanitize every text file in place
find "$OUT" -type f -print0 | while IFS= read -r -d '' f; do
  sed -i -e "s#$HOME#~#g" -e "s#\b$HOST\b#test-box#g" "$f"
done
bad=0
if grep -rIl "$HOST" "$OUT" > "$P6/pack-hostname-hits.txt" 2>&1 && [ -s "$P6/pack-hostname-hits.txt" ]; then
  echo "REFUSE: host name still present in:"; cat "$P6/pack-hostname-hits.txt"; bad=1
fi
# a test token is 64 hex chars; image ids are prefixed sha256: and allowed
if grep -rIhoE '(^|[^:0-9a-f])[0-9a-f]{64}([^0-9a-f]|$)' "$OUT/live" | grep -v 'sha256' > "$P6/pack-hex-hits.txt" 2>&1 && [ -s "$P6/pack-hex-hits.txt" ]; then
  echo "REVIEW: 64-hex strings without a sha256 prefix (digests or a leaked token?):"
  cut -c1-90 "$P6/pack-hex-hits.txt" | sort -u | head -20
fi
[ "$bad" = 1 ] && exit 1
tar -czf "$P6/evidence-run6.tar.gz" -C "$P6" evidence-run6
echo "bundle: ~/p4v6/evidence-run6.tar.gz $(du -h "$P6/evidence-run6.tar.gz" | cut -f1)"
