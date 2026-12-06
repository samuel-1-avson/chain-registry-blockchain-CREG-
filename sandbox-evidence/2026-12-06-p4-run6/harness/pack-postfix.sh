#!/usr/bin/env bash
# P4 run 6 follow-up: bundle the post-fix evidence, sanitized.
set -u
. "$(dirname "$0")/lib6.sh"
OUT="$P6/evidence-postfix"
rm -rf "$OUT"; mkdir -p "$OUT/live" "$OUT/harness"
cp -r "$LIVE/." "$OUT/live/"
for f in lib6.sh stage1-shadow.sh stage-src6.sh jailprobe2.sh jailprobe2-inner.sh \
         devnull6.sh rollback6.sh teardown6.sh pack-evidence6.sh build6.sh \
         stage1-fix.sh devnull-fix.sh; do
  [ -f "$(dirname "$0")/$f" ] && cp "$(dirname "$0")/$f" "$OUT/harness/"
done
find "$OUT" -type f -print0 | while IFS= read -r -d '' f; do
  sed -i -e "s#$HOME#~#g" -e "s#\b$HOST\b#test-box#g" "$f"
done
bad=0
if grep -rIl "$HOST" "$OUT" > "$P6/pack2-hostname-hits.txt" 2>&1 && [ -s "$P6/pack2-hostname-hits.txt" ]; then
  echo "REFUSE: host name still present"; cat "$P6/pack2-hostname-hits.txt"; bad=1
fi
if grep -rIhoE '(^|[^:0-9a-f])[0-9a-f]{64}([^0-9a-f]|$)' "$OUT/live" | grep -v 'sha256' > "$P6/pack2-hex-hits.txt" 2>&1 && [ -s "$P6/pack2-hex-hits.txt" ]; then
  echo "REVIEW: 64-hex strings without sha256 prefix:"
  cut -c1-80 "$P6/pack2-hex-hits.txt" | sort -u | head -10
fi
[ "$bad" = 1 ] && exit 1
tar -czf "$P6/evidence-postfix.tar.gz" -C "$P6" evidence-postfix
echo "bundle: ~/p4v6/evidence-postfix.tar.gz $(du -h "$P6/evidence-postfix.tar.gz" | cut -f1)"
echo "checks=$(wc -l < "$LIVE/checks.jsonl") fails=$(grep -c '\"result\": \"fail\"' "$LIVE/checks.jsonl" || true)"
