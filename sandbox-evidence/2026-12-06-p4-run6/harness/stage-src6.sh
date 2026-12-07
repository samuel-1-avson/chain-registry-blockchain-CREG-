#!/usr/bin/env bash
# P4 run 6, step 1: unpack the uploaded trees into ~/p4v6 (nothing else).
#   ~/p4v/incoming/src-<name>.tar.gz + src-<name>.rev  ->  ~/p4v6/src-<name>/
#   ~/p4v/incoming/zone3_probe.py                       ->  ~/p4v6/probe/
# Each tarball is a `git archive` of chain-registry/ with prefix src-<name>/.
set -u
IN="$HOME/p4v/incoming"
P6="$HOME/p4v6"
mkdir -p "$P6/probe"
rc=0
for name in main pr190; do
  tgz="$IN/src-$name.tar.gz"
  [ -f "$tgz" ] || { echo "skip src-$name (not uploaded)"; continue; }
  rm -rf "${P6:?}/src-$name"
  tar -xzf "$tgz" -C "$P6" || { echo "FAIL extract src-$name"; rc=1; continue; }
  cp "$IN/src-$name.rev" "$P6/src-$name/REVISION" 2>/dev/null || echo unknown > "$P6/src-$name/REVISION"
  [ -f "$P6/src-$name/chain-registry/docker-compose.validator-v2.yml" ] \
    && echo "ok src-$name rev=$(cat "$P6/src-$name/REVISION") files=$(find "$P6/src-$name" -type f | wc -l)" \
    || { echo "FAIL src-$name has no compose file"; rc=1; }
done
if [ -f "$IN/zone3_probe.py" ]; then
  cp "$IN/zone3_probe.py" "$P6/probe/zone3_probe.py" && echo "ok probe sha256=$(sha256sum "$P6/probe/zone3_probe.py" | cut -c1-16)"
else
  echo "FAIL zone3_probe.py not uploaded"; rc=1
fi
exit "$rc"
