#!/usr/bin/env bash
set -u
echo "=== unix6 status"
ls -l "$HOME/p4v/unix6.log" 2>/dev/null || { echo "no log yet"; exit 0; }
echo "--- tail 45"
tail -45 "$HOME/p4v/unix6.log"
echo "--- markers"
grep -E "^(build rc|image |TEST-RC|=== )" "$HOME/p4v/unix6.log" | tail -8
grep -c "cfg(unix)" "$HOME/p4v/unix6.log" 2>/dev/null | sed 's/^/cfg-unix-lines=/'
