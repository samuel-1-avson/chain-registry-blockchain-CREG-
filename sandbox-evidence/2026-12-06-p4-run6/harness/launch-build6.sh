#!/usr/bin/env bash
# P4 run 6 follow-up: stage the tree and start build6.sh detached.
set -u
P6="$HOME/p4v6"
rm -rf "$P6/src-fix"
tar -xzf "$HOME/p4v/incoming/src-fix.tar.gz" -C "$P6" || { echo "REFUSE extract failed"; exit 1; }
cp "$HOME/p4v/incoming/src-fix.rev" "$P6/src-fix/REVISION" 2>/dev/null || echo unknown > "$P6/src-fix/REVISION"
REV="$(cat "$P6/src-fix/REVISION")"
setsid nohup bash "$HOME/p4v/incoming/build6.sh" "$REV" > "$HOME/p4v/build6.out" 2>&1 < /dev/null &
sleep 3
echo "launched rev=$REV pid=$(pgrep -f 'build6\.sh' | head -1)"
tail -3 "$P6/build6.log" 2>/dev/null
