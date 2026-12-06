#!/usr/bin/env bash
# P4 run 6 follow-up: clear live/ without disturbing the archived run-6 set.
set -u
P6="$HOME/p4v6"
rm -rf "$P6/live"
mkdir -p "$P6/live/raw"
echo "live reset; archive present: $([ -d "$P6/live-run6-archive" ] && echo yes || echo no)"
