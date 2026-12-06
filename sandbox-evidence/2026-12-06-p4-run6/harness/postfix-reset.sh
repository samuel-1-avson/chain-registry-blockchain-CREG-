#!/usr/bin/env bash
# P4 run 6 follow-up: start the post-fix verification from a clean check set.
# The run-6 live/ directory is archived, not deleted.
set -u
P6="$HOME/p4v6"
if [ -d "$P6/live" ]; then
  rm -rf "$P6/live-run6-archive"
  mv "$P6/live" "$P6/live-run6-archive"
  echo "archived live -> live-run6-archive"
fi
mkdir -p "$P6/live/raw"
echo "live reset"
ls -la "$P6/live" 2>&1 | head -5
