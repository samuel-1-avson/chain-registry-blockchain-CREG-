#!/usr/bin/env bash
# P4 run 6 follow-up: run stage1 against the rebuilt tree (src-fix), so the
# compose, cfg and rootfs all come from the merged commit.
set -u
SRC="$HOME/p4v6/src-fix/chain-registry"
export SRC
exec bash "$(dirname "$0")/stage1-shadow.sh"
