#!/usr/bin/env bash
# P4 run 6 follow-up: the run-6 devnull case against the rebuilt tree/image.
set -u
SRC="$HOME/p4v6/src-fix/chain-registry"
export SRC
exec bash "$(dirname "$0")/devnull6.sh"
