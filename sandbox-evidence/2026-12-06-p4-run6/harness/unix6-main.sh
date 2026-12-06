#!/usr/bin/env bash
# T2 against main's tree. rrun.bat passes no arguments, so this wrapper pins
# the source tree for unix6.sh.
SRC="$HOME/p4v6/src-main/chain-registry" exec bash "$(dirname "$0")/unix6.sh"
