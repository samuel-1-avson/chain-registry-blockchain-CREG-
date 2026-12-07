#!/usr/bin/env bash
# T2 against PR #190's tree (main + the shared-UID parser check). rrun.bat
# passes no arguments, so this wrapper pins the source tree for unix6.sh.
SRC="$HOME/p4v6/src-pr190/chain-registry" exec bash "$(dirname "$0")/unix6.sh"
