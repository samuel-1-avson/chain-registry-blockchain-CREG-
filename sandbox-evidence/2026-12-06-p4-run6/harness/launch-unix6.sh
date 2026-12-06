#!/usr/bin/env bash
setsid nohup bash "$HOME/p4v/unix6.sh" > "$HOME/p4v/unix6.out" 2>&1 < /dev/null &
sleep 2
echo "launched pid=$(pgrep -f unix6.sh | head -1)"
