#!/usr/bin/env bash
# Start T2 (unix6 against PR #190's tree) detached, so a dropped IAP session
# can't kill the build. Read progress with showu6.sh.
setsid nohup bash "$HOME/p4v/incoming/unix6-pr190.sh" > "$HOME/p4v/unix6.out" 2>&1 < /dev/null &
sleep 2
echo "launched pid=$(pgrep -f unix6-pr190.sh | head -1)"
