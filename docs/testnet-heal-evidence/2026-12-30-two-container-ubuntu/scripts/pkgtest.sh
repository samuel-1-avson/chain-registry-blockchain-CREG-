n(){ sed 's/\x1b\[[0-9;]*m//g'; }
v(){ docker logs --since $1 creg-dev 2>&1 | n | grep -E "FULL analysis|→|Validation error|early eof|Blocked|REJECT|APPROVE|Stage 3|FINALISED|MAL-001" | cut -c12-330; }
s(){ docker logs --since $1 dev-creg-sandboxd-1 2>&1 | n | grep -vE "UID isolation" | cut -c12-330; }
echo "=== 1. packages 2-6 in a row"; T=$(date -u +%Y-%m-%dT%H:%M:%SZ); TAILN=4 bash ~/pkgs.sh 2 6 | grep -E "✓|✗"; sleep 25; v $T; echo "-- sandbox"; s $T
echo "=== 2. restart the node only, then packages 7-9"; T=$(date -u +%Y-%m-%dT%H:%M:%SZ); docker restart creg-dev >/dev/null; sleep 12; TAILN=4 bash ~/pkgs.sh 7 9 | grep -E "✓|✗"; sleep 20; v $T; echo "-- sandbox"; s $T
echo "=== 3. inbox and scratch left behind"; docker exec creg-dev sh -c 'ls -la /var/lib/creg-sandbox/inbox | head'; docker exec dev-creg-sandboxd-1 ls -A /tmp/creg-sandbox 2>&1 | head
echo "=== 4. chain"; docker exec creg-dev curl -s http://127.0.0.1:8080/v1/chain/stats | cut -c1-160; echo
echo "=== 5. report for package 2"; docker exec creg-dev curl -s http://127.0.0.1:8080/v1/packages/npm%3Acreg-vmtest-2%401.0.0 | cut -c1-2500; echo; echo DONE
