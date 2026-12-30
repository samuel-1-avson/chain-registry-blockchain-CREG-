n(){ sed 's/\x1b\[[0-9;]*m//g'; }
L='grep -E "FULL analysis|→|Validation error|early eof|REJECT|APPROVE|BLOCK|FINALISED|view change completed|Proposer created|unavailable|refus|MAL-001"'
v(){ docker logs --since $1 creg-dev 2>&1 | n | eval $L | grep -v validator_set_sync | cut -c12-420; }
echo "=== 6. packages 10-12, no restart, wait 60 s for blocks"; T=$(date -u +%Y-%m-%dT%H:%M:%SZ); TAILN=4 bash ~/pkgs.sh 10 12 | grep -E "✓|✗"; sleep 60; v $T
echo "=== 7. package 13 reaches out from its install script"; T=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sed -e 's#^  echo "require(.fs.).*#  printf "const h=[101,120,97,109,112,108,101,46,99,111,109].map(c=>String.fromCharCode(c)).join(\\"\\");require(\\"dns\\").lookup(h,(e,a)=>console.log(\\"lookup\\",e\&\&e.code,a));require(\\"child_process\\").exec(\\"id; cat /proc/self/status | head -9; ls /\\",(e,o)=>console.log(o));\\n" > package/post.js#' ~/pkgs.sh > ~/pkgs-net.sh; TAILN=4 bash ~/pkgs-net.sh 13 13 | grep -E "✓|✗"; cat ~/pk/package/post.js; sleep 45; v $T; echo "-- sandbox"; docker logs --since $T dev-creg-sandboxd-1 2>&1 | n | cut -c12-400
echo "=== 8. sandbox container stopped, then package 14"; T=$(date -u +%Y-%m-%dT%H:%M:%SZ); docker stop dev-creg-sandboxd-1 >/dev/null; TAILN=4 bash ~/pkgs.sh 14 14 | grep -E "✓|✗"; sleep 25; v $T; docker exec creg-dev curl -s http://127.0.0.1:8080/v1/health | grep -oE '"sandbox":\{[^}]*' ; echo
echo "=== 9. sandbox container started again"; T=$(date -u +%Y-%m-%dT%H:%M:%SZ); docker start dev-creg-sandboxd-1 >/dev/null; sleep 5; TAILN=4 bash ~/pkgs.sh 15 15 | grep -E "✓|✗"; sleep 50; v $T; docker exec creg-dev curl -s http://127.0.0.1:8080/v1/health | grep -oE '"sandbox":\{[^}]*' ; echo
echo "=== 10. packages on the chain"; docker exec creg-dev curl -s http://127.0.0.1:8080/v1/packages > ~/out/packages.json; python3 -c "
import json;d=json.load(open('$HOME_DIR/out/packages.json'))
for p in d['packages']: print(p['canonical'],p['status'],[f.get('code') or f.get('id') or f.get('title') for f in p.get('findings',[])])"
echo DONE
