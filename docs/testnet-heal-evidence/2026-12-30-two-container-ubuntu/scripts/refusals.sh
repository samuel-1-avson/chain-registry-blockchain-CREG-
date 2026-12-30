cd ~/t
mk(){ python3 - "$1" "$2" <<'P'
import sys
s=open('$HOME_DIR/t/shipped.yml').read(); open('$HOME_DIR/t/'+sys.argv[1],'w').write(s.replace('networks:\n',sys.argv[2].replace('\\n','\n')+'networks:\n',1))
P
}
SEC='      - no-new-privileges:true\n      - seccomp=./config/sandbox/zone3-docker-seccomp.json\n'
mk masks.yml   "  creg-sandboxd:\n    security_opt: !override\n${SEC}      - apparmor=creg-zone3-sandbox\n"
mk aa.yml      "  creg-sandboxd:\n    security_opt: !override\n${SEC}      - systempaths=unconfined\n"
sed 's#^    environment:$#    environment:\n      CREG_SANDBOX_LINK_KEY: "'$(openssl rand -hex 32)'"#' shipped.yml > key.yml
sb(){ docker logs chain-registry-creg-sandboxd-1 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -E "engine status|WARN|ERROR" | cut -c1-420 | tail -3; }
clean(){ bash ~/dc.sh shipped.yml down -v >/dev/null 2>&1; }
clean; bash ~/run.sh masks.yml "A. sandbox container keeps Docker's /proc masks (no systempaths)"; echo "sandbox log:"; sb; clean
bash ~/run.sh aa.yml "B. sandbox container with Docker's default AppArmor profile"; echo "sandbox log:"; sb; clean
echo "=== E. node starts 40 s before the sandbox container"; bash ~/dc.sh shipped.yml up -d --no-deps stub validator >/dev/null 2>&1; sleep 40
echo "node before sandbox: $(docker inspect creg-validator --format '{{.State.Status}}')"; docker logs creg-validator 2>&1 | grep -c "waiting for the sandbox container"
bash ~/run.sh shipped.yml "E. (sandbox started now)"; clean
bash ~/run.sh key.yml "C. node uses the wrong link key"; echo "sandbox log:"; sb; clean
echo "=== D. sandbox container missing"; t0=$(date +%s); bash ~/dc.sh shipped.yml up -d --no-deps stub validator >/dev/null 2>&1
for i in $(seq 1 120); do [ "$(docker inspect creg-validator --format '{{.State.Status}}')" = exited ] && break; sleep 2; done
echo "after $(( $(date +%s)-t0 ))s: $(docker inspect creg-validator --format 'status={{.State.Status}} exit={{.State.ExitCode}}')"; docker logs creg-validator 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -E "MAL-001|sandbox container|Error:" | cut -c1-420 | (head -2; echo ...; tail -4); clean
echo ALLDONE
