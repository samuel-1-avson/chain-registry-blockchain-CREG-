# run.sh <override> <label>: start, wait for the gate or an exit, print the key lines
o=$1; echo "=== $2"; bash ~/dc.sh $o up -d 2>&1 | grep -iE "error|unhealthy"
t0=$(date +%s); for i in $(seq 1 ${MAXW:-110}); do [ "$(docker inspect creg-validator --format '{{.State.Status}}')" = exited ] && break; docker logs creg-validator 2>&1 | grep -q "sandbox engine=.*isolated=true (self-test" && sleep 8 && break; sleep 2; done
echo "after $(( $(date +%s)-t0 ))s: $(docker inspect creg-validator --format 'status={{.State.Status}} exit={{.State.ExitCode}}')"
docker logs creg-validator 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -E "MAL-001|sandbox container|Error:|✗|  x |Scanner|Spec sig|validator:" | cut -c1-420 | uniq | (head -8; echo ...; tail -4)
