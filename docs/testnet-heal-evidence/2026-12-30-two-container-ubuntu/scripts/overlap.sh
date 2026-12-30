# Overlapping packages against the old and the new creg-sandboxd (Docker, no network).
# Needs images creg-overlap-test (with overlap_client.rs built as /app/test/overlap_client),
# creg-overlap-test:old (625b1ed) and creg-overlap-test:new (the fix).
export MSYS_NO_PATHCONV=1
O=${O:?folder with pkgs/ and a chain-registry checkout as ctx/}; IMG=creg-overlap-test; KEY=$(openssl rand -hex 32)
V="-v ov_ipc:/run/creg-ipc -v ov_inbox:/var/lib/creg-sandbox/inbox --group-add 200000 --group-add 10010 -e CREG_SANDBOX_IPC_ADDR=unix:///run/creg-ipc/sandbox.sock -e CREG_SANDBOX_INBOX_DIR=/var/lib/creg-sandbox/inbox"
n(){ sed 's/\x1b\[[0-9;]*m//g'; }
start(){ docker rm -f ov-sandboxd >/dev/null 2>&1
  docker run -d --name ov-sandboxd --network ${2:-none} --read-only --cap-drop ALL --security-opt no-new-privileges:true --security-opt seccomp=$O/ctx/config/sandbox/zone3-docker-seccomp.json --security-opt systempaths=unconfined --pids-limit 512 -m 2g --cpus 2 --tmpfs /tmp:rw,nosuid,nodev,size=512m -u 200000:200000 $V -e CREG_ZONE_IPC_PEER_UIDS=consensus=10002 -e CREG_ZONE_LINK_KEY_CONSENSUS_TO_SANDBOX=$KEY -e CREG_SANDBOX_ENGINE=nsjail $IMG:$1 >/dev/null
  for i in $(seq 1 60); do docker logs ov-sandboxd 2>&1 | grep -q "engine status" && break; sleep 1; done; docker logs ov-sandboxd 2>&1 | n | grep "engine status" | cut -c29-400; }
send(){ a=""; for p in "$@"; do a="$a /pkgs/$p"; done; docker run --rm --network none -u 10002:10002 $V -e CREG_SANDBOX_LINK_KEY=$KEY -v $O/pkgs:/pkgs:ro --entrypoint /app/test/overlap_client $IMG $a 2>&1 | sort -V; }
for v in old new; do echo "=== $v service"; start $v
  echo "--- one package alone"; send p1.tgz
  echo "--- four packages at once"; send p1.tgz p2.tgz p3.tgz p4.tgz
done
echo "--- npm and pypi at once"; send p5.tgz creg-ov-py.tar.gz
echo "--- twenty packages at once"; t=$(date +%s); send $(seq -f 'p%g.tgz' 1 20) > /tmp/ov20.txt; cat /tmp/ov20.txt; echo "own evidence only: $(awk '{n=$1; if (index($0,"[\"" n ".example.com\"]")) c++} END {print c+0}' /tmp/ov20.txt) of 20, total $(( $(date +%s)-t )) s"
HOLD="import socket,time;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('127.0.0.1',53));time.sleep(600)"
echo "--- another program holds DNS port 53 during a run"; docker run -d --rm --name ov-squat --network container:ov-sandboxd python:3.12-alpine python -c "$HOLD" >/dev/null; sleep 2; send p6.tgz p7.tgz; docker rm -f ov-squat >/dev/null
echo "--- port free again"; send p6.tgz p7.tgz
echo "--- port 53 already held when the service starts"; docker rm -f ov-sandboxd >/dev/null; docker run -d --rm --name ov-squat --network none python:3.12-alpine python -c "$HOLD" >/dev/null; sleep 2; start new container:ov-squat; docker rm -f ov-squat ov-sandboxd >/dev/null
echo "--- inbox files left: $(docker run --rm -v ov_inbox:/i python:3.12-alpine ls -A /i | wc -l)"; echo RUNDONE
