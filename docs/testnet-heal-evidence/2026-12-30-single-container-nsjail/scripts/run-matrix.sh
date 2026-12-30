#!/usr/bin/env bash
# Runs the direct nsjail probe under each deployment's own Docker options.
export PATH="$PATH" MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
WW=$WORK
cd $WORK/src/chain-registry
PROBE="$(cat ../../probe/probe.sh)"
IMG=creg-nsjail-test:probe
SEC=config/sandbox/zone3-docker-seccomp.json
# throwaway values only; the probe never reads them
export CREG_VALIDATOR_KEY=00 CREG_OPERATOR_API_KEY=x CREG_ETH_RPC=http://127.0.0.1 CREG_IPFS_URL=http://127.0.0.1 TESTNET_TOKEN_ADDR=0x0 TESTNET_STAKING_ADDR=0x0 TESTNET_REGISTRY_ADDR=0x0 SEPOLIA_RPC_URL=http://127.0.0.1 CREG_P2P_SEEDS=
show() { # name container
  docker wait "$2" >/dev/null
  echo; echo "=================== $1"
  docker inspect "$2" --format 'user={{.Config.User}} readonly={{.HostConfig.ReadonlyRootfs}} capdrop={{.HostConfig.CapDrop}} capadd={{.HostConfig.CapAdd}} masked_paths={{len .HostConfig.MaskedPaths}} readonly_paths={{len .HostConfig.ReadonlyPaths}}'
  docker inspect "$2" --format '{{range .HostConfig.SecurityOpt}}{{println .}}{{end}}' | cut -c1-60 | sed '/^$/d;s/^/  security_opt: /'
  docker inspect "$2" --format '{{range $k,$v := .HostConfig.Tmpfs}}{{println $k $v}}{{end}}' | sed '/^$/d;s/^/  tmpfs: /'
  docker logs "$2" 2>&1
  docker rm -v "$2" >/dev/null
}
comp() { # name file service
  local n=$1 f=$2 s=$3 c; c=creg-probe-$n
  docker compose -p cregprobe -f "$f" -f "$WW/probe/override-$s.yml" run -d --no-deps --name "$c" ${4:+-e "$4"} "$s" "$PROBE" >/dev/null 2>"$WW/results/compose-$n.err" || { echo "== $n: compose failed"; cat "$WW/results/compose-$n.err"; return; }
  show "$n ($f)" "$c"
}
runit() { local n=$1; shift; docker run -d --name creg-probe-$n --network none --entrypoint bash "$@" $IMG -c "$PROBE" >/dev/null || { echo "== $n: docker run FAILED"; return 1; }; show "$n" creg-probe-$n; }
HARD=(--cap-drop ALL --security-opt no-new-privileges:true --read-only --pids-limit 512 --tmpfs /tmp:rw,noexec,nosuid,size=512m --tmpfs /run:rw,nosuid,nodev,size=64m --tmpfs /var/lib/creg-sandbox-scratch:rw,nosuid,nodev,size=1g)
"$@"
