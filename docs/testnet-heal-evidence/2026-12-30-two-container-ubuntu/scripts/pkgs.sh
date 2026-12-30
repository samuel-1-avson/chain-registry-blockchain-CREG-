# pkgs.sh <first> <last>: publish npm packages creg-vmtest-N with a lifecycle script, one after another
mkdir -p ~/pk; cd ~/pk
[ -f pub.key ] || openssl rand -hex 32 > pub.key
NET=$(docker inspect creg-dev --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' | cut -d' ' -f1)
GH=$(docker logs creg-dev 2>&1 | grep -oE "genesis hash: 0x[0-9a-f]{64}" | tail -1 | grep -oE "0x.*")
ST=$(docker exec creg-dev printenv CREG_STAKING_ADDR); CI=$(docker exec creg-dev printenv CREG_CHAIN_ID)
for n in $(seq $1 $2); do
  rm -rf package; mkdir package
  printf '{"name":"creg-vmtest-%s","version":"1.0.0","description":"harmless test package %s","main":"index.js","license":"MIT","scripts":{"postinstall":"node post.js"}}\n' $n $n > package/package.json
  echo "module.exports = () => $n;" > package/index.js
  echo "require('fs').writeFileSync('installed.txt', 'package $n'); console.log('postinstall ran for $n');" > package/post.js
  tar -czf p$n.tgz package
  # public Anvil development key 0, not a secret
  docker run --rm --network $NET -v ~/pk:/pk:ro --user 0 --entrypoint /app/creg \
    -e HOME=/tmp -e CREG_CHAIN_ID=$CI -e CREG_GENESIS_HASH=$GH -e CREG_STAKING_ADDR=$ST \
    -e CREG_PUBLISHER_EVM_KEY=$ANVIL_DEV_KEY_0 \
    creg-node-dev:test publish /pk/p$n.tgz --key-file /pk/pub.key --publisher-address 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 \
    --ipfs-url http://ipfs:5001 --node-url http://validator:8080 --no-color 2>&1 | sed "s/^/[pkg $n] /" | tail -${TAILN:-6} | cut -c1-300
done
