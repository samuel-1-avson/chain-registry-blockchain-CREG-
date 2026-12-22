# Publisher Onboarding — R9.1 Public Testnet

> **Status:** verified end to end on the live R9.1 testnet on 2026-12-22 with a
> fresh, non-fleet publisher identity, a local Kubo IPFS daemon, and no
> operator-held keys. The pilot package
> `npm:creg-pilot-hello@1.0.0` reached `verified` in CREG block **4**.
>
> Chain: `creg-r9-testnet-2026-12-21` · genesis
> `0xc17ee2114b73bfa74f66a92383cd9227df6e1b68b9c377a9f7a2b9bae14925ad`
> · signed spec: `https://spec.testnet.cregnet.dev/r9/chain-spec.json`

This is the self-service publisher path: generate your own signing keys, stake
your own tCREG on Sepolia, serve the package from your own Kubo node, and submit
through the public API or gRPC endpoint.

## Live network parameters

Read these from the signed chain spec before you transact; do not copy addresses
from older R7 or `creg-testnet-1` instructions.

| Item | R9.1 value |
| --- | --- |
| Chain ID | `creg-r9-testnet-2026-12-21` |
| Public API | `https://api.testnet.cregnet.dev` |
| Chain spec | `https://spec.testnet.cregnet.dev/r9/chain-spec.json` |
| Faucet | `https://faucet.testnet.cregnet.dev` |
| IPFS read gateway | `https://ipfs.testnet.cregnet.dev` (**read-only for publishers**) |
| Staking (Sepolia) | `0x5F165997262589B80025A1D210Afcd9CFb404dAE` |
| tCREG token (Sepolia) | `0x28d9D64dC8D360Fb9f33D93E7986C5676A8750eb` |
| Minimum publisher stake | `1000000000000000000` wei = **1 tCREG** |
| Publisher authorization | v4: Ed25519 package signature + EVM proof-of-possession |

## Prerequisites

| Requirement | Notes |
| --- | --- |
| **CREG CLI** | Release build. The 2026-12-22 pilot binary was linked against **glibc 2.39**: it runs on Ubuntu 24.04+ and does not start on Ubuntu 22.04 (glibc 2.35). Build from source or run the binary in an `ubuntu:24.04` container on older hosts. Minimal containers also need CA certificates for HTTPS. |
| **Ed25519 publisher key** | Signs package metadata and artifacts. Keep it on the publisher host; back it up offline. |
| **Separate secp256k1 EOA** | Holds Sepolia ETH (gas) and tCREG (stake). Never reuse the Ed25519 key file as an EVM key. |
| **Sepolia RPC** | Any reliable Sepolia JSON-RPC endpoint (the pilot used `https://ethereum-sepolia-rpc.publicnode.com`). |
| **Local Kubo daemon** | `ipfs/kubo` reachable at `http://127.0.0.1:5001`. The public IPFS hostname is a read gateway; its upload API is restricted to the operator fleet and is **not** a publisher pinning endpoint. Note: the signed chain spec's `services.ipfs_api` still names that read gateway; do not use it as your uploader. |
| **Valid tarball** | A `.tgz` with UTF-8 `package.json` (`name`, `version`) at the archive root. |

## 1. Create the publisher keys

Keep secrets outside the repository and outside shell history.

```bash
mkdir -p ~/.creg && chmod 700 ~/.creg

# Ed25519 package-signing key (prompts for an encryption passphrase).
# Use --no-encrypt only for a non-interactive, protected CI runner.
creg keygen publisher --key-path ~/.creg/publisher.key
chmod 600 ~/.creg/publisher.key

# Separate EVM EOA, preferably in an encrypted Foundry keystore or hardware wallet.
cast wallet import publisher-eoa --interactive
cast wallet address --account publisher-eoa
```

Fund the EOA with Sepolia ETH for gas. Then claim tCREG from the public faucet:

```bash
creg testnet drip 0xYourPublisherEoa \
  --faucet-url https://faucet.testnet.cregnet.dev \
  --node-url https://api.testnet.cregnet.dev \
  --max-tip-age-secs 86400
```

The faucet requires a proof-of-work challenge and has a cooldown (60 seconds
during the pilot). The R9.1 faucet drips **100 tCREG** per address up to the
per-address lifetime cap.

## 2. Stake 1 tCREG on Sepolia

The staking contract and token are the R9.1 addresses above. The general
`creg stake` command builds an ERC-20 `approve` followed by
`stakeAsPublisher(uint256)`:

```bash
export SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
export CREG_STAKING_ADDR=0x5F165997262589B80025A1D210Afcd9CFb404dAE
export CREG_TOKEN_ADDR=0x28d9D64dC8D360Fb9f33D93E7986C5676A8750eb

creg stake 1 --role publisher \
  --key-file ~/.creg/publisher-eoa.key \
  --rpc-url "$SEPOLIA_RPC_URL" \
  --staking-addr "$CREG_STAKING_ADDR" \
  --token-addr "$CREG_TOKEN_ADDR"
```

If you want to inspect or sign each step yourself, `--print-commands` prints the
equivalent Foundry commands without sending them:

```bash
creg stake 1 --role publisher \
  --key-file ~/.creg/publisher-eoa.key \
  --rpc-url "$SEPOLIA_RPC_URL" \
  --staking-addr "$CREG_STAKING_ADDR" \
  --token-addr "$CREG_TOKEN_ADDR" \
  --print-commands
```

The two commands the pilot used (both returned receipt `status 1`):

```bash
cast send "$CREG_TOKEN_ADDR" "approve(address,uint256)" \
  "$CREG_STAKING_ADDR" 1000000000000000000 \
  --rpc-url "$SEPOLIA_RPC_URL" --account publisher-eoa

cast send "$CREG_STAKING_ADDR" "stakeAsPublisher(uint256)" \
  1000000000000000000 \
  --rpc-url "$SEPOLIA_RPC_URL" --account publisher-eoa
```

Confirm the receipt before publishing. A publisher with no on-chain stake is
rejected at admission. The shortcut `creg testnet stake-publisher` is not
recommended for R9.1: during the 2026-12-22 pilot it returned an opaque
`publisher stake failed` error before broadcasting on two public Sepolia RPCs;
the `creg stake` / `cast` path above completed the stake.

## 3. Serve the tarball from your own Kubo

Run Kubo locally, with the API bound to loopback:

```bash
docker run -d --name creg-publisher-ipfs --restart unless-stopped \
  -p 127.0.0.1:5001:5001 -p 127.0.0.1:8080:8080 \
  ipfs/kubo:latest

# Wait until the daemon has DHT peers.
curl -s -X POST http://127.0.0.1:5001/api/v0/swarm/peers | jq '.Peers | length'
```

Package the artifact so `package.json` is at the archive root:

```bash
tar -czf my-package-1.0.0.tgz -C ./my-package-dir .
tar -tzf my-package-1.0.0.tgz   # expect ./package.json, ./index.js, ...
sha256sum my-package-1.0.0.tgz
```

Add the tarball, pin it, and announce it to the DHT **before** submitting to
CREG so that validators have time to discover the provider:

```bash
export CREG_IPFS_URL=http://127.0.0.1:5001
CID=$(curl -s -X POST -F "file=@my-package-1.0.0.tgz" \
  "$CREG_IPFS_URL/api/v0/add?pin=true" | tail -1 | jq -r .Hash)
echo "CID=$CID"
curl -s -X POST "$CREG_IPFS_URL/api/v0/routing/provide?arg=$CID"
```

Wait at least 10–30 seconds, then verify retrieval through the public read
gateway. The SHA-256 must equal your local tarball digest:

```bash
curl -fsS "https://ipfs.testnet.cregnet.dev/ipfs/$CID" | sha256sum
```

If this returns 403/404 or a different digest, fix your Kubo peer connectivity
and re-announce before publishing. Do **not** point `CREG_IPFS_URL` at
`https://ipfs.testnet.cregnet.dev` from an external host: its `/api/v0/add`
endpoint is restricted to fleet/allowlisted source addresses. In the pilot,
validators fetched the tarball over the DHT from the publisher's own Kubo
daemon with no operator pin.

## 4. Publish

The CLI signs with the Ed25519 publisher key and uses
`CREG_PUBLISHER_EVM_KEY` to sign the publisher-authorization v4
proof-of-possession. The chain/genesis/staking variables bind that proof to the
R9.1 deployment.

```bash
export CREG_NODE_URL=https://api.testnet.cregnet.dev
export CREG_CHAIN_ID=creg-r9-testnet-2026-12-21
export CREG_GENESIS_HASH=0xc17ee2114b73bfa74f66a92383cd9227df6e1b68b9c377a9f7a2b9bae14925ad
export CREG_STAKING_ADDR=0x5F165997262589B80025A1D210Afcd9CFb404dAE
export CREG_PUBLISHER_ADDRESS=0xYourPublisherEoa
export CREG_MAX_TIP_AGE_SECS=86400

# Read the EVM private key without echoing or writing it to history.
read -rsp "Publisher EVM private key (hex): " CREG_PUBLISHER_EVM_KEY; echo
export CREG_PUBLISHER_EVM_KEY

creg publish ./my-package-1.0.0.tgz \
  --key-file ~/.creg/publisher.key \
  --publisher-address "$CREG_PUBLISHER_ADDRESS" \
  --ipfs-url "$CREG_IPFS_URL" \
  --node-url "$CREG_NODE_URL" \
  --max-tip-age-secs 86400 \
  --output json

unset CREG_PUBLISHER_EVM_KEY
```

Notes:

- `--max-tip-age-secs 86400` is needed because the chain produces blocks only
  on activity; the default freshness bound can reject an otherwise valid idle
  tip.
- The CLI submits the signed publish request to the node's gRPC endpoint
  (inferred from the node URL, or pass `--grpc-url`).
- Do not use `CREG_ALLOW_LEGACY_PUBLISHER_PROOF=true` on the public testnet.
  Public publishing must use v4 identity configuration.
- The package root is detected from `package.json` (npm) or the other supported
  ecosystem manifests. A UTF-8 BOM in `package.json` fails parsing.

## 5. Track the package

```bash
creg status npm:my-package@1.0.0 \
  --node-url "$CREG_NODE_URL" \
  --max-tip-age-secs 86400 \
  --output json
```

A submission is `pending` while it is being admitted. It becomes `verified`
only after validator finalization and evidence collection. The public explorer
is at `https://explorer.testnet.cregnet.dev`.

## Verified pilot record (2026-12-22)

This record is safe to share: it contains only public keys, hashes, contract
addresses and transaction IDs. The pilot's private keys were not used anywhere
else and are not documented here.

| Field | Value |
| --- | --- |
| Publisher EVM address | `0x11674f46885C4bB4c326dA31b9eBCcde395392AB` |
| Publisher Ed25519 public key | `8bfef83616a3265b48913d8932042ed7b354de501835fcfc674b3dc589352f8b` |
| Package | `npm:creg-pilot-hello@1.0.0` |
| Tarball SHA-256 / content hash | `5bd7e631b096664e08db3af52241b12e3e7fa4875c508f04db84335e097b2139` |
| IPFS CID | `QmSeZxEQ8sS42pmRRdPYxWvBVUwguRMDUoYybHiLvdTc3z` |
| Sepolia `stakeAsPublisher` transaction | `0x92de8a4be25233587879cd18aa2bcb43d58c17755b420de05ccaf65c8f6500d2` (block 12387244, status 1) |
| CREG admission block | height 4, hash `b965a172e0b9b49d972d56124aa05b7bfaa3aafd361535196d37f59ec180f63c` |
| Final phase | `verified` (evidence committed, quorum reached) |
| Quorum signers | `r9-val-1`, `r9-val-2`, `r9-val-3`, `r9-val-4` (4-of-5, above the 67% threshold) |
| Advisory findings | 2 (OSV snapshot unavailable and ML/LLM lane skipped); deterministic disposition `accept` |
| Gateway check | `curl -fsS https://ipfs.testnet.cregnet.dev/ipfs/QmSeZxEQ8sS42pmRRdPYxWvBVUwguRMDUoYybHiLvdTc3z \| sha256sum` equals the content hash above |

The pilot deliberately used a fresh EVM identity, a fresh Ed25519 key, a
separate local Kubo daemon and the public edge API. That exercises the same
path an independent publisher takes.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `Publisher has no on-chain stake` or 403 on publish | Stake 1 tCREG at the R9.1 staking contract from the same EVM address you pass as `--publisher-address` / `CREG_PUBLISHER_ADDRESS`. |
| `chain tip is stale` | Pass `--max-tip-age-secs 86400` or set `CREG_MAX_TIP_AGE_SECS`. |
| `publisher stake failed` from `creg testnet stake-publisher` | Use `creg stake 1 --role publisher ...` with explicit `--staking-addr` and `--token-addr`, or the `cast` commands above. |
| `expected value at line 1 column 1` on publish | `package.json` has a UTF-8 BOM or invalid JSON; rewrite it without BOM. |
| Publish 502 / admission timeout | The validator could not fetch the CID. Confirm local Kubo has peers, that `routing/provide` was sent, and that the public gateway returns the tarball hash. Do not set `CREG_IPFS_URL` to the edge gateway from an external host. |
| `failed to fetch` / certificate errors on a minimal container | Install or mount CA certificates (for example `-v /etc/ssl/certs:/etc/ssl/certs:ro`) and use `--network host` when running the CLI in an `ubuntu:24.04` container. |
| CLI does not execute on Ubuntu 22.04 | The release binary needs glibc 2.39; run it in the `ubuntu:24.04` container or build from source. |
| Published package stays `pending` | Check `creg status` with the same node URL; verify all validators see the package and that the chain is producing blocks. Querying a different node before finalization may return `UNKNOWN`. |

## Security checklist

- Keep the Ed25519 seed, EVM private key and faucet wallet separate.
- Never commit keys, passphrases, `CREG_PUBLISHER_EVM_KEY`, or `.env` files.
- Use an encrypted key file and a hardware wallet/keystore where possible.
- Confirm `CREG_CHAIN_ID`, `CREG_GENESIS_HASH` and `CREG_STAKING_ADDR` against
  the signed chain spec before every rollout.
- Do not upload to the shared edge IPFS API; run your own Kubo and keep its API
  on loopback.
- Treat a `verified` package as an admission result, not a security audit:
  advisory lanes may be skipped or unavailable, as the pilot's two advisory
  findings show.
