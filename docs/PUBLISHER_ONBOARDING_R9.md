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

## Quick path — from zero to submitted

Run these in order on the publisher host. Step 2 is needed once per EVM EOA;
step 4 is the only command you repeat for each new package version. Values below
are the R9.1 values; re-check them against the signed spec before transacting.

```bash
# 0) Network and payment values (keep exported for this shell session).
export CREG_NODE_URL=https://api.testnet.cregnet.dev
export CREG_IPFS_URL=http://127.0.0.1:5001
export SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
export CREG_CHAIN_ID=creg-r9-testnet-2026-12-21
export CREG_GENESIS_HASH=0xc17ee2114b73bfa74f66a92383cd9227df6e1b68b9c377a9f7a2b9bae14925ad
export CREG_STAKING_ADDR=0x5F165997262589B80025A1D210Afcd9CFb404dAE
export CREG_TOKEN_ADDR=0x28d9D64dC8D360Fb9f33D93E7986C5676A8750eb
export CREG_PUBLISHER_ADDRESS=0xYourPublisherEoa

# 1) Keys (once): Ed25519 package-signing key + separate EVM EOA keystore.
creg keygen publisher --key-path ~/.creg/publisher.key
cast wallet import publisher-eoa --interactive
# For publishing, export the same EOA's key for this shell only:
#   read -rsp "Publisher EVM private key (hex): " CREG_PUBLISHER_EVM_KEY; echo; export CREG_PUBLISHER_EVM_KEY

# 2) Stake once (ERC-20 approve + stakeAsPublisher in one command; 1 tCREG minimum).
creg stake 1 --role publisher \
  --key-file ~/.creg/publisher-eoa.key \
  --rpc-url "$SEPOLIA_RPC_URL" \
  --staking-addr "$CREG_STAKING_ADDR" \
  --token-addr "$CREG_TOKEN_ADDR"

# 3) Start your local Kubo daemon (once) and check it has peers.
docker run -d --name creg-publisher-ipfs --restart unless-stopped \
  -p 127.0.0.1:5001:5001 -p 127.0.0.1:8080:8080 \
  ipfs/kubo:latest
curl -s -X POST http://127.0.0.1:5001/api/v0/swarm/peers | jq '.Peers | length'

# 4) Publish — the repeatable command. Package root must contain package.json.
tar -czf my-package-1.0.0.tgz -C ./my-package-dir .
read -rsp "Publisher EVM private key (hex): " CREG_PUBLISHER_EVM_KEY; echo
export CREG_PUBLISHER_EVM_KEY
creg publish ./my-package-1.0.0.tgz \
  --key-file ~/.creg/publisher.key \
  --publisher-address "$CREG_PUBLISHER_ADDRESS" \
  --ipfs-url "$CREG_IPFS_URL" \
  --node-url "$CREG_NODE_URL" \
  --max-tip-age-secs 86400
unset CREG_PUBLISHER_EVM_KEY

# 5) Track it until status is verified.
creg status npm:my-package@1.0.0 \
  --node-url "$CREG_NODE_URL" \
  --max-tip-age-secs 86400 \
  --output json
```

## How `creg publish` verifies early and saves early

`creg publish` is the single publisher command. It runs these stages in order:

1. **Local preflight (before any upload or transaction).** Reads and SHA-256
   hashes the tarball; locates the package identity from `package.json`,
   `pyproject.toml`, or `Cargo.toml`; parses the optional manifest JSON; loads
   publisher-authorization config, Ed25519/hybrid signing keys and optional PGP
   material; and checks `CREG_PUBLISHER_EVM_KEY` / `CREG_PUBLISHER_EVM_SIGNATURE`.
   If the key is present, the CLI derives its EVM address and refuses to continue
   when it differs from `--publisher-address`. A bad tarball, bad manifest, bad
   key, or missing/mismatched EVM proof fails here, so nothing invalid is pinned
   or announced to the network.
2. **Save to IPFS early.** Adds the tarball with `pin=true`, requests an
   explicit `pin/add`, and calls `routing/provide` so validators can fetch the
   CID during admission. The CID is printed before signing. If the provider
   announce fails, the CLI keeps going but prints the exact manual
   `routing/provide` command; a failed add aborts before submission.
3. **Sign publisher authorization.** For v4, the Ed25519 signature covers the
   package identity, content hash, manifest hash, final IPFS CID, chain ID,
   genesis hash, staking contract, publisher address, nonce, expiry, key set and
   threshold. A separate EVM proof-of-possession signs the same payload. The EVM
   private key is read only from `CREG_PUBLISHER_EVM_KEY` (or an external
   signature from `CREG_PUBLISHER_EVM_SIGNATURE`); it is never placed in the
   request JSON or command arguments.
4. **Submit, then let admission enforce the rules.** Sends the signed request +
   tarball to the node over gRPC, falling back to REST. Before accepting into the
   pending pool, the node independently verifies the v4 authorization, EVM
   proof, chain/genesis/staking binding, and that the EVM address has active
   publisher stake on the configured staking contract. Only then do validators
   fetch the CID, check the content hash, collect evidence, and move status from
   `pending` to `verified`.

Use `creg publish <tarball> --offline <request.json>` followed by
`creg submit-signed <request.json>` to split signing from submission while
keeping the same preflight checks.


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

`creg stake --key-file` reads a plain 32-byte hex secp256k1 private key from a
`0600` file (for example `~/.creg/publisher-eoa.key`). Export that file only for
the stake step (or use `--print-commands` and sign with `cast --account
publisher-eoa` as shown below); never point it at the Ed25519 publisher key —
the CLI rejects that with an explicit warning.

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

Confirm the receipts (`status 1`) before publishing. Both steps matter:

- `approve(staking, amount)` is an **ERC-20 allowance** only. It lets the staking
  contract pull tCREG from your EOA; it does not create a stake by itself.
- `stakeAsPublisher(amount)` pulls the approved tCREG into the staking contract
  and records your EVM address as an active publisher. This is the balance
  admission reads when you publish.

`creg stake 1 --role publisher ...` runs `approve` first, waits for its receipt,
then runs `stakeAsPublisher` and checks that receipt too. If either reverts
(for example, no tCREG balance, stale allowance, wrong token address, or wrong
staking address), the command stops and prints the failed step, so you never
reach a half-staked state silently. A publisher with no on-chain stake (or whose
EVM proof recovers to a different address) is rejected with HTTP 403 at
admission. The `--staking-addr` passed here must match `CREG_STAKING_ADDR` used
by `creg publish`, because the v4 proof is bound to that contract address.

(The shortcut `creg testnet stake-publisher` is not recommended for R9.1: during
the 2026-12-22 pilot it returned an opaque `publisher stake failed` error before
broadcasting; use `creg stake` or `cast` as shown above.)

## 3. Serve the tarball from your own Kubo

Run Kubo locally, with the API bound to loopback:

```bash
docker run -d --name creg-publisher-ipfs --restart unless-stopped \
  -p 127.0.0.1:5001:5001 -p 127.0.0.1:8080:8080 \
  ipfs/kubo:latest

# Wait until the daemon has DHT peers.
curl -s -X POST http://127.0.0.1:5001/api/v0/swarm/peers | jq '.Peers | length'

# Tell the CLI where your local Kubo API is (never the shared read gateway).
export CREG_IPFS_URL=http://127.0.0.1:5001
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

`creg publish` is the only publish command you need. Before touching IPFS it
validates the tarball, package identity, optional manifest JSON, publisher
signing keys, authorization config, and EVM proof-of-possession (including
deriving the EVM address from `CREG_PUBLISHER_EVM_KEY` and comparing it to
`--publisher-address`). It then pins and announces the CID on IPFS, signs the v4
authorization with the Ed25519 key and the EVM proof-of-possession, and submits
to the node. The node repeats the security checks at admission and rejects the
request with 403 if the EVM address has no active publisher stake.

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
  --max-tip-age-secs 86400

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
| `Publisher has no on-chain stake` or 403 on publish | Stake 1 tCREG at the R9.1 staking contract from the same EVM address you pass as `--publisher-address` / `CREG_PUBLISHER_ADDRESS`. Confirm both `approve` and `stakeAsPublisher` receipts succeeded. |
| `Publisher authorization v4 requires an EVM proof-of-possession` | Set `CREG_PUBLISHER_EVM_KEY` (or `CREG_PUBLISHER_EVM_SIGNATURE`) before running `creg publish`; the local preflight stops before uploading otherwise. |
| `CREG_PUBLISHER_EVM_KEY derives EVM address ... but the publisher address is ...` | The EVM key does not belong to `--publisher-address`. Use the key of the EOA whose tCREG is staked, or pass that EOA as `--publisher-address`. |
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
