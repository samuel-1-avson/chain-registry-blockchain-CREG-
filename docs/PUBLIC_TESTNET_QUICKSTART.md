# Public Testnet Quickstart

> **Status (2026-12-22):** The public API (`api.testnet.cregnet.dev`) serves the live **R9.1** chain `creg-r9-testnet-2026-12-21` (genesis `0xc17ee2114b73bfa74f66a92383cd9227df6e1b68b9c377a9f7a2b9bae14925ad`, five validators, web faucet and public publishing active). The self-service publisher flow has been verified end to end on R9.1; see [PUBLISHER_ONBOARDING_R9.md](./PUBLISHER_ONBOARDING_R9.md) for the verified commands and pilot evidence, and [VALIDATOR_ONBOARDING_R9.md](./VALIDATOR_ONBOARDING_R9.md) for the current validator-joining process.

One-page guide for **publishers**, **developers**, and **validators** on the Chain Registry R9.1 public testnet (`creg-r9-testnet-2026-12-21`).

**Signed chain spec:** `https://spec.testnet.cregnet.dev/r9/chain-spec.json` — verify the chain ID, genesis hash and contract addresses before transacting.

**Public API:** `https://api.testnet.cregnet.dev` — set `CREG_NODE_URL` to this (or pass `--node-url`).

---

## Before you start

| Requirement | Notes |
|-------------|--------|
| **Node URL** | Set `CREG_NODE_URL=https://api.testnet.cregnet.dev` for the public fleet. Default `http://localhost:8080` is for local dev only. |
| **Sepolia RPC** | For staking: `SEPOLIA_RPC_URL` or `CREG_ETH_RPC` |
| **Staking Tooling** | Required for contract interactions |
| **IPFS** | Run **your own Kubo** daemon (`ipfs/kubo`, API at `http://127.0.0.1:5001`) and set `CREG_IPFS_URL` to it. On the public network validators fetch your CID over the DHT from your Kubo; the shared `https://ipfs.testnet.cregnet.dev` hostname is a **read-only gateway** whose upload API is restricted to the operator fleet (external uploads get 403). See [PUBLISHER_ONBOARDING_R9.md](./PUBLISHER_ONBOARDING_R9.md). |
| **Two key types** | **Ed25519** (`creg keygen`) signs packages; a separate **secp256k1 EOA** stakes tCREG on Sepolia and signs the publisher-authorization proof (`CREG_PUBLISHER_EVM_KEY`). Never reuse one key for both roles. |
| **CLI runtime** | The R9.1 release CLI is linked against **glibc 2.39** (Ubuntu 24.04+). On older hosts run it in an `ubuntu:24.04` container (mount `/etc/ssl/certs` for HTTPS) or build from source. |
| **Validator UTC clock** | Validator/block-producer hosts must run monitored NTP/chrony. Live PBFT proposals outside the 60-second clock-skew window fail closed. |

**Contract addresses (Sepolia, R9 network — from the signed `r9/chain-spec.json`):**

| Contract | Address |
|----------|---------|
| Staking | `0x5F165997262589B80025A1D210Afcd9CFb404dAE` |
| CREG Token (tCREG) | `0x28d9D64dC8D360Fb9f33D93E7986C5676A8750eb` |
| Governance (2-of-3) | `0x2D7cd8Ff9c8641aae6abaab3fd716c86156c0bcf` |
| Registry | `0x12df892e332dcf6F472B21C1C04c717274a2B19e` |

The addresses of the retired `creg-testnet-1` network (`0x3060…7331`, `0x167A…99E2`, `0x0fC1…5D4E`, `0xD0F4…AF3B`) no longer apply.

Minimum stakes (from chain spec): **1 tCREG** publisher, **100 tCREG** validator.

---

## Publisher — publish a package

### 1. Install the CLI

No signed release for R9.1 exists yet, so build `creg` from source (needs Rust):

```bash
git clone https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-.git
cd chain-registry-blockchain-CREG-/chain-registry
./scripts/install-creg.sh --build        # Windows: .\scripts\install-creg.ps1 -BuildFromSource
```

Once a signed release exists, the same script installs it with
`--version <release-tag>`. It verifies the release signature first, which needs
[`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or newer.

### 2. Generate an Ed25519 publish key

```bash
creg keygen publisher --key-path ~/.creg/publisher.key
```

### 3. Fund and stake (Sepolia tCREG)

Use a **separate Ethereum wallet** (not the Ed25519 key file):

```bash
export SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com   # or your own Sepolia RPC
export CREG_STAKING_ADDR=0x5F165997262589B80025A1D210Afcd9CFb404dAE
export CREG_TOKEN_ADDR=0x28d9D64dC8D360Fb9f33D93E7986C5676A8750eb

# Stake the minimum 1 tCREG (approve + stakeAsPublisher). The amount is positional.
creg stake 1 --role publisher \
  --key-file ~/.creg/publisher-eoa.key \
  --rpc-url "$SEPOLIA_RPC_URL" \
  --staking-addr "$CREG_STAKING_ADDR" \
  --token-addr "$CREG_TOKEN_ADDR"
```

Acquire tCREG from the proof-of-work faucet at `https://faucet.testnet.cregnet.dev` (`creg testnet drip <address> --faucet-url https://faucet.testnet.cregnet.dev --node-url https://api.testnet.cregnet.dev`). Pass the R9.1 staking/token addresses explicitly: CLI 0.1.0 defaults still point at the retired R7 contracts. `creg stake` now runs a read-only preflight (RPC chain and contract code, token balance, allowance, current stake and contract minimum) before sending anything: an underfunded EOA fails before `approve`, and an existing allowance that already covers the stake skips `approve`; it prints the EOA, chain, balance, allowance and stake so you can confirm each value. The `creg testnet stake-publisher` shortcut delegates to the same flow (kept as a compatibility alias), but prefer `creg stake` (optionally with `--print-commands`) or the `cast` fallback in [PUBLISHER_ONBOARDING_R9.md](./PUBLISHER_ONBOARDING_R9.md) so every address is explicit.

### 4. Serve from your own Kubo and publish

Run **your own Kubo** daemon with its API on loopback (`127.0.0.1:5001`). The fleet validators fetch your tarball over the IPFS DHT from your daemon; `https://ipfs.testnet.cregnet.dev` is a **read-only gateway**, and its upload endpoint rejects external hosts with 403.

```bash
export CREG_NODE_URL=https://api.testnet.cregnet.dev
export CREG_IPFS_URL=http://127.0.0.1:5001

# Wait until your Kubo has DHT peers (swarm/peers returns a non-empty list).
curl -s -X POST "$CREG_IPFS_URL/api/v0/swarm/peers"

# Tarball with UTF-8 package.json at the root; add, pin, and announce the CID.
tar -czf my-package-1.0.0.tgz -C ./my-package-dir .
CID=$(curl -s -X POST -F "file=@my-package-1.0.0.tgz" \
  "$CREG_IPFS_URL/api/v0/add?pin=true" | tail -1 | jq -r .Hash)
curl -s -X POST "$CREG_IPFS_URL/api/v0/routing/provide?arg=$CID"
# Wait 10-30s, then confirm the public read gateway serves the same bytes.
curl -fsS "https://ipfs.testnet.cregnet.dev/ipfs/$CID" | sha256sum

export CREG_CHAIN_ID=creg-r9-testnet-2026-12-21
export CREG_GENESIS_HASH=0xc17ee2114b73bfa74f66a92383cd9227df6e1b68b9c377a9f7a2b9bae14925ad
export CREG_PUBLISHER_ADDRESS=0xYourPublisherAddress
export CREG_MAX_TIP_AGE_SECS=86400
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

`CREG_PUBLISHER_EVM_KEY` is the EVM key that owns the on-chain stake; the CLI uses it to sign the publisher-authorization v4 proof-of-possession. The full verified walkthrough, pilot evidence and troubleshooting are in [PUBLISHER_ONBOARDING_R9.md](./PUBLISHER_ONBOARDING_R9.md).

### 5. Track status

```bash
creg status npm:my-package@1.0.0 \
  --node-url "$CREG_NODE_URL" \
  --max-tip-age-secs 86400 \
  --output json
```

**Expected:** `pending` while admission is in flight; `verified` only after validator finalization. Querying a different node before finalization can return `UNKNOWN`.

---

## Developer — install and verify

### Install a verified package

```bash
export CREG_NODE_URL=https://api.testnet.cregnet.dev

creg install npm:lodash@4.17.21
# Add --unverified to allow pending/unknown (not recommended for production)
```

### Verify with light-client proof

```bash
creg verify npm:lodash@4.17.21 --node-url "$CREG_NODE_URL"
```

Release binaries verify against the signed R9 chain spec by default (override with `CREG_CHAIN_SPEC_URL` / `CREG_CHAIN_SPEC_PATH` for other networks). The chain only produces blocks on activity, so on an idle network the proven tip can be older than the default 1-hour freshness bound and verification refuses with a "chain tip is stale" error: pass `--max-tip-age-secs <SECS>` (or set `CREG_MAX_TIP_AGE_SECS`) to explicitly accept an older tip.

### Optional: package-manager shims

```bash
creg setup-shims
# Named-package installs (`npm install lodash`, `pip install requests`, …) use
# the same fail-closed gate as `creg install`. Unverified/unknown/revoked
# packages and an unreachable node are refused. Break-glass:
#   --unverified   or   CREG_ALLOW_UNVERIFIED=true
# `pip install -r requirements.txt` is also refused unless that break-glass is set.
# Bare `npm install` / `npm ci` gates **direct** package.json dependencies
# (exact versions from package-lock.json when present). Transitive lockfile
# entries are not scanned. Prefer `creg install` for verified IPFS-backed artifacts.
```

### Browse the registry

You can browse registry statistics and verified package lists via the public registry dashboard:

https://explorer.testnet.cregnet.dev

---

## Validator — join the network

> **R9.1 reality (2026-12-22):** the live chain has **five validators**, all
> currently operated by the founding operator. The fifth (`r9-val-5`) joined the
> genesis four-validator set through a **quorum-certified validator-set
> transition** carrying an `AuthenticatedValidatorSetSnapshot`. There is no
> permissionless self-activation on R9.1: running a node with
> `CREG_IS_VALIDATOR=true` or staking on Sepolia alone does not add you to the
> active set. See [VALIDATOR_ONBOARDING_R9.md](./VALIDATOR_ONBOARDING_R9.md)
> and [operations/VALIDATOR_SET_TRANSITION_RUNBOOK.md](./operations/VALIDATOR_SET_TRANSITION_RUNBOOK.md).

Start with `creg validator preflight`. It verifies the signed R9.1 profile and
compares the public API's self-reported network stats to the expected values.
It also checks your workstation without creating keys, opening a wallet, or
requesting admission. Then follow these steps on a validator host:

1. **Prepare a fresh hybrid identity** — generate new Ed25519 **and** ML-DSA-44
   seed files with `validator_pq_keytool` (hybrid signatures are mandatory from
   height 1). [Bind both seed files to your agreed node ID](./VALIDATOR_ONBOARDING_R9.md#phase-1--generate-the-hybrid-validator-identity),
   use that same ID for `CREG_NODE_ID`, and derive a fresh EVM `eth_address`.
   Never reuse R7 keys or a publisher key.
2. **Sync a candidate** with the R9.1 image pinned by digest
   (`ghcr.io/samuel-1-avson/creg-node@sha256:18b3f59b9c852cbc56bbf38cc24877a541e7f1a0036ee63d10b29fc9b54f5d6d`),
   real nsjail/gVisor sandbox, loopback-local Kubo, operator-provided P2P
   seeds, and `CREG_P2P_MAX_PEERS_PER_SUBNET` above the fleet size.
3. **Agree cohort terms with the existing operators.** Fee/stake policy,
   monitoring contacts and whether an L1 tCREG stake is required for your cohort
   are coordinated out of band. The live `val-5` admission used a fresh identity
   with roster stake 100 and activated through the certified transition.
4. **Quorum-certified activation.** Provide your identity tuple to the
   operators; a quorum of the **prior** set signs a `ValidatorSetTransition`
   for `effective_from_height = tip_height + 1` and `previous_block_hash =
   tip_hash` using `creg validator transition build/sign/combine/submit` (see
   the transition runbook). Do not edit or re-sign `chain-spec.json`.
5. **Verify and operate.** Confirm `GET /v1/validator/set-transitions` shows
   `Committed`, `GET /v1/validators` includes your node, and your candidate
   auto-activates at `effective_from_height`. Monitor height/finalisation,
   missed signing windows, peers, disk and sandbox health.

At public-testnet scale CREG uses a **hybrid mandatory + voluntary analysis committee** model (see `CREG_SYSTEM_WORKFLOW.md` §9.11 for details):

- A small mandatory core (target 100 for large sets) is selected at admission time (VRF-seeded + stake-weighted + per-`eth_address` cap).
- Only mandatory members are required to run the full (expensive) pipeline.
- Any validator can voluntarily run the pipeline; their votes are recorded and improve liveness/reputation.
- Committee membership for any package is queryable at `/v1/packages/:canonical/committee`.

Real (non-dev) sandbox + pinned scanner profile are required for your votes to count toward public quorum.

---

## Common failures

| Symptom | Fix |
|---------|-----|
| `Publisher has no on-chain stake` | Stake at least 1 tCREG on Sepolia: `creg stake 1 --role publisher --staking-addr 0x5F165997262589B80025A1D210Afcd9CFb404dAE --token-addr 0x28d9D64dC8D360Fb9f33D93E7986C5676A8750eb --rpc-url "$SEPOLIA_RPC_URL" --key-file ~/.creg/publisher-eoa.key` (or the `cast` fallback in [PUBLISHER_ONBOARDING_R9.md](./PUBLISHER_ONBOARDING_R9.md)). |
| `Insufficient stake` / 403 on publish | Same; confirm the same EVM address is both `--publisher-address` and staked at the R9.1 staking contract. |
| `publisher stake failed` from `creg testnet stake-publisher` | Fixed: the shortcut now delegates to `creg stake --role publisher` with the same preflight and clear errors. Prefer explicit `creg stake 1 --role publisher --rpc-url "$SEPOLIA_RPC_URL" --staking-addr "$CREG_STAKING_ADDR" --token-addr "$CREG_TOKEN_ADDR"` (or the `cast` commands). |
| `No contract code at staking address` / `No contract code at token address` | The RPC URL points at the wrong network or the address is wrong; re-check against the signed chain spec before transacting. |
| `Insufficient token balance` from `creg stake` | Fund the EVM EOA with tCREG first; the command stops before sending `approve`. |
| `chain tip is stale` | Pass `--max-tip-age-secs 86400` (or set `CREG_MAX_TIP_AGE_SECS=86400`). |
| `expected value at line 1 column 1` on publish | UTF-8 BOM in `package.json` inside tarball |
| CLI will not start on Ubuntu 22.04 | Release binary requires glibc 2.39; run in an `ubuntu:24.04` container (mount `/etc/ssl/certs`) or build from source |
| `UnknownValidator` / not signing after activation | R9.1 does not use permissionless L1 self-registration. Confirm your identity is in a prior-set-signed `ValidatorSetTransition` that is `Committed` at its boundary; see [VALIDATOR_ONBOARDING_R9.md](./VALIDATOR_ONBOARDING_R9.md). |
| `Consensus timeout` | Align scanner environment profiles across validators |
| Wrong node / UNKNOWN status | Set `CREG_NODE_URL`; pending state is durable on its admitting node but is not a global record until finalization, so querying another node or replacing its data directory can return `UNKNOWN` |
| Publish 502 / admission timeout | Use your own Kubo at `CREG_IPFS_URL=http://127.0.0.1:5001`, confirm it has DHT peers, announce with `routing/provide`, and verify `curl -fsS "https://ipfs.testnet.cregnet.dev/ipfs/<cid>"` returns the tarball. Do **not** point `CREG_IPFS_URL` at the shared edge gateway from an external host: its upload API is restricted to the operator fleet. |

---

## Alpha limitations

### Certified committee rollout

The default public-alpha path retains compatibility behavior until operators publish a verified validator-set checkpoint. New or rebuilt nodes must receive the exact signed certificate through `CREG_WEAK_SUBJECTIVITY_CHECKPOINT`; do not copy a certificate solely from gossip or one HTTP peer. Rebuild an observer canary first, compare `GET /v1/validator/set-transitions` with two independently controlled peers, and verify that missing, conflicting, long-range, and fork-anchored histories are rejected. `CREG_REQUIRE_CERTIFIED_COMMITTEES=true` is a fail-closed rollout control and must be enabled only after the staged operator checkpoint rehearsal and recovery drill documented in `testnet/OPERATOR.md`.

### Authoritative namespace rollout

The current public-alpha endpoint must not be assumed to authorize npm/PyPI
ownership. CR-07 uses a two-stage flow: a proposed controller signs a fresh
chain/genesis/namespace/controller intent, publishes it inside a new upstream
artifact, and supplies official `evidence_url` and `artifact_url` values to
independently operated validators. Validators separately fetch bounded bytes
and require native artifact SHA-512 for npm or SHA-256 for PyPI. Only a matching
`floor(2n/3) + 1` certificate can authorize the final claim or recovery;
consensus verifies that certificate without live registry access.

npm provenance alone does not prove trusted-publisher authentication mode; a
reviewed external policy must require an official npm authentication-mode
signal. Accepted evidence and artifact bytes are archived content-addressably.

The future activation height and accepted verifier/policy/trust-root hashes
must come from a signature-verified chain spec, never an environment-only
override. The repository node API and shipped OpenAPI document implement
`POST /v1/validator/namespace-authority/attest` and
`POST /v1/validator/namespace-authority/certificates`. Operators must still
confirm that the public testnet is running a binary that exposes and protects
them; source implementation is not evidence that the deployed routes or real
verifiers are enabled. They are operator-controlled services requiring
`CREG_OPERATOR_API_KEY` through
`X-Operator-Key` or a bearer token in addition to controller/quorum
signatures; they are not anonymous public publisher endpoints. Attestation is
limited to 2 requests per source IP per minute and verifier concurrency is
capped at 4. Validator-local `verified_at` is not placed in shared proof bytes.
The operator key is server-side only and must never enter a `VITE_*` variable,
browser bundle, public proxy configuration, URL, or request body.
`CREG_OPERATOR_PUBKEY` is public verification material and cannot authenticate
either private authority route.

The validator-local evidence and official-artifact archive has one shared hard
quota. Operators must explicitly size
`CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_BYTES` (default 10 GiB),
`CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_ENTRIES` (default 100,000), and
`CREG_NAMESPACE_AUTHORITY_ARCHIVE_MIN_RETENTION_SECS` (default 365 days) for
each data volume before enabling the private authority routes. A quota
rejection is fail-closed; do not shorten retention or delete evidence merely
to force an authority decision through. Monitor remaining bytes and entries,
exercise pressure-GC and restore procedures, and account for any external
legal-hold or evidence-retention requirements.

Real production policy/trust material, an npm authentication-mode authority
signal, reviewed verifier artifacts, a signed activation spec, multi-operator
rehearsal, and independent security review remain release gates.

Legacy CLI signing and `creg multisig` require the explicit
`CREG_ALLOW_LEGACY_PUBLISHER_PROOF=true` escape hatch and are only for
non-production pre-activation labs. The CLI refuses that path when
`CREG_PRODUCTION=true`; public testnet publishing must use v4 identity
configuration.

- **SEC-401** external security audit not yet complete — treat as public alpha, not production.
- **L1 bridge anchoring** requires operator bridge configuration.
- **Cross-chain** and **shielded publish** remain disabled in chain spec.
- **Governance HTTP API** returns 501 by design.
