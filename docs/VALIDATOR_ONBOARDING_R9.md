# Validator Operator Onboarding — R9.1 Public Testnet

> **Status:** R9.1 is a live, five-validator testnet
> (`creg-r9-testnet-2026-12-21`). All five validators are currently operated by
> the founding operator; there is **no independent third-party validator yet**.
> The fifth validator (`r9-val-5`) was added to the genesis four-validator set
> through a live quorum-certified set transition, proving the admission mechanism
> described below. Joining R9.1 is currently a **coordinated, prior-set-approved
> process**, not a permissionless `curl | bash` admission.

This guide is for an independent operator who wants to run a validator on R9.1.
Read it together with the two canonical references:

- [`operations/VALIDATOR_SET_TRANSITION_RUNBOOK.md`](./operations/VALIDATOR_SET_TRANSITION_RUNBOOK.md) — exact mechanism and commands for adding or rotating a validator with a quorum-certified `AuthenticatedValidatorSetSnapshot` **without re-signing `chain-spec.json`**.
- [`VALIDATOR_ONBOARDING_CHECKLIST.md`](./VALIDATOR_ONBOARDING_CHECKLIST.md) — legacy detailed host/key checklist (written for R7/certified-committee mode; use its host-hygiene and key-handling sections, and apply the R9.1 overrides in this document).

## Live network facts

| Item | R9.1 value |
| --- | --- |
| Chain ID | `creg-r9-testnet-2026-12-21` |
| Genesis hash | `0xc17ee2114b73bfa74f66a92383cd9227df6e1b68b9c377a9f7a2b9bae14925ad` |
| Signed chain spec | `https://spec.testnet.cregnet.dev/r9/chain-spec.json` |
| Public API / explorer | `https://api.testnet.cregnet.dev` / `https://explorer.testnet.cregnet.dev` |
| Node image (pinned digest) | `ghcr.io/samuel-1-avson/creg-node@sha256:18b3f59b9c852cbc56bbf38cc24877a541e7f1a0036ee63d10b29fc9b54f5d6d` (R9.1 build, tag `r9.1-8ff7851`) |
| Kubo image (pinned digest) | `ipfs/kubo:v0.43.2@sha256:31b965f24ee47e3cb3832a5e3973f5102dd643932a9621a8c2fd7dbe5a0a799b` |
| Current validator set | 5 validators (4 in the signed genesis spec + `r9-val-5` admitted by certified transition) |
| Signature scheme | Hybrid **Ed25519 + ML-DSA-44**; the signed spec sets `hybrid_signature_activation_height = 1`, so hybrid signatures are mandatory at every height |
| Spec trust anchor | Pinned in the node build; the genesis hash must match the value above. Do not edit or re-sign the published chain spec. |

R9.1 does **not** admit a new validator by simply running a node with
`CREG_IS_VALIDATOR=true`. The active validator set changes only when a
`ValidatorSetTransition` carrying an `AuthenticatedValidatorSetSnapshot` signed
by a quorum of the **prior** set is committed at its boundary height. The
chain spec remains the immutable genesis trust anchor.

## Current admission policy (confirm with operators before spending)

The transition runbook is the authority for the mechanics. The current cohort
is still operator-coordinated, so agree the following with the existing
operators **before** you buy infrastructure or stake:

1. **Fresh identity required.** Generate new Ed25519 and ML-DSA-44 keys and a
   new EVM identity. Never reuse R7 keys, never reuse a faucet/publisher key,
   and never start the same validator key on two hosts.
2. **Identity fields to provide.** `node_id`, Ed25519 public key, ML-DSA-44
   public key, `pq_binding_signature`, a fresh `eth_address` for the roster,
   roster `stake` (the `val-5` pilot used `100`), and your public P2P endpoint.
3. **L1-economic admission vs. roster admission.** The legacy checklist
   describes staking 100 tCREG on the Sepolia staking contract and registering
   that stake on L1. The live `val-5` admission used a **fresh identity with
   roster stake 100** and was activated by the certified transition itself.
   Ask the operators whether your cohort must also complete L1 staking as an
   economic requirement; do not assume an L1 stake transaction alone activates
   you on R9.1.
4. **Quorum approval.** The prior validator set must hold quorum on the new
   roster (2/3+ of the prior set, as enforced by consensus). You cannot
   self-activate.

For the current five-validator set, quorum is 4-of-5 (initially 3-of-4 for the
genesis four). The transition uses `effective_from_height = tip_height + 1`
with `previous_block_hash = tip_hash`. There is no delayed finalised-head
margin: the CLI verifies the certified transition history from the signed
chain spec, and the node accepts a certificate only for the exact next block.
If the tip advances before submission, rebuild at the new tip and re-collect
the prior-set witnesses; never edit the snapshot by hand or re-sign the spec.

## Start with the read-only preflight

Run `creg validator preflight` (add `--output json` for automation). If the
command is missing, update the CLI; older builds use `creg validator onboard`
for R7 wallet enrollment. In `creg console`, press `:` and choose **Check R9.1
validator onboarding**. In **Validator Console → Zones & Runtime**, select
**Run R9.1 candidate preflight**. The Windows console is not a local validator installer.

Preflight verifies the pinned R9.1 spec's Ed25519 signature and checks that
the HTTPS public API reports the expected network and block-0 hash. The API
stats are not signed chain evidence or a finality proof. Preflight also checks
whether the current workstation is a Linux x86_64 host and can query a Linux
Docker engine. Success means the spec signature and API consistency checks
passed, not that the workstation can run a validator or that your membership
was approved. It does not create keys, open a wallet, or start containers.
Confirm prerequisites and approval with the operators before proceeding below.
R7 wallet enrollment is legacy only and requires explicit opt-in and selection
of an R7 endpoint.

### Optional checks on the signing host

The default `creg validator preflight` checks the signed R9.1 spec, public API
and basic workstation information. To assess a configured candidate host,
run the following as the dedicated UID 10002 user on Linux x86_64.

```sh
creg validator preflight --host-checks --profile operator-one
creg validator preflight --host-checks --profile operator-one --json
```

The detailed checks read the selected profile's `runtime.json` and `node.env`.
They do not decrypt the profile, open the wallet or load signing keys. Use
`--profiles-dir` to select a nondefault root. The RPC, Kubo and P2P probes
run from the host, so the configured endpoints must be reachable from there.
Run the checks on the intended signing host. Results from a Windows console
separate from that host are `unknown`.

| Check | What passes |
| --- | --- |
| Disk | The intended `data/` mount is private, owned by UID 10002, writable and on ext4, XFS, Btrfs, ZFS or F2FS. A temporary write is synced and removed. At least 10 GiB must be available. Capacity below 50 GB is an advisory. Confirm the disk survives the host's lifecycle. |
| Clock | `chronyc tracking` reports an external synchronized source with at most one second of system offset. Chrony's local reference mode fails. |
| Sepolia | The primary RPC reports Sepolia, serves the signed validator epoch block, and provides the signed staking contract's bytecode and bounded log queries near the epoch and the latest safe height. The queries sample history and cannot prove every event is present. |
| IPFS | Kubo returns the bounded fixture below and the bytes match the pinned SHA-256 digest. |
| P2P | At least one configured TCP seed completes the authenticated libp2p handshake. A `/p2p/<peer-id>` suffix must match the peer. Use the verified peer IDs where available. This does not establish mesh or quorum readiness. |
| Sandbox | The pinned image already on the local Docker engine passes `creg-node --sandbox-self-test`. The probe uses the launcher security restrictions in a disposable container with networking disabled. It mounts neither candidate data nor credentials, pulls no image and removes the disposable container by its ID. Build the pinned image with this command before running the check. |

Make this inert fixture available to the configured Kubo. An operator can add
it once on the private IPFS deployment and check that the resulting CID
matches the pinned value. Preflight only fetches it.

```sh
printf 'creg-r91-host-check-v1\n' | ipfs add --cid-version=1 --raw-leaves --pin=true -Q
```

Expected CID `bafkreifs2exwbpl3gukaisczp63wdwt3aixrltuf4awioojzlqljiyfbom`.

Exit 0 means the signed network and all six host checks passed. Exit 1 means
at least one requirement failed or could not be established. Invocation and
configuration errors exit 2. Output contains fixed messages and check
statuses. RPC responses, configured endpoints and subprocess output stay
out of the report. Host readiness does not establish voting eligibility or
readiness for a quorum increase.

## Host and key prerequisites

| Requirement | Guidance |
| --- | --- |
| OS / runtime | Linux x86_64; Docker Engine; persistent data directory. Pin the node and Kubo images by digest, as listed above, never by a mutable tag such as `latest`. |
| CPU / RAM / disk | The live GCP fleet uses `e2-standard-2` instances (2 vCPU, 8 GB RAM). The legacy checklist recommends 4 vCPU / 8 GB for headroom. Use a 50 GB+ SSD and leave space for snapshots and scanner databases. |
| Network | Stable public IP; inbound **TCP 9001** for libp2p (the R9.1 P2P listen is `/ip4/0.0.0.0/tcp/9001`). Keep node RPC/gRPC/operator ports private: bind `CREG_LISTEN` to loopback or private interface, use a firewall, and never expose the operator API or port **8081** to the public internet. The public edge TLS proxy is operator-managed. |
| Time sync | NTP/chrony active and healthy; consensus deadlines and certificate timestamps depend on it. |
| Sandbox | Real nsjail/gVisor scanner isolation must pass the node's sandbox self-check. **Never** set `CREG_DEV_SANDBOX=true` in production, and do not fake scanner outputs. The node executes untrusted package code during verification. Newer node images refuse to sign without a working sandbox, whether or not `CREG_PUBLIC_VALIDATOR` is set. Docker on stock Ubuntu 24.04 needs extra options for nsjail: see the [test results](testnet-heal-evidence/2026-12-30-single-container-nsjail/README.md). |
| Kubo | Run `ipfs/kubo` on the validator host with gateway/API bound to loopback (`127.0.0.1:8080`, `127.0.0.1:5001`). Validators use it to fetch publisher CIDs. Do not expose the Kubo API publicly. |
| Filesystem ownership | The node runs as **uid/gid 10002**. Own the data directory and mounted key files with `10002:10002`; key files mode `0600`, read-only mount. Seed files and mnemonic backups must never be world-readable or committed to git. |

> **Hard-won failure modes from the live rollout**
> - Build from the current canonical **tip**, not the finalized head. The
>   certificate is for `tip_height + 1`, anchored to `tip_hash`. Re-check both
>   before signing and submission; if the tip changed, rebuild and collect a
>   new set of signatures.
> - With more validators than the libp2p default per-subnet cap, meshes
>   partition and the chain stalls. Set `CREG_P2P_MAX_PEERS_PER_SUBNET` (and
>   the sub-cap env `CREG_SUB_CAP_V4`) above the fleet size (for example 8).
> - Missing a single seed file makes the pod exit at boot with
>   `validator_signing_key missing`; check both Ed25519 and ML-DSA seeds are
>   mounted before activation.
> - Restarting nodes one at a time is safe; never wipe or redeploy multiple
>   validators together.
> - Do not rely on `CREG_STAKING_ADDR` defaults in CLI 0.1.0 (they are R7
>   addresses). Pass the R9.1 contract addresses explicitly.

## Phase 1 — Generate the hybrid validator identity

### Offline candidate profile

If your build includes `creg validator candidate`, you can prepare and
verify an applicant identity offline. Agree on a unique node ID first.
Use local copies of the R9.1 spec and detached signature. The CLI checks
them against its R9.1 pins before opening any credentials.

Use a fresh, separate EVM wallet file containing the 32-byte secp256k1
secret as hex. The CLI checks its address locally and retains only the
file reference and public address. It cannot establish prior use or
funding. Keep the wallet and passphrase in separate, owner-only files
outside any checkout. On Unix use mode `0600` for files and `0700` for
profile directories. On Windows restrict access to your account, SYSTEM
and local administrators. Omit `--passphrase-file` to use a hidden prompt.

```bash
creg validator candidate init --profile operator-one \
  --node-id "$AGREED_NODE_ID" --evm-key-file "$WALLET_FILE" \
  --spec chain-spec.json --signature chain-spec.json.sig \
  --passphrase-file "$PASSPHRASE_FILE"
creg validator candidate verify --profile operator-one --passphrase-file "$PASSPHRASE_FILE"
creg validator candidate show --profile operator-one --passphrase-file "$PASSPHRASE_FILE" --json
creg validator candidate export --profile operator-one --passphrase-file "$PASSPHRASE_FILE" \
  --out candidate.json
```

The default directory is `~/.creg/validators/operator-one/`. Use the same
`--profiles-dir` on every command if you choose a different parent.
Back up `profile.enc`, `identity.enc` and the external wallet securely.
Keep the passphrase separately. Preserve the profile name, wallet path
and the associated `data/` directory on restore. Initialization refuses
an existing profile. If verification fails, check the original files
and credentials before proceeding. Never generate replacement keys for
an existing application.

Each command supports `--json`. A successful check confirms local identity
continuity only. It makes no claim about admission or voting. Only
`export` writes public keys and the binding proof. It refuses to replace
an existing file. Include the agreed `--stake` and an explicit
`--public-p2p-endpoint` (public IP and port) if needed. Verify those
values and the wallet address separately with the operators. The hybrid
proof binds the signing keys, node ID and chain ID. The enrollment file
is input for operator review, not a complete `--add-validator` roster entry.

### Run the encrypted profile on one Linux host

Use this path instead of generating the two seed files below. Never run
two copies of a signing identity. Local locks cannot detect a second host.
Coordinate with incumbents before starting or stopping a member. This flow
does not stake, submit a registration or bypass node admission checks.

Use a dedicated Linux x86_64 account with UID 10002, a trusted local Docker
engine at the standard Unix socket, and a private profile outside Git.
Docker access is privileged. Require tmpfs at `/dev/shm` and protect swap,
crash dumps and backups. Have the operator validate and pre-load the
matching Phase C `node-runtime` image by digest. Start never pulls it.
Keep the external wallet and passphrase files outside all mounts.

In the profile directory, prepare these local inputs from the matching
operator release. Never paste their contents into issue reports.

- Create owner-only `runtime.json` (mode 0600). Replace the placeholders
  with the trusted image repository and its 64 lowercase hex digest.
  The port publishes TCP to the host and must be available.

  ```json
  {"image":"<repository>@sha256:<digest>","p2p_port":9001}
  ```

- Create owner-only `node.env` (0600), one literal `NAME=value` per line.
  Supply `CREG_ETH_RPC`, `CREG_PEERS`, `CREG_P2P_SEEDS`, `CREG_IPFS_URL`,
  `CREG_OPERATOR_API_KEY` and `CREG_SCANNER_PROFILE_DIGEST`. Use endpoints
  reachable from the Docker bridge. Container loopback does not reach a
  host Kubo service. Keep Kubo private. Optional settings are
  `CREG_ETH_RPC_FALLBACKS`, `CREG_P2P_MAX_PEERS_PER_SUBNET`,
  `CREG_OSV_SNAPSHOT_EPOCH`, `CREG_OSV_CONSENSUS` and `CREG_OSV_BLOCK_CRITICAL`.
  Match the fleet settings in Phase 2. The engine retains these environment
  values in container metadata, including on exited containers. Restrict
  access. Never supply wallet, passphrase or signing material here.
- Place only the reviewed scanner bundle in `scanner/`, including
  `rules/supply_chain.yar`, `known_malicious_hashes.json` and
  `osv_snapshot.json`. Verify the bundle and image with the operators.
  File presence alone cannot establish provenance or detect configuration
  drift. Preserve the profile's existing `data/` directory for chain state.

Run the following on the signing host with the verified CLI. Omit the
passphrase option for an interactive prompt. Do not set legacy signer,
role, chain, Docker host or Docker context overrides.

```bash
creg validator candidate inspect --profile operator-one --passphrase-file "$PASSPHRASE_FILE" --json
creg validator candidate start --profile operator-one --passphrase-file "$PASSPHRASE_FILE" --json
```

Start requests observer mode with admission auto-activation enabled. A
previously admitted member can resume voting. Wait for sync and check
membership and finalized votes separately before treating it as ready.
HTTP is published on a dynamic host loopback port. The CLI verifies
local health, node ID and reported network pins. Use the recorded full ID
with `docker port "$CONTAINER_ID" 8081/tcp` to find the endpoint.
Continue with the sync checks in Phase 2. Skip manual container creation.

The Bash and PowerShell launchers delegate explicit profile operations
to the installed `creg` on PATH. Verify the binary first. For example,
use `start-external-validator.sh --profile operator-one --action inspect`
or `.\start-external-validator.ps1 -Profile operator-one -Action inspect`.
The default profile action is start. Without a profile the original R7
workflow remains separate. Windows supports verification and public export.
It cannot start or stop the Linux runtime or transfer a signer.

#### Controlled restart and recovery

1. Inspect again. Record the public fingerprints, full container ID and
   finalized height. Coordinate downtime and confirm no other signer is
   active. Set `CONTAINER_ID` to that exact ID.
2. Run `creg validator candidate stop --profile operator-one --expected-container "$CONTAINER_ID"`.
   Verify that a new inspection reports stopped. Retain `container.id`, the
   exited container and persistent data. Stopping does not remove membership
   or unbond stake.
3. Run the same start command after an explicit unlock, also after a cold
   reboot. Expect a new ID with unchanged fingerprints, node, network and
   wallet. Confirm sync catches up from the saved data. Never use Docker
   restart, delete a receipt to force a retry or generate replacement keys.
4. A failed startup requests shutdown of the newly created ID only. If
   shutdown is unconfirmed, inspection fails, or a receipt or container is
   missing, stop the procedure. Reconcile local engine inventory and profile
   backups with the operator before retrying. Never start a second copy.

The CLI stages the two seeds in private files on tmpfs. It unlinks the
host paths after Docker establishes the read-only file mounts. The running
node and privileged host users can still access the mounted material.
Forced interruption can leave private staging directories under
`/dev/shm/creg-candidate-*`. Treat them as sensitive. Have the host
operator secure them and reconcile running containers before recovery.
Automatic restart is disabled. Rehearse with a disposable identity and
isolated engine before using an operational signer.

### Existing two-seed runtime procedure

Use the `validator_pq_keytool` helper (source:
`chain-registry/crates/cli/examples/validator_pq_keytool.rs`; build it from the
matching R9.1 source or obtain it from the operator release bundle). It
generates the two seed files used by the node's hybrid signer:

```bash
# Paths are examples; keep them in a root-only/uid-10002 directory on the host.
validator_pq_keytool keygen \
  --ed-out ~/.creg/validator-ed25519.key \
  --pq-out ~/.creg/validator-mldsa44.key

# Agree on a unique node ID with the operators. Use it here and in CREG_NODE_ID.
validator_pq_keytool bind \
  --ed ~/.creg/validator-ed25519.key \
  --pq ~/.creg/validator-mldsa44.key \
  --node-id <agreed-node-id> \
  --chain-id creg-r9-testnet-2026-12-21
```

The `bind` command must report `"binding_self_check": "ok"` and emit the
`pq_binding_signature` that goes into the validator identity. Pass both seed
files from the same `keygen` run; a pair that doesn't match the roster fails with
`hybrid key mismatch` (or `validator_signing_key missing` if a file is absent).

Then:

```bash
chmod 600 ~/.creg/validator-ed25519.key ~/.creg/validator-mldsa44.key
sudo chown 10002:10002 ~/.creg/validator-ed25519.key ~/.creg/validator-mldsa44.key
```

Create the fresh EVM `eth_address` for the roster (a new key, never R7 and
never your publisher EOA). Back up both seed files and the EVM key offline;
losing the Ed25519 or ML-DSA seed permanently loses the validator identity.

## Phase 2 — Start a synced candidate (not yet a validator)

Get the current operator-provided P2P seed/peer list out of band. R9.1's signed
chain spec's `bootnodes` array is empty on R9.1, so peers come from the operator roster.

Run the pinned R9.1 image with persistent `/data` storage, the two seed files
mounted read-only, and a local Kubo. The observed R9.1 container environment
uses these variable names (never put secret values in git or image builds):

```dotenv
CREG_TESTNET=true
CREG_NODE_ID=<same-agreed-node-id-used-in-bind>
CREG_IS_VALIDATOR=false                     # start as a non-voting candidate
CREG_ADMISSION_AUTO_ACTIVATE=true           # allow promotion only after certified membership covers this identity
CREG_CHAIN_SPEC_URL=https://spec.testnet.cregnet.dev/r9/chain-spec.json
CREG_DATA_DIR=/data
CREG_LISTEN=127.0.0.1:8081                  # private only; do not expose 8081 publicly
CREG_GRPC_ADDR=127.0.0.1:50051              # private only
CREG_P2P_LISTEN=/ip4/0.0.0.0/tcp/9001
CREG_P2P_SEEDS=<operator-provided bootstrap peers>
CREG_PEERS=<operator-provided HTTP peer endpoints>
CREG_P2P_MAX_PEERS_PER_SUBNET=8             # above the fleet size; avoids mesh partitioning
CREG_ETH_RPC=<Sepolia JSON-RPC URL>
CREG_ETH_RPC_FALLBACKS=<comma-separated Sepolia fallback URLs>
CREG_IPFS_URL=http://127.0.0.1:5001         # local Kubo, loopback
CREG_VALIDATOR_KEY_FILE=/run/creg/validator-ed25519.key
CREG_VALIDATOR_PQ_KEY_FILE=/run/creg/validator-mldsa44.key
CREG_SCANNER_PROFILE_DIGEST=<operator-provided fleet profile digest>
CREG_THREAT_DB_PATH=/usr/local/share/creg/threat-db.json
CREG_OSV_SNAPSHOT_PATH=/var/lib/creg/osv-snapshot.json
CREG_OSV_SNAPSHOT_EPOCH=<operator-provided epoch>
CREG_OSV_LIVE_FALLBACK=false
CREG_OSV_CONSENSUS=true
CREG_OSV_BLOCK_CRITICAL=true
CREG_EXPOSE_PUBLIC_METRICS_DOCS=false
```

Also set the operator API key variable (`CREG_OPERATOR_API_KEY`) to a
high-entropy secret generated for this host; do not reuse the fleet's key.
Confirm the exact env contract against the R9.1 release compose/notes; the
values above are the observed names, with placeholders for everything that must
come from the current operators.

Start the node in candidate mode and let it **sync and finalise** before asking
for admission:

- Query your private RPC (`http://127.0.0.1:8081/v1/status` or the status
  command supported by the image) until the node reports a recent verified tip
  and finalised head matching the public network.
- Check logs for a healthy peer mesh, hybrid signature verification, and no
  sandbox/scanner-degraded warnings. Public metrics docs are disabled in the
  fleet.
- Search the startup log for `This candidate cannot vote until this is fixed`
  and fix every line. Once admitted, a candidate that fails a check counts
  toward the quorum but cannot vote.
- Do not expose the candidate's RPC or gRPC endpoints to the internet.
- Do not run the validator seed on any other host, even for testing. A second
  signer with the same key violates the operator safety rules.

## Phase 3 — Submit the certified roster transition

Once the candidate is synced, give the operators the exact tuple from Phase 1:

- `node_id`, Ed25519 public key, ML-DSA-44 public key, `pq_binding_signature`;
- fresh `eth_address`;
- roster `stake` (the live example used `100`);
- P2P listen address and reachable public endpoint.

The operators then execute the **prior-set** signing and submission described
in [`operations/VALIDATOR_SET_TRANSITION_RUNBOOK.md`](./operations/VALIDATOR_SET_TRANSITION_RUNBOOK.md)
using the first-class CLI:

1. Read the common network tip (`GET /v1/chain/stats`) and build the unsigned
   snapshot at **`effective_from_height = tip_height + 1`**, anchored to
   `previous_block_hash = tip_hash`; there is no delayed `finalized + 20`
   boundary. The CLI replays the signed chain spec plus the certified
   transition history, so `chain-spec.json` is never edited or re-signed:

   ```bash
   creg validator transition build \
     --spec chain-spec.json \
     --node-url https://api.testnet.cregnet.dev \
     --add-validator your-roster-entry.json \
     --effective-height <tip_height + 1> \
     --previous-block-hash <tip_hash> \
     --out transition-unsigned.json
   ```

   Use `--replace-validator <old_id>` with `--add-validator` to rotate a
   member, or `--remove-validator <id>` to remove one. The CLI verifies every
   prior transition and enforces canonical hashes and hybrid ML-DSA-44 keys
   at or above activation height.
2. Each chosen prior-set witness host signs the same unsigned snapshot locally
   (`creg validator transition sign --snapshot transition-unsigned.json
   --validator-id <id> --ed ... --pq ... --expected-pubkey <roster-ed25519> --out
   witness-<id>.json`). Seed files stay on their own host and are never copied
   between hosts or passed as CLI values.
3. The coordinator collects a prior-set quorum (`floor(2n/3) + 1`; 4 of 5 for
   R9.1), combines the witnesses, verifies the certificate, and submits it to
   an active validator's private RPC:

   ```bash
   creg validator transition combine --snapshot transition-unsigned.json \
     --witness witness-<id1>.json --witness witness-<id2>.json \
     --witness witness-<id3>.json --witness witness-<id4>.json \
     --spec chain-spec.json --node-url https://api.testnet.cregnet.dev \
     --out transition-certified.json
   creg validator transition verify --certificate transition-certified.json \
     --spec chain-spec.json --node-url https://api.testnet.cregnet.dev
   creg validator transition submit --certificate transition-certified.json \
     --validator-url http://127.0.0.1:8081   # SSH tunnel or on the host; never public 8081
   ```

   If any block lands before submission, the node rejects the certificate
   (`409 Conflict`): rebuild at the new `tip + 1` and re-collect witnesses.
   A successful submission returns `202 Accepted`.
4. The new validator activates at `effective_from_height` (the anchored next
   block), not after an extra waiting window. Confirm
   `GET /v1/validator/set-transitions` shows the transition `Committed`, the
   new validator appears in the active set (`GET /v1/validators`), and its
   signer id appears in subsequent blocks' approvals as quorum rotation
   proceeds.

Your candidate with `CREG_ADMISSION_AUTO_ACTIVATE=true` activates at
`effective_from_height`. It does not sign before that height. Watch its logs
for the foreground progress messages (`Activated`, `Signed`, `Finalized`) and
the chain for increasing height with your signer in the quorum.

## Phase 4 — Post-activation verification

Run these checks from your own host before announcing readiness:

| Check | Expected |
| --- | --- |
| Local status | Verified recent block, finalised head advancing on activity; hybrid `ml_dsa` evidence present. |
| Peer mesh | Connected to the operator seeds/peers; no isolated partition; per-subnet cap exceeds fleet size. |
| Validator set | `GET /v1/validators` (or the public API through the edge) lists your node ID, Ed25519/PQ keys, and the expected stake. |
| Transition record | `GET /v1/validator/set-transitions` shows your transition `Committed` at the effective height. |
| Package smoke test | A cooperative publisher package reaches the normal evidence/quorum path with your validator participating. Do not publish a test package to the public network without agreeing it with the operators first. |
| Restart safety | Rolling restart of **your** node (never all validators at once) returns to the same finalised head without double-signing. |
| Monitoring | Alert on height stall, finalised lag, peer count drop, missed signing windows, disk pressure, and sandbox degradation. |

## Key handling and incident rules

- Maintain one active signer per validator identity. If hardware is
  compromised, stop the node, rotate to a new identity through a new certified
  transition, and never reuse the old key.
- Back up `/data` (including `validator-set-history.json`) and the seed files
  separately. A fresh data directory without keys boots an unactivated
  candidate, not the validator.
- Keep `chain-spec.json` untouched and verify its genesis hash matches the
  pinned value. Never regenerate genesis for a live-network operation.
- Follow [`INCIDENT_RESPONSE_RUNBOOK.md`](./INCIDENT_RESPONSE_RUNBOOK.md) for
  chain halts, fork symptoms, split views, or compromised keys, and
  [`SECURITY_OPS_RUNBOOK.md`](./SECURITY_OPS_RUNBOOK.md) for key management and
  network hardening.

## Practical reality check

At the time of writing, R9.1's five validators are one operator's fleet, so an
external validator is a **decentralisation milestone that still needs an
operator handshake**. The mechanism is live and proven (`r9-val-5`), but the
social and economic admission policy (cohort terms, L1 stake requirements,
monitoring expectations, legal/ops contacts) is not yet a permissionless
contract. Start the technical preparation in Phases 1–2 now; do not spend on
infrastructure or L1 stake until the existing operators confirm the current
cohort policy in writing.
