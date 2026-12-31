# Wallet key derivation (CREG CLI)

**SEC-105** — operators must understand how CREG keys relate to Ethereum addresses.

## Two different identities

| Purpose | Key type | Used for |
|---------|----------|----------|
| CREG consensus / publish signatures | **Ed25519** (32-byte secret, 64 hex chars) | `CREG_VALIDATOR_KEY`, `creg publish --key`, PBFT votes |
| On-chain ETH / staking / `cast send` | **secp256k1 EOA** (standard Ethereum wallet) | Paying gas, `stakeAsPublisher`, `joinAsValidator` |

Generate Ed25519 keys with:

```bash
creg keygen publisher
creg keygen validator
creg keygen witness
creg keygen log-signer
```

Witness and log-signer keys are **not** staking keys. Do not send ETH to any derived `0x` address for those roles; the CLI does not print a derived address for them. Secrets must live under `~/.creg/` (or another path **outside** the git worktree). See [WITNESS_KEY_CEREMONY.md](./WITNESS_KEY_CEREMONY.md).

## Derived `0x` address shown by `creg keygen`

After keygen, the CLI may print an **ETH address (derived)**. That value is computed by:

1. Taking your **Ed25519** secret (32 bytes)
2. Interpreting those bytes as a **secp256k1** private key
3. Applying the usual `keccak256(uncompressed_pubkey)[12..]` Ethereum address formula

This is a **convenience hint only**. It is **not**:

- A BIP-39 / BIP-44 path (`m/44'/60'/0'/0/0`)
- The address MetaMask or Ledger show for the same mnemonic
- Safe to use as “the wallet for this validator” without verifying on-chain

**Do not send Sepolia/mainnet ETH to the derived address unless you have verified you control it with a real secp256k1 key.**

## Validator registration on-chain

Validators register a **separate** `evm_address` (your real staking wallet) plus Ed25519 pubkey via the node API. The chain spec bootstrap validator `eth_address` in `chain-spec.sepolia.json` is an example EOA — not auto-derived from your keygen output.

## `creg stake` and Foundry `cast`

`creg stake --key-file` signs and sends the transactions itself; it does not run `cast`. The file must hold a **standard Ethereum private key** (64 hex chars of secp256k1 scalar, often with `0x` prefix).

The command **refuses** an encrypted `creg keygen` file, and any key that is also stored in plain text as `~/.creg/*.key`. An Ed25519 secret and an Ethereum key have the same format, so a `creg keygen` key stored elsewhere cannot be recognised. The balance check still stops it before any transaction, unless its derived `0x` address holds tCREG.

## Recommended operator flow (Sepolia)

1. `creg keygen validator` → save Ed25519 key; set `CREG_VALIDATOR_KEY`.
2. Use a normal wallet (MetaMask, `cast wallet new`, etc.) for Sepolia ETH and staking txs.
3. Register validator identity on the node with your **real** `evm_address` and Ed25519 pubkey.
4. Wait for `validator_set_sync.state = synced` on `/v1/health`.

## Hybrid post-quantum keys (ADR-017)

Generate a hybrid Ed25519 + ML-DSA-44 keypair with:

```bash
creg keygen <role> --scheme hybrid
```

- **Key file v2 (`~/.creg/<role>.hybrid.key`):** written to a separate path from `~/.creg/<role>.key` so existing Ed25519 keys are never overwritten. The v2 JSON payload is `{"version": 2, "scheme": "hybrid-ed25519-mldsa44-v1", "ed25519_seed": "<64 hex>", "mldsa44_seed": "<64 hex>"}` (compact single-line JSON with 64 lowercase hex characters per seed) and uses the same `CREG-ENC-V1` AES-256-GCM encryption and in-repo refusal as Ed25519 keygen.
- **Independent seeds and no derived `0x` address:** `creg keygen --scheme hybrid` draws independent OS-random Ed25519 and ML-DSA-44 seeds and does **not** print a derived `0x` ETH address. ML-DSA-44 seeds are never derived from Ed25519 seeds, BIP-39 mnemonics (`--mnemonic` / `--restore` are rejected for hybrid), or EIP-712 wallet signatures.
- **Staking and current scope:** operators still use a separate secp256k1 wallet for gas and staking transactions; existing readers (`creg publish`, `creg witness`, `creg-node`) remain Ed25519 until ADR-017 increments 4–5.

## Related docs

- [ADR-017-HYBRID-POST-QUANTUM-SIGNATURES.md](./adr/ADR-017-HYBRID-POST-QUANTUM-SIGNATURES.md) — hybrid Ed25519 + ML-DSA-44 design and rollout
- [SECURITY_OPS_RUNBOOK.md](./SECURITY_OPS_RUNBOOK.md) — hot keys and env vars
- [TESTNET_SEPOLIA_RUNBOOK.md](./archive/TESTNET_SEPOLIA_RUNBOOK.md) (archived 2026-09-19) — Sepolia deploy and node boot
- [TESTNET_SEPOLIA_RUNBOOK.md](./archive/TESTNET_SEPOLIA_RUNBOOK.md) (archived 2026-09-19) — Sepolia reuse checklist
