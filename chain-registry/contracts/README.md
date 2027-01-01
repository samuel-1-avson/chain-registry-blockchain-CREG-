# Smart contracts

Solidity sources for Chain Registry L1. Deploy with Foundry (`forge test`, `forge script`).

## Status

| Contract | File | Status |
|----------|------|--------|
| Registry, Staking, Governance, ZK stack, etc. | `*.sol` | **Active** — see root [README.md](../../README.md) contract table |
| CrossChainRegistry | `CrossChainRegistry.sol` | **Planned** — D4 / SEC-303c; spec `cross_chain: false` on Sepolia |
| PrivateRegistry | *(not in tree)* | **Planned** — D5 / SEC-306a; ISSUE-004; no `PrivateRegistry.sol` until enterprise commitment |

```bash
cd chain-registry/contracts
forge test
```

## Governance (`Governance.sol`)

A vote that reaches the threshold queues the proposal. It does not execute it.

| Step | Call | Rule |
|------|------|------|
| Propose | `submit(target, callData, description)` | Any signer |
| Approve | `vote(id, true)` | Within 3 days; at `threshold` approvals the proposal is `Queued` |
| Wait | `getQueue(id)` | `timelockDelay`: 48 hours by default, changeable by proposal between 48 hours and 3 days |
| Execute | `execute(id)` | Any signer, within 14 days after the delay. A failed call reverts and can be tried again |
| Stop | `voteCancel(id)` | `threshold` signers, while it is queued |

`emergencyUnpause()` and `Registry.emergencyRevokePackage(...)` execute at the threshold vote, and emergency pause has its own two-signer flow. Everything else waits, including the approval of a validator by governance.

Contracts deployed before this change (R7, R9.1) execute at the threshold vote and have no `execute`. `testnet/DevGovernance.sol` has no delay and deploys only on chain id 31337. Operator commands: `testnet/execute-governance-proposal.ps1` executes, checks or cancels a queued proposal.

## BatchOperations (`BatchOperations.sol`)

Gas-batched package submissions and reward claims. Intended for publishers who stake CREG and use an **authorized submit relay**.

| Flow | Requirement |
|------|-------------|
| `batchSubmitPackages` | Caller must have `staking.stakedBalance(msg.sender) > 0` |
| Relay path | `BatchOperations` must be allowlisted via `Registry.setPackageSubmitRelay(batchOps, true)` (governance) |
| Publisher identity | Each item is stored under `msg.sender` (the staked publisher) via `Registry.submitPackageFor` |

Unauthorized relays revert with `NotAuthorizedSubmitRelay`. See `contracts/test/Registry.t.sol` (`test_batchSubmitPackages*`).

## Finalize relay model (`Registry.sol`)

`enforceFinalizeRelays` defaults to **true** on deploy. When enabled, only addresses in `packageFinalizeRelays` may call `finalizePackage`. Governance may relax enforcement for permissionless relaying on testnets.

Every `ValidatorSig` is an EIP-712 `PackageVerdict` bound to the chain, Registry address, package key, content hash, `approved` decision, current quorum percentage, exact `Staking.validatorSetEpoch`, and an `issuedAt`/`expiresAt` interval no longer than 15 minutes. Membership changes advance the epoch even when the active count returns to the same value. Finalization requires the signed epoch to equal the current epoch, the signer to remain active, a low-s signature, and the live quorum; `validatorSignedForPackage` and the package key prevent replay. This changes the research-alpha `finalizePackage` tuple ABI and requires contract redeployment plus relayer/signer updates; no production migration is represented by this repository change.
