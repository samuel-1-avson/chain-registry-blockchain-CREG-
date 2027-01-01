# Governance and emergency controls

Separate protocol configuration, security response, treasury, validator
admission, disputes, checkpoint authority, and contract upgrades. High-risk
actions require unique independent signers, hardware-backed keys, human and
machine-readable payloads, simulation, timelock, expiry, conflict disclosure,
recusal, and retrospective publication.

The paused state permits only narrow emergency revocation, evidence
preservation, key rotation, communication metadata, and an approved unpause
proposal. `submitEmergencyUnpause` prevents the previous permanent-pause
deadlock. Node operators submit, vote, and execute through
`POST /v1/operator/governance/*` using `CREG_OPERATOR_API_KEY` and
`CREG_GOVERNANCE_KEY`; public list routes remain read-only. Governance
changes are not accepted as a substitute for an external security review.

## Execution delay

`Governance.sol` queues an approved proposal instead of executing it:

| Rule | Value |
|---|---|
| Delay between approval and execution | 48 hours; governance can set it to between 48 hours and 3 days |
| Who can execute | Any signer, once the delay has passed |
| Expiry | 14 days after the delay ends |
| Stopping a queued proposal | `voteCancel`, by as many signers as approve one |
| No delay | Emergency pause, `emergencyUnpause`, and `emergencyRevokePackage` |

The delay gives signers, validators and publishers time to see a decision
before it takes effect. It does not stop two compromised signers of three: the
remaining signer cannot cancel alone. Removing a compromised signer waits 48
hours as well.

**The R7 and R9.1 contracts do not have this delay.** They cannot be upgraded
and execute a proposal at the vote that approves it. The delay applies only
after a migration to newly deployed contracts. The node API works with both.

**Known gap:** `submit` is blocked while the system is paused, so an emergency
revocation can be approved during a pause only if it was submitted before it.
