# Evidence envelope specification

Each evidence object is a signed, content-addressed envelope with:

| Field | Requirement |
|---|---|
| Subject | Exact artifact digest plus source/manifest subjects where available |
| Package | Ecosystem, namespace, version, publisher, ownership claim |
| Predicate | Typed predicate name and schema version |
| Producer | Workload identity, organization, control/infrastructure domain |
| Tooling | Image digest, tool/version, configuration digest, dataset/rule epoch |
| Environment | OS/runtime/sandbox/build environment digest and network policy |
| Timing | Created-at, deadline, expiry, retention class |
| Result | Observation, limitations, disposition, and raw-object digest |
| Signature | DSSE/in-toto-compatible signature and certificate/bundle reference |

Evidence producers never write policy state directly. The policy engine
consumes envelopes and emits a separate signed decision. Advisory LLM output
is non-deterministic evidence and cannot be the sole hard blocker or dispute
authority.

## Completeness

Profiles declare required predicates. Missing, expired, unavailable, or
environment-incompatible evidence is explicit and fails closed for profiles
that require it.

## Evidence digest agreement

A package vote counts toward the committee quorum only with the same scanner
profile digest, decision, evidence digest, risk band and disposition as the
other votes. Every input to those values must therefore be the same on every
honest validator.

**Chain state.** The publisher's history (published, verified and revoked
counts, account age) and the manifest of the previous version are read as of
one block, not at the validator's own tip:

- The issue time is the later of the signed `submitted_at` and the signed
  expiry minus 24 hours, so a backdated request cannot reach behind a
  revocation by more than a day.
- The reference time is the issue time minus 10 minutes. This covers the
  clock skew allowed for a request (5 minutes) and for a live block (1
  minute), plus 4 minutes for a block to be finalized and to propagate.
- The reference block is the last canonical block at or before that time.

A revocation or release in the last 10 minutes is therefore not yet part of
the evidence. A validator that has not synced to the reference time can still
compute another digest; its vote then does not count.

**Sandbox observations.** `KB-*`, `SB-*` and `DF004` findings are reported but
do not affect the digest, the score or the decision unless the active policy
bundle enforces them. No bundle does today. Under an enforcing bundle each
finding id counts once, at its highest severity, however often a run recorded
it.

**Configuration.** Risk thresholds, pattern files and rule sets must match
across validators. Different values make votes disagree, which prevents a
quorum rather than approving a package.
