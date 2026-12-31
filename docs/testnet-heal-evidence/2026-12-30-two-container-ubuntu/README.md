# Two-container validator on Ubuntu 24.04 (2026-12-30)

**The startup check and package runs work on a stock Ubuntu host. Do not move a
live validator to this file yet:** the shipped build has not run as an admitted
validator, and the fix for problem 3 was tested in Docker on Windows, not on
Ubuntu.

Tested: `docker-compose.validator-two-container.yml` as committed with this note,
and source `7418f1f`. Host: Ubuntu 24.04.5, kernel 7.0.0-1022-gcp, Docker 29.1.3,
Ubuntu's user namespace restriction on. The host was a temporary VM, now deleted.
Keys were throwaway, the L1 RPC was faked (`scripts/stub.py`), and no real network
was used.

## Results with the shipped build (`phase-c-real-fleet`)

| Case | Result |
|---|---|
| Sandbox container self-test | passes in about 2 s, `isolated=true` |
| Node with a healthy sandbox | passes MAL-001, then exits: the throwaway key is not an admitted validator (expected) |
| Same, as an observer | runs, reports healthy, shows the sandbox as isolated |
| Sandbox keeps Docker's `/proc` masks | node refuses to start |
| Sandbox uses Docker's default AppArmor profile | node refuses to start |
| Node has the wrong link key | node refuses to start after 183 s |
| Sandbox container missing | node refuses to start after 182 s |
| Sandbox starts 40 s after the node | node waits, then exits within 2 s of the sandbox starting. The log excerpt misses the line that says why, so a pass is not shown |
| Started in place of `docker-compose.validator.yml`, same directory (as an observer) | keeps the data volume and the P2P identity |

Logs: `raw/1`, `raw/2`, `raw/4`.

## Results with real packages

This used a build without the Phase C features, as a one-validator chain, because
Phase C needs at least four validators (`raw/3`).

- Every package sent while the sandbox ran reached it: several in a row, and
  again after a node restart. So the replay fix holds.
- A package that looks up a host name built at run time was caught by the sandbox
  (`DF004`) and rejected.
- With the sandbox container stopped, the package was not approved and health
  reported the sandbox as unavailable. After it started again, runs resumed.
- No package files were left in the inbox.

## Problems found

1. **Missing settings, fixed here.** The file did not pass the scanner bundle or
   `CREG_PEERS`. The shipped build refuses to start without the first, and a
   validator refuses to start without the second.
2. **`docker-compose.validator.yml` has the same two gaps, not fixed.** With the
   same image it stopped at the scanner check. The `CREG_PEERS` gap is from
   reading the file.
3. **Overlapping runs lost network evidence, fixed in the commit that adds
   `raw/5`.** The sandbox catches network use with listeners on fixed loopback
   ports, so only one run at a time could have them. A second run logged a warning
   and carried on without evidence. On this host a package that only makes a hidden
   DNS lookup was rejected alone (score 100) and approved (score 42) while another
   package was running, 2 of 2 times. See the next section.
4. **Approved packages were often left out of blocks.** The block producer
   deferred them with `analysis committee snapshot hash does not match authority
   validator set`. This happens after the sandbox step. The cause was not
   established; the faked L1 is one possible reason.

## The fix for problem 3

- `creg-sandboxd` runs one package at a time. A package's 180 s limit starts when
  its turn comes.
- The node queues packages before it sends them, and waits up to 420 s for an
  answer (240 s before).
- A run fails if the listeners cannot start, or stop part-way. The node then casts
  no vote. At the time of the tests below it also dropped the package.

Test (`raw/5`, `scripts/overlap*`): each package looks up its own host name.

| Case | Before (`625b1ed`) | After |
|---|---|---|
| 4 npm packages at once | evidence for 1 of 4 | 4 of 4 |
| npm and Python packages at once | not run | 2 of 2 |
| 20 npm packages at once | not run | 20 of 20, each with only its own host name |
| DNS port taken by another program | not run | both packages refused, then normal once it was free |
| DNS port taken when the service starts | not run | self-test fails, `isolated=false` |

This ran in Docker on Windows (WSL2), against the sandbox service only, with a
reduced image (npm and Python rootfs, no link-time optimisation). The node's queue
and the "stop part-way" case are covered by unit tests only.

Cost: packages now wait for each other. Small ones took about 2 s each here, so 20
took 38 s. A package that uses its full 180 s holds up the rest for that long.

## Changes after a code review

Covered by unit tests only. None of this was in the builds tested above, and none of
it was tried with several validators.

- **Sandbox faults are retried.** If the sandbox cannot run a package, the node
  tries up to 4 times, 30 s apart. Then it drops the package and the publisher
  must submit it again. A package that uses up its 180 s is not retried.
- **An engine failure is never a result.** If the jail could not start, the node
  casts no vote. Before, a sandbox that broke after startup could lead to approval
  of a package that never ran.
- **Vote rounds allow for the queue.** A round stays open 180 s longer for each
  other pending package, up to three. A round that cannot reach a quorum can
  therefore hold up the next packages for 11 minutes instead of 2.
- **AI agent replays wait at most 5 s for a turn.** After that the agent goes on
  without the replay.

## Limits

- All validators of a network must move to this setup together. The
  single-container files do not record host name lookups, so votes on the same
  package can differ.
- The scanner bundle was synthetic (`scripts/mkscanner.py`), in the right format.
- No peers, no real L1 and no multi-validator consensus.
- Log lines about P2P, the scanner and problem 3 were removed from `raw/1` to `raw/4`. IP
  addresses, the host name and the published Anvil test key are replaced.
