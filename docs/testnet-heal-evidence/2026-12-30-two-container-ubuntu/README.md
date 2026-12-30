# Two-container validator on Ubuntu 24.04 (2026-12-30)

**The startup check and package runs work on a stock Ubuntu host. Do not move a
live validator to this file yet:** one sandbox defect is open, and the shipped
build has not run as an admitted validator.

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
3. **Open sandbox defect.** A package's result can depend on what else the sandbox
   is running. It must be fixed before live use. Details are left out of this
   public note until then.
4. **Approved packages were often left out of blocks.** The block producer
   deferred them with `analysis committee snapshot hash does not match authority
   validator set`. This happens after the sandbox step. The cause was not
   established; the faked L1 is one possible reason.

## Limits

- The scanner bundle was synthetic (`scripts/mkscanner.py`), in the right format.
- No peers, no real L1 and no multi-validator consensus.
- Log lines about P2P, the scanner and problem 3 were removed from `raw/`. IP
  addresses, the host name and the published Anvil test key are replaced.
