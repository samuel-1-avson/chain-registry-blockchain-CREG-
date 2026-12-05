# P4 run 5 — committed 4a + 4b (2026-12-05)

Commit under test: `7f13c540866016d4f42e5cce2a24d52f5ace776e` on `fix/zone-ipc-peer-uids`
(`fix/rootfs-digest-build` @ `7038d79` + #185 + #186 + the two fixes below).

Images built on the box from that tree, all labelled
`org.opencontainers.image.revision=7f13c540…`:

| Image | id |
|---|---|
| `creg-validator-sandboxd:v2` | `sha256:a33d98ded2d36c0e029b13734093821abc393d9b8bf3155d107353307cddbcc7` |
| `creg-validator-consensusd:v2` | `sha256:3b32f5bdec889cc81932ae964232de7ac750e7d804b7089ec14610f2b27bc545` |
| `creg-validator-gateway:v2` | `sha256:d33f1323241fc2f7e902bdc6dccc63fa61850a9ce4cbcb71e68f7a2a6797c300` |
| `creg-validator-agent-runner:v2` | `sha256:29745b67fd9be993867e31eb62e809d5c662a9e92814d5cf5bd2c5eccec8fc60` |

## Result

**26 pass, 1 info, 1 fail of 28 checks.** The single failure is the containerised
Linux Rust test step, which could not finish in `rust:1.98.1-slim-bookworm`
(`crates/common`'s build script needs `protoc`; installing `protobuf-compiler`
in the step did not clear it in this run). The six `#[cfg(unix)]` zone-ipc socket
tests therefore still have not run live.

What passed, and why it matters:

- **4a**: all four zones start from the committed compose on a clean host; the
  IPC volume copies up as `3770 root:creg-ipc` with setgid and sticky intact;
  all three sockets are `srw-rw----` with the serving zone's UID and group
  10010; UID 10002 reaches `sandbox.sock` (P4 row 8); the four negative UID
  cases are refused; a socket squatted by UID 10001 is refused by the client's
  expected-UID check; `--force-recreate` twice keeps the stack up; the
  documented `CREG_SANDBOX_UID=10003` rollback starts and consensusd expects
  10003.
- **4b**: `MaskedPaths=[]` and the relaxed systempaths on creg-sandboxd only;
  `fallback_active: false`; m01 executes (`KB-CANARY-EXFIL`,
  `KB-NET-UNDECLARED`); in-jail probes show every masked target empty or denied,
  a bounded PID set, and no `CREG_ZONE_IPC_TOKEN` in `/proc/1/environ`;
  `deny` lines are limited to the masked `/proc` paths; removing
  `systempaths=unconfined` still fails closed with `SB-ENGINE-FAILED`.

Operational notes found by this run:

- A `CREG_SANDBOX_UID` change needs the `creg_zone_ipc` volume removed first:
  the sticky directory stops the new UID replacing the previous zone's socket,
  and sandboxd now refuses with that message instead of a bare `EADDRINUSE`.
- Optional nsjail masks (`kcore`, `timer_list`, `sched_debug`, `timer_stats`,
  `asound`) log `[W]` and are skipped; AppArmor's read deny is the control.
- m01/m07 also report `SB-INSTALL-FAILED`; the network canary finding returned
  once consensusd's published host port 9000 was dropped on the test host.

Host name and home paths are replaced with `test-box` and `~/`.
