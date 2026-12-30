# Can nsjail start in the single-container validator deployments? (2026-12-30)

**No, not on a stock Ubuntu 24.04 kernel.** Every single-container deployment
fails to start the jail there or under Docker's default seccomp profile. The v2
`creg-sandboxd` options start it.

Tested source: `93383b2` (same tree as `main` at `6bd6299`). No deployment file
was changed.

## What was run

- **Probe:** nsjail 3.4 from the repository's `nsjail-builder` stage, the shipped
  `config/sandbox/nsjail-seccomp.cfg`, and the pinned npm rootfs. It uses the
  same nsjail arguments as the first step of `nsjail_self_test`
  (`crates/validator/src/kernel_sandbox/nsjail.rs`), which runs `/bin/true`.
- **Docker runs:** the real compose files, or the start scripts' own flags, on
  Docker 29.9.2 with a WSL2 kernel (6.18.58.1). No network, dummy keys.
- **Ubuntu kernel runs:** the same probe on stock Ubuntu 24.04 kernels
  6.8.0-163 and 7.0.0-56, booted in QEMU. Both gave the same results.

## Results per deployment

| Deployment | Docker on WSL2 | Stock Ubuntu kernels |
|---|---|---|
| `docker-compose.validator.yml` | starts | **fails** |
| `start-external-validator.sh` / `.ps1`, validator branch | starts | **fails** |
| `start-external-validator.sh`, onboarding branch | **fails** | not run, same cause expected |
| `docker-compose.yml` (`node`) | **fails** | not run, same cause expected |
| `docker-compose.prod.yml` (`node`) | **fails** | not run, same cause expected |
| Control: v2 `creg-sandboxd` options | starts | starts |

The WSL2 pass does not carry over to a normal Linux server: that kernel allows a
new procfs mount even while Docker's masks cover `/proc` (`raw/4`). Why it does
was not established.

## Error text and cause

**Docker's default seccomp profile** (`docker-compose.yml`,
`docker-compose.prod.yml`, onboarding branch):

```
runChild():491 clone(flags=CLONE_NEWNS|...|CLONE_NEWUSER|...) failed: Operation not permitted
standaloneMode():275 Couldn't launch the child process
```

Adding only the Zone 3 seccomp profile to the `docker-compose.prod.yml` options
fixes this on WSL2. Adding only `systempaths=unconfined` does not (`raw/3`).

**Scratch directory** (`docker-compose.yml` only, before nsjail is reached): the
tmpfs is `mode=0700` with no `uid=`, so it belongs to root and UID 10002 gets
`Permission denied`. Both this and the seccomp profile must be fixed there.

**Docker's `/proc` masks** (`docker-compose.validator.yml` and the start scripts,
on the Ubuntu kernels):

```
mountPt():221 mount('/proc' ... type:'proc' ...) failed: Operation not permitted
initCloneNs():411 Couldn't mount '/proc'
runChild():486 Launching child process failed
```

The masked paths alone cause it, and so do the read-only paths alone (`raw/5`,
cases C and D). With neither present, the jail starts (case A).

**AppArmor** is a second blocker on Ubuntu (`raw/6`):

| AppArmor state | `/proc` masks | Result |
|---|---|---|
| `creg-zone3-sandbox` (v2) | removed | starts |
| `creg-zone3-sandbox` | kept | `Couldn't mount '/proc'` |
| `unconfined` (default in `docker-compose.validator.yml`), Ubuntu's user namespace restriction on | removed | `clone(...) failed: Permission denied` |
| `docker-default` (start scripts, profile not loaded) | removed or kept | `mount('/', '/', NULL, MS_REC\|MS_PRIVATE, NULL): Permission denied` |

So `systempaths=unconfined` alone is not enough on a default Ubuntu 24.04 host.
The `creg-zone3-sandbox` profile must be loaded and selected as well.

## What a failure means for a validator (from reading the code)

- `CREG_PUBLIC_VALIDATOR=true`: the node refuses to start with
  `MAL-001: public validator sandbox self-test failed` (`crates/node/src/main.rs`).
- Otherwise, the default in these files: the node starts, logs
  `Tier 2 nsjail is installed but its self-test failed; packages will not execute`,
  and carries on without running packages. Sandbox findings are advisory today,
  so it can still vote.
- The node reports only nsjail's last fatal or error line, so the text would be
  `Launching child process failed` or `Couldn't launch the child process`, not
  the underlying cause.
- `docker-compose.prod.yml` should not get that far. It sets no chain spec URL
  and no Vault backend, and the default build requires both when
  `CREG_TESTNET=false`.

## v2 cannot replace these deployments yet (from reading the code)

Only the v2 sandbox container was tested. The rest of
`docker-compose.validator-v2.yml` does not run a validator:

- `creg-consensusd` (`crates/node/src/bin/creg_consensusd.rs`) has no P2P, PBFT,
  chain store or signing. It takes its tip height from `CREG_TIP_HEIGHT` and
  answers `status: ok` to forwarded HTTP requests.
- The compose file passes it no Ethereum RPC, IPFS URL or P2P seeds.

`creg-node` can already send package runs to a separate `creg-sandboxd` with
`CREG_SANDBOX_BACKEND=zone3` (`crates/validator/src/sandbox_backend.rs`). No
shipped compose file wires the two together, and it has not been run.

With `CREG_PUBLIC_VALIDATOR=true`, neither backend works on a stock Ubuntu host:

| Backend | Result |
|---|---|
| in-process (default) | every package validation is refused (`backend_from_env`) |
| `zone3` | the startup gate still self-tests nsjail inside the node's own container, so the node refuses to start |

**Follow-up, same day.** The next commits on this branch address the `zone3` row:
the startup gate now asks the sandbox container for its self-test result, and
`docker-compose.validator-two-container.yml` wires `creg-node` to `creg-sandboxd`.
Reading the code also showed that every package after the first would have been
refused as a replay, because each new client restarted its request IDs at 1. That
is fixed too. It was then run on an Ubuntu 24.04 host; see
`../2026-12-30-two-container-ubuntu/README.md`.

## Limits

- **`creg-node` itself was not run.** The image build did not finish: the test
  machine ran short of memory. The self-test's later npm steps are untested, so
  "starts" means the jail started, not that the full self-test passed.
- The Ubuntu runs recreate Docker's mounts, UID, empty capabilities and
  no-new-privileges by hand. They do not run Docker and apply no seccomp filter,
  which could only remove permissions.
- `docker-default` was written from Docker's published template.
- The v2 control on the Ubuntu kernels ran as UID 10002, not 200000.
- The onboarding branch of `start-external-validator.ps1` also passes no security
  options. It was read, not run.
- `docker-compose.light.yml`, `docker-compose.observer-ha.yml`,
  `testnet/docker-compose.validator.yml` and others in `testnet/` also run the
  node with no `security_opt`. `docker-compose.testnet.yml` and
  `testnet/docker-compose.fleet-sandbox.yml` use `privileged: true`. None of
  these were tested.

`scripts/` holds the probe and guest scripts. Local paths are replaced by `$WORK`.
