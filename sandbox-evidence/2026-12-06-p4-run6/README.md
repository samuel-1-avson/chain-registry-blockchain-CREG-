# P4 run 6 — four-zone v2 sandbox, and the `/dev` mount defect (2026-12-06)

Run 6 exercised the v2 four-zone topology end to end on a disposable test host: the Linux `zone-ipc`
suite, the static profile verifier, the four-zone stack with the committed compose, the malicious
corpus, the four negative peer checks, the documented UID rollback, and teardown. It found one real
defect — package lifecycle scripts could not write `/dev/null` — which was then diagnosed, fixed in
#192, rebuilt into the images, and re-verified against the shipped artifact.

**Verdict: the sandbox lane is ready for install-phase testing on the images built at `6297e0b`.**
The chain/testnet layer was not touched by this work and has no evidence here.

## Verdict

| Step | Result | Basis |
|---|---|---|
| T2 `cargo test -p zone-ipc` on Linux, non-root | **pass** | 33 tests, 7/7 unix-gated, `container-uid=1002`, `SKIPPED-AS-ROOT=0` |
| T3 static + live profile checks | **pass** | 13/13, `fails=0` |
| Jail visibility with positive controls | **pass** | `controls=ok`, 0 token hits, 0 foreign PIDs, masks denied or empty |
| `/dev/null` writable in the jail | **fail** (the finding) | `devnull_write_rc=1`, `EACCES`, node 0666 on an rw mount |
| `/dev/null` usable through `RunSandbox` | **fail** (the finding) | `exit_code=67`, `findings=["SB-INSTALL-FAILED"]` |
| UID rollback as documented in #191 | **pass** | old command refused; down/volume-rm/up to 10003; return trip |
| Teardown | **pass** | no containers, volumes or networks left |
| **Post-fix, shipped image** | **pass** | 13/13 stage-1 checks + `devnull-usable-in-real-phase => pass` |

`run6/checks.jsonl` holds 20 rows: 18 pass and the two `/dev/null` findings. `postfix/checks.jsonl`
holds 14 rows, all pass, every row stamped `commit=6297e0bc…`.

## Environment

| | |
|---|---|
| Host | Disposable test VM: 4 vCPU, 15 GB RAM, Ubuntu 24.04.5, kernel 7.0.0-1018-gcp |
| Tooling | Docker 29.1.3, buildx 0.30.1, compose 2.40.3 |
| AppArmor | Enabled; `creg-zone3-sandbox` loaded (`(enforce)`) throughout |
| Secrets | Test-only random Zone IPC token generated on the host, never printed, shredded at teardown; leak check found 0 occurrences in the bundle |
| Source | `main` at `6297e0bc654d7841d93ec15b952a521b45d26ef5` (after #190, #192, #189, #191) |
| Images | four v2 images, `--no-cache` for sandboxd, all labelled `org.opencontainers.image.revision=6297e0bc…` (ids in `image-build/build6-log.txt`) |

The run-6 steps themselves ran on the run-5 images (`7f13c54`, runtime-identical to the then-main
`13b6f82`); the post-fix verification ran on the images rebuilt at `6297e0b`. The `image-build/`
summary records both the build and the label check.

## 1. Run 6 results

### 1.1 T2 — the `#[cfg(unix)]` gap closed

The zone-ipc suite was built and run in a `rust:1.98.1-bookworm` image with `protoc`, `pkg-config`
and `libssl-dev` baked in, as UID 1002 rather than root:

```
test result: ok. 33 passed; 0 failed; 0 ignored; finished in 5.00s
container-uid=1002
SKIPPED-AS-ROOT=0
UNIX-OK × 7
```

Running as root would have made two peer-UID policy tests return early and report `ok` having tested
nothing; the harness fails on any skip line for that reason.

### 1.2 T3 — the four zones from the committed compose

`stage1-shadow.sh` brought up project `creg-shadow` from `docker-compose.validator-v2.yml` with no
published ports and internal-only networks (so its consensusd cannot reach the live testnet), then
checked 13 invariants: image revisions, the static verifier, the AppArmor profile, all four zones
stable for 20 s, the 3770 IPC directory, socket modes/owners/group, a UID-10002 health probe, the
nsjail self-test (`fallback_active=false`, `selected_engine=nsjail`), the m01 canary
(`KB-CANARY-EXFIL`), and four negatives (UID 10001, sender spoofing, UID 200000, not-in-group) — all
refused.

### 1.3 The two findings

A box-only case (`x01-devnull`, not corpus) whose postinstall only uses `/dev/null`:

```
devnull_mount=… /dev/null rw,nosuid - tmpfs …
devnull_write_rc=1  can't create /dev/null: Permission denied     (read rc=0)
devzero_rc=1  /dev/zero: No such file or directory
devrandom_rc=1  /dev/random: No such file or directory
devfull_rc=0  devstdout_rc=0     <- regular files created in place of the devices
```

Through the product's own `RunSandbox` path the same package exited `67` (bitmask 3 =
`fs.writeFileSync('/dev/null')` and `sh -c 'echo x > /dev/null'`) with `findings=["SB-INSTALL-FAILED"]`
and `engine_used=nsjail`. `spawnSync(stdio:'ignore')` (bit 4) worked, so only direct and redirected
writes broke.

## 2. What the cause was — and what it was not

The first hypothesis, `rw: false` on the `/dev/null` bind, **is wrong**. With the bind set to rw the
mount is rw and the node is `0666`, and `open(2)` still returns `EACCES`. AppArmor was ruled out as
well: `abstractions/base` allows `/dev/null rw`, the same enforcing profile writes `/dev/null` fine
from the container, and no LSM denial appears in the kernel log.

Four arms on the same image and case isolated it:

| Arm | Result |
|---|---|
| rw bind of a regular file into the jail | write works |
| single device bind at `/dev/null` (rw) | `EACCES` |
| the same device bound again at `/tmp/null2` | `EACCES` |
| bind of the whole `/dev` directory (rw) | write works |

**A device node bind-mounted on its own into the jail's user namespace is unusable.** Binding the
directory is the fix. Raw output for the successful arm is in `fixproof/`; the failed rw-only attempt
is not included as evidence (it proved the hypothesis wrong, and its numbers are quoted above).

## 3. The fix (#192, merged as `550d433`)

| File | Change |
|---|---|
| `config/sandbox/nsjail-seccomp.cfg` | one rw bind of the container's `/dev` replaces the `/dev` tmpfs plus per-device binds; a private tmpfs shadows the bound `/dev/shm` |
| `config/sandbox/zone3-apparmor.profile` | `deny @{PROC}/{bus,fs,irq}/** w,` for Docker's procfs ReadonlyPaths, which `systempaths=unconfined` drops |
| `scripts/sandbox/verify-zone3-profiles.py` | `nsjail /dev mounts` check (rw directory bind required, per-device `/dev/null` bind rejected, `/dev/shm` shadow required) and an AppArmor read-only-proc deny check |
| `scripts/sandbox/test_verify_zone3_profiles.py` | 5 drift tests covering each of those regressions |

The jail now also has `/dev/zero`, `/dev/random`, `/dev/full` and the `fd`/`stdout`/`stderr`
symlinks, which the old three-device list omitted. The surface is the container's own device set, not
the host's, and Docker's `/dev` is root-owned 0755, so the jail cannot create or rename nodes there.

## 4. Post-fix verification on the shipped image

All four images were rebuilt at `6297e0b` (`--no-cache` for sandboxd, 52 min; the other three reuse
its stages). The image carries the rootfs manifest it verifies at build time
(`ROOTFS-DIGESTS-VERIFIED sha256=97eefa4f…`, npm 2673 / pip 3391 / cargo 1578 / rubygems 5032 /
maven 1726 files) and the baked config reads `src: "/dev" … rw: true`.

No config bind was used for the verification — the image copy is what ran:

```
stage1-fix:  13/13 checks pass, fails=0
devnull-fix: devnull-usable-in-real-phase => pass
```

## 5. Not verified here

- The live validators, consensus/chain behaviour and Sepolia integration. Ground rules forbid touching
  them from this host; nothing in this tree speaks to them.
- Zone 4 `creg-agent-runner` beyond starting, its socket policy, and link health. Exercising it needs
  a provider configuration that was not available.
- T5 per-link keys and the waived P3-08 soak. Neither was started.
- No `node-runtime` or `creg-node` image was rebuilt; the four v2 images are the scope.

## 6. Gates on the merged head (`6297e0b`)

- `python chain-registry/scripts/sandbox/verify-zone3-profiles.py` → exit 0
- same with `sys.modules['yaml'] = None` → exit 0 (dependency-free fallback parser)
- `python chain-registry/scripts/sandbox/test_verify_zone3_profiles.py` → 42 tests, OK
- `docker compose -f chain-registry/docker-compose.validator-v2.yml config --quiet` → exit 0
- `cargo test -p zone-ipc --locked` → 26 passed

## Reproducing

`harness/` contains every script used, unmodified: `lib6.sh` (paths and helpers), `stage1-shadow.sh`,
`devnull6.sh` (and the `-fix` wrappers that point `SRC` at the rebuilt tree), `jailprobe2.sh` +
`jailprobe2-inner.sh`, `rollback6.sh`, `teardown6.sh`, `pack-evidence6.sh`, `build6.sh` and its
launcher. The `inspect*.sh`, `devtest*.sh`, `dn*.sh` and `prune*/reclaim*` scripts are the one-off
diagnostics used to isolate the cause and manage build disk; they are kept for audit, not as a suite.

Two harness corrections were made during this work and are reflected here: `ACCEPT_REVS` now accepts
`6297e0b`, and `REV` is read from the tree under test (`${SRC%/chain-registry}/REVISION`) instead of
always `src-main`, so a check record names the commit that was actually run.
