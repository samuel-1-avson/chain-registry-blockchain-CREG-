# P4-03 / P4-04 / P4-06 live checks and the rootfs digest build — 2026-12-05

**P4 is not complete.** The committed configuration has two problems:

- **Zone 3 cannot execute packages.** With the committed compose profile, creg-sandboxd starts with the specified confinement, but nsjail cannot mount `/proc` under Docker's masked paths. Zone 3 fails closed, so no package runs (section 4b).
- **The v2 topology cannot start on a clean host.** No zone can create its socket in the shared IPC volume. Even with the directory fixed, the Zone 2 UID cannot reach the Zone 3 socket (section 4a).

Both need an operator decision. This PR does not change the deployment profile; a test-host override is used only to show what the second blocker hides.

**The two-week P3-08 live shadow soak was waived by the operator.** It was not run. The 30-minute smoke in `../2026-12-04-p3-08-soak30` is not equivalent and does not satisfy that gate. Nothing here substitutes for it.

## Environment

| | |
|---|---|
| Host | Disposable test VM: 4 vCPU, 15 GB RAM, Ubuntu 24.04.5, kernel 7.0.0-1018-gcp |
| Tooling | Docker 29.1.3, buildx 0.30.1, compose 2.40.3 |
| AppArmor | Enabled; `kernel.apparmor_restrict_unprivileged_userns=0` |
| Secrets | No validator keys, no production credentials, no Docker socket in any container |
| Zone IPC token | Test-only random value generated on the host. Never printed; shredded at teardown. Every run's leak check passed. |
| Source | `fix/rootfs-digest-build` at `07ff4ff` (digest generator fix) and `ac29b22` (pip `--no-compile`). Base: `main` `2aff374`. |
| Images (built `--no-cache` from `07ff4ff`) | `creg-validator-sandboxd:v2` `sha256:52e3313af8679c8ad9f1775a707b09b40a48642ce3db70a9f9b588368f222534` (USER `200000:200000`)<br>`creg-validator-consensusd:v2` `sha256:a2d55bce9c9ce9007e9acc04cfabb67a8352c92690826c37c6726407e4444900` (USER `10002:10002`)<br>Both labelled `org.opencontainers.image.revision=07ff4ffb…` |

The live checks ran on the `07ff4ff` images. `ac29b22` changes only the `rootfs-pip` stage. That change was verified at stage level (section 2). No image was built or live-tested at `ac29b22`.

## 1. Missing `rootfs-digests.json`: diagnosis and fix

The rootfs-bundle stage was reproduced from a pruned build cache: `main` (`2aff374`) and the fix, each under BuildKit and the legacy builder (`harness/repro-bundle.sh`, summary in `image-build/repro-summary.txt`).

| Source / builder | Result |
|---|---|
| main / BuildKit | exit 0. Manifest present in the committed layer; re-verified outside the build (`ROOTFS-DIGESTS-VERIFIED`). |
| main / legacy | **exit 1** at `RUN test -s /rootfs-out/rootfs-digests.json`: the heredoc step wrote nothing. |
| fix / BuildKit | exit 0: `ROOTFS-DIGESTS-WRITTEN`, then `ROOTFS-DIGESTS-VERIFIED` (`sha256=393166bc…`). |
| fix / legacy | exit 0: written and verified (`sha256=2517b20e…`). |

**Root cause.** The legacy (non-BuildKit) builder drops `RUN` heredoc bodies without an error. `python3 - <<'PY'` therefore ran an empty program, exited 0 and wrote no manifest; that is the "generator reported success" symptom. The same builder also fails a wildcard `COPY` that matches nothing.

The other hypotheses were ruled out:

- **Directory permissions, layer caching, writes outside the committed layer:** the BuildKit build of the same source puts the manifest in the committed layer, and it verifies against a fresh hash of the tree.

**Fix (`07ff4ff`).**

- `config/sandbox/rootfs-digests.py` is a committed write/verify script that the Dockerfile copies in.
- `write` and `verify` run as two separate `RUN` steps, so `verify` reads the committed layer. It fails the build loudly with `ROOTFS-DIGESTS-MISSING`, `-CORRUPT` or `-MISMATCH`.
- `scripts/sandbox/verify-zone3-profiles.py` rejects any `RUN` heredoc, an optional wildcard provenance `COPY`, and a missing or reordered write/verify pair.

**Full clean image (`harness/full-build.sh`, `image-build/full-build-summary.txt`).** `creg-sandboxd` built with `--no-cache` in 3111 s and reported `ROOTFS-DIGESTS-VERIFIED sha256=2661385c…`. The image contains `/var/lib/creg-rootfs/rootfs-digests.json` (mode 0444) and the five trees.

## 2. pip rootfs reproducibility (`ac29b22`)

The pip tree digest differed in all three clean BuildKit bundle builds:

- `021a3ef0…` (main)
- `41cf9c00…` (fix)
- `f97aa1d5…` (full image)

The npm, cargo, rubygems and maven trees were identical in all three. `pip install` compiled setuptools and wheel to `.pyc` files that embed the install-time source mtime.

The builder stage compiles the manifest into `creg-sandboxd` and `creg-node` through `CREG_ROOTFS_DIGESTS_JSON`, so those binaries also differed on every clean build.

The fix is `pip install --no-compile`. The rootfs is read-only at run time, where Python writes no bytecode cache. `verify-zone3-profiles.py` now rejects a `RUN pip install` without `--no-compile`.

**Verification (`harness/pip-determinism.sh`, `image-build/pip-determinism-summary.txt`).** The `rootfs-pip` stage was built twice with `--no-cache` for each Dockerfile. Each tree was exported, given the bundle's chmods, and hashed with the committed CREG-ROOTFS-TREE-V2 function. The uploaded Dockerfile's git blob id `ab829fb2…` equals `ac29b22:chain-registry/Dockerfile`.

| Dockerfile | Build 1 | Build 2 | Result |
|---|---|---|---|
| `07ff4ff` | `0e5214e9…` | `68ccbc18…` | **differ**: 377 files, all `site-packages/**/__pycache__/*.pyc` |
| `ac29b22` | `be6325e7…` | `be6325e7…` | **identical**: 0 differing files; the only change from the old tree is those 377 `.pyc` files removed |

## 3. Live checks

The harness is `harness/p4-live.sh` (compose project `p4v`, `--no-deps --no-build`, `docker-compose.validator-v2.yml` from `07ff4ff`). Every check appends one line to `checks.jsonl` (`ts`, `check`, `result`, `image`, `commit`, `command`, excerpt), and its raw output is kept under `raw/`.

The runs:

| Run | Configuration |
|---|---|
| **Run 3** (10:00–10:05Z) | The committed profile. |
| **Run 4** (10:08–10:11Z) | The committed profile plus one **test-host-only** deviation on creg-sandboxd: `security_opt: systempaths=unconfined`, which removes Docker's `/proc` masks. This only shows what blocker 4b hides; it is not a proposal. |
| Earlier attempts | Run 1 had no compose plugin on the host and is invalid. Run 2's IPC workaround was undone by Docker (4a); its four relevant files are kept. |

Both runs 3 and 4 needed the test-host IPC workaround from 4a before sandboxd could start.

The probe for steps 3–7 is `zone3_probe.py`. It runs standard library only, inside a `python:3.12-alpine` container with `--network none --read-only --cap-drop ALL --security-opt no-new-privileges`. It speaks the Zone IPC v2 wire format (HKDF link key, HMAC frame MAC, reply MAC verification). It runs as UID 200000 with sender `consensus` (or `operator` for capabilities).

| # | Check | Run 3 (committed) | Run 4 (test-host override) | Evidence |
|---|---|---|---|---|
| 1 | AppArmor `creg-zone3-sandbox` loaded (enforce) | pass | pass | `raw/01a` |
| 2 | sandboxd starts from the committed compose on a clean host | **FAIL**: `bind sandbox Unix IPC listener … Permission denied` | **FAIL** (same) | `raw/01d` |
| 2b | …after the test-host IPC workaround | pass | pass | `raw/01e`, `raw/01g` |
| 3 | `docker inspect` | pass | pass, plus `MaskedPaths=[]` (the deviation) | `raw/02a` |
| 4 | In-container and host-side `/proc/<pid>` identity | pass | pass | `raw/02b` |
| 5 | nsjail self-test | **FAIL** | pass (corrected criterion) | `raw/03*`, `raw/08*` |
| 6 | Malicious corpus `m01-canary-net` through Zone 3 IPC | **FAIL** (fails closed) | pass | `raw/04a` |
| 7 | consensusd and sandboxd running together | pass | pass | `raw/05b` |
| 8 | Zone 2 UID (10002, group 200000) reaches `sandbox.sock` | **FAIL** | **FAIL** | `raw/05d` |
| 9 | No nsjail/npm/pip/cargo/gem/mvn in the consensusd container | pass | pass | `raw/06*` |
| 10 | P4-06 witness trigger through Zone 3 | **not a pass** (re-evaluated) | pass | `raw/07*` |
| 11 | P4-06 baseline unchanged after the witness runs | n/a | pass | `raw/07d` |

Detail for each row:

- **Row 3 (`docker inspect`):** `User=200000:200000`, `ReadonlyRootfs=true`, `Privileged=false`, `CapDrop=[ALL]`, no `CapAdd`, `no-new-privileges:true`, seccomp = the committed profile, `AppArmorProfile=creg-zone3-sandbox`, `NetworkMode=none`.
- **Row 4 (identity):** uid/gid 200000, CapInh/Prm/Eff/Bnd/Amb all 0, `NoNewPrivs: 1`, `Seccomp: 2`, `apparmor=creg-zone3-sandbox (enforce)`, only `lo`, rootfs write denied.
- **Row 5 (self-test), run 3:** `runChild():486 Launching child process failed`; `fallback_active: true`.
- **Row 5, run 4:** `fallback_active: false`, `selected_engine: nsjail`, no self-test error. The harness recorded `fail` because it expected a success log line that sandboxd does not print.
- **Row 6 (m01), run 3:** `SB-ENGINE-FAILED`, `SB-NOT-EXECUTED`, exit 255. Nothing executed.
- **Row 6, run 4:** engine nsjail, `KB-CANARY-EXFIL`, `KB-NET-UNDECLARED`, 494 ms.
- **Row 7 (together):** both running, `creg-consensusd online`.
- **Row 8 (Zone 2 → Zone 3):** `PermissionError: [Errno 13]` in both runs.
- **Row 9 (process separation):** 56–57 samples at 1 Hz during a Zone 3 run showed only `creg-consensusd`. The image contains none of `nsjail npm npx node pip pip3 python3 python cargo rustc gem ruby mvn java` (`raw/06e`).
- **Row 10 (witness trigger), run 3:** recorded `pass` from the trigger binding alone, but `SB-NOT-EXECUTED`.
- **Row 10, run 4:** executed, bound, repeat-stable.
- **Row 11, run 3:** its `07d` comparison read the wrong fields and nothing executed; superseded.

Notes:

- **Corrected criteria.** Two harness criteria were corrected after the run and are stated as such:
  - *Self-test (row 5):* sandboxd keeps the success note in its status and does not log it. The criterion is `fallback_active: false` and no `self-test failed` error.
  - *Witness (row 10):* a bound trigger is not enough. Run 3's `pass` is withdrawn because the package never ran. `harness/p4-live.sh` is the run-4 version with both fixes; run 3 used it without the `SYSTEMPATHS` switch, the `MaskedPaths` lines and the step-7 fixes.
- **Process sampling (row 9).** `docker top` at 1 Hz can miss processes shorter than a second; jail runs took about 0.5 s. The image contents check is the stronger evidence. creg-consensusd (v2) also never calls sandboxd: real Zone 3 clients are creg-node's validator pipeline with `CREG_SANDBOX_BACKEND=zone3`.
- **Probe digest.** `graph_view_sha256` is the probe's Python recomputation over the `KernelBehaviorGraphV1` field list. It is only used to compare runs with each other; it is not the node's canonical digest.

## 4. The two blockers

### 4a. Zone IPC on a clean host

- `runtime-base` creates `/run/creg-ipc` as `root:root 0755` (`Dockerfile`, `mkdir -p … /run/creg-ipc`).
- The v2 compose file mounts the named volume `creg_zone_ipc` there in all four zones. When a container is created, Docker copies the image directory, owner and mode included, into an **empty** named volume.
- Every zone runs as non-root, so neither sandboxd (200000) nor consensusd (10002) can create its socket, and both exit 1 (`raw/01d`, run 2 `05b`).
- Run 2 shows that `chown` on the volume is undone at the next `--force-recreate`, because the volume is still empty (run 2 `01e` and `01g`).
- The test-host workaround (runs 3 and 4 only, never committed) is `chown 0:200000`, mode `3770`, plus a marker file so the volume is not empty.

Fixing the directory is not enough:

- Each zone server sets its socket to `0600` and accepts only its own effective UID (`crates/zone-ipc/src/lib.rs`: `set_permissions(… 0o600)`, `allowed_uids: vec![current_euid()]`). No production caller uses `with_allowed_uids`.
- consensusd's UID therefore gets `EACCES` on `sandbox.sock` (`raw/05d`).
- The gateway (10001) and agent-runner (10004) share no group with the others at all.

**Operator decision:** a shared IPC group and directory mode in the image or compose, the socket mode, and a per-link peer-UID allowlist. Not changed here.

### 4b. nsjail cannot mount `/proc` in the confined container

Diagnosis (run 3, `raw/08*`, run inside the live container with `docker exec`, which carries the same AppArmor profile, seccomp filter, capability set and no-new-privileges):

- **nsjail log** (`08c`): `procfs can only be mounted if the original /proc doesn't have any other file-systems mounted on top of it` → `Couldn't mount '/proc'` → `runChild():486 Launching child process failed`.
- **Container /proc** (`08a`): Docker's default `MaskedPaths` (tmpfs over `/proc/kcore`, `/proc/keys`, `/proc/timer_list`, …) and `ReadonlyPaths` (`/proc/sys`, `/proc/bus`, …) are mounted over it.
- **Namespace bisect** (`08b`): user, mount, net, cgroup and PID namespaces all work. Only `unshare --mount-proc` fails, with `EPERM`. nsjail with `--disable_proc` exits 0.
- **Kernel denials** (`08d`): no AppArmor or seccomp denials.

The kernel refuses a fresh procfs mount from a non-initial user namespace when the existing `/proc` has file systems mounted over it. Run 4 removes the masks and nothing else; the self-test then passes and the corpus executes. This is the only blocker between the committed Zone 3 profile and a working jail on this host.

**Operator decision; none applied here:**

1. `systempaths=unconfined` on creg-sandboxd. This unmasks global `/proc` files (`sched_debug`, `timer_list`, `interrupts`, …) to sandboxd and to package code through the jail's own procfs. Those files are not PID-namespaced, so this is an information-leak trade-off that would want nsjail-side masks.
2. `mount_proc: false` in `nsjail-seccomp.cfg`. Packages lose `/proc`; the effect on install behaviour and telemetry is unknown, so the corpus would need re-running.
3. A read-only bind of a minimal `/proc` subset.

## 5. P4-06 shadow mode: what was exercised

**Exercised live (run 4): the Zone 3 half of witness replay.**

- A `TriggerSpecV1` with `env CI=true` was sent in `run_sandbox` with the canonical sha the node computes.
- Zone 3 applied it and echoed it in the graph (`trigger_spec_sha256 7093f9e6…`; probe binding check true).
- Two repeats gave the same graph view (`d4f594aa…`).
- The baseline without a trigger (`e89f0548…`, graph view `3dde1384…`) was identical before and after the witness runs, so a witness replay leaves no state behind in Zone 3.
- Findings were the same for baseline and witness (`KB-CANARY-EXFIL`, `SB-INSTALL-FAILED`), because the baseline phase plan already runs an install phase with `CI` set. The witness output differs from the baseline in the trigger binding and graph, not in findings.

**Not exercised: the node half.** This covers `CREG_WITNESS_REPLAY=shadow`, `POST /v1/operator/witness-replay`, guard persistence and bogus-witness recording. It needs a running creg-node, which probes its L1 chain at startup, plus:

- a committed package;
- signed consensus parameters;
- a signed `TriggerWitnessV1`;
- an IPFS artifact.

None of that is available offline here, and it would need a validator key, which the test host must not hold.

"Shadow mode never changes consensus" therefore rests on the code (`crates/node/src/witness_replay.rs`: the report never feeds a vote, a proposal or a status change) and its unit tests. Those tests were not run in this session.

## Waived gates

- **P3-08 two-week live shadow soak:** waived by the operator. Not run. A 30-minute smoke is not equivalent. P4-06 must not be promoted beyond shadow on the strength of this evidence.

## Remaining risks and open items

1. **v2 compose cannot start on a clean host:** IPC volume ownership (4a).
2. **Cross-zone Unix IPC is refused by design:** `0600` sockets plus an own-UID allowlist (4a).
3. **Zone 3 cannot execute packages under the committed profile:** Docker `/proc` masks (4b). It fails closed, with `SB-ENGINE-FAILED` / `SB-NOT-EXECUTED` and no verdict from package behaviour.
4. **P4-06 node half not exercised live** (section 5).
5. **The pip fix is verified at stage level only.** No full image was built at `ac29b22`. Images built from it will carry a new pip digest and different binaries from the `07ff4ff` images.
6. **Stale rootfs after an upgrade.** `creg_rootfs` is a named volume filled by copy-up only while empty, so after an image upgrade it keeps the old rootfs. Per the code, the on-disk manifest then no longer matches the one compiled into the new binary, and runs are refused until the volume is removed. Not tested live.
7. **Legacy-builder bundles are not interchangeable with BuildKit bundles.** Each legacy tree has 3 extra files (`image-build/manifest-fix-legacy.json` against `-fix-buildkit.json`). Each manifest is self-consistent, but legacy and BuildKit bundles hash differently. The likely cause is the `/etc/hostname`, `/etc/hosts` and `/etc/resolv.conf` mount points; unconfirmed.
8. **apk drift.** `apk add` packages in the rootfs stages are not version-pinned, so the rootfs digests will drift as the Alpine repositories update, even with digest-pinned base images.

## Layout

```text
README.md                         this file
zone3_probe.py                    Zone IPC v2 probe (stdlib only)
harness/                          exact test-host scripts used for this evidence (not deployment scripts)
  repro-bundle.sh                 clean-cache rootfs-bundle repro, both builders
  full-build.sh                   clean creg-sandboxd build, then consensusd
  p4-live.sh                      live checks (run-4 version; includes the labelled test-host deviations)
  nsjail-diag.sh                  /proc diagnosis inside the live container
  pip-determinism.sh              rootfs-pip stage determinism check
image-build/                      repro summary, full-build summary, manifests, pip determinism
run2-committed-ipc-workaround-undone/   copy-up evidence
run3-committed-profile/           committed profile: checks.jsonl, run-log.txt, raw/ (incl. 08* diagnosis)
run4-test-host-systempaths-unconfined/  test-host /proc override: checks.jsonl, run-log.txt, raw/
```

Host names and home paths in the copied files are replaced with `test-box` and `~/`.

The repository's `.gitignore` excludes `build/`, `*.log` and `*.log.*`, so the copied evidence is renamed. The harness's `build/` directory is `image-build/` here. Every `<name>.log` is stored as `<name>-log.txt`. For example, `raw/01d-sandboxd-startup.log` in `checks.jsonl` is `raw/01d-sandboxd-startup-log.txt` on disk. The file contents are unchanged. In run 3, the full logs were captured at teardown, so `90-`/`91-` carry `-at-teardown`.
