# Ops Hardening Runbook (P3)

Operational hardening for the CREG testnet: monitoring/alerting, disaster
recovery, hot-key management, and edge protection. Several items are GCP
deployment actions; this runbook records what exists, what to run, and what
is still gated on infra/quota.

---

## 1. Monitoring & alerting

The node exposes Prometheus metrics at `GET /metrics`
(`crates/node/src/metrics.rs`). Key series:

| Metric | Meaning |
|--------|---------|
| `creg_chain_tip_height` | L2 tip height (liveness) |
| `creg_active_validators` | validators eligible for PBFT (status online/self) |
| `creg_validator_set_total` | total validators in the set |
| `creg_reorg_events_total` | L2 reorgs recorded (windowed) |
| `creg_validator_set_sync_state_code` | 0 disabled · 1 syncing · 2 reorg-replaying · 3 degraded · 4 synced |
| `creg_validator_set_sync_has_error` | 1 when L1 sync has an error |
| `creg_bridge_anchor_count` | L2→L1 checkpoints committed |
| `creg_bridge_last_anchor_eth_block` | L1 block of the most recent anchor |
| `creg_bridge_finalized_l1_block` | most recent finalized L1 block seen by the bridge |
| `creg_sandbox_dev_bypass` | 1 when `CREG_DEV_SANDBOX=true` (must be 0 on public validators, MAL-001) |
| `creg_sandbox_isolated` | 1 when nsjail/gVisor/Docker isolation is active |

### Wire it up
1. Add a scrape job labelled `creg-node` pointing at each GCP observer's
   `/metrics`. Independent validator operators must run their own scrape and
   alerting; the GCP Prometheus instance must not be treated as validator
   custody or availability evidence.
2. Load the alert rules: `testnet/monitoring/creg-alerts.yml` via
   `rule_files:` in `prometheus.yml`.
3. Point Alertmanager at your channel. For GCP, run
   `testnet/gcp/setup-alert-receiver.ps1` (default: **ntfy** mobile push). It stores
   sensitive values in **GCP Secret Manager** and keeps only secret *names* in
   `testnet/gcp/hosting.env` (see `hosting.env.example`):
   - `GCP_ALERT_NTFY_TOPIC_SECRET` + `GCP_ALERT_NTFY_SERVER` — ntfy.sh push (no Slack)
   - `GCP_ALERT_SLACK_WEBHOOK_SECRET` — Slack incoming webhook
   - `GCP_ALERT_WEBHOOK_SECRET` — Discord / Google Chat / custom webhook
   - `GCP_ALERT_EMAIL_TO` + `GCP_ALERT_SMTP_*` — email via SMTP
   - `GCP_ALERT_PAGERDUTY_SECRET` — optional PagerDuty Events API v2 key
   Enable `secretmanager.googleapis.com` on the testnet project before first use.
   `deploy-monitoring.ps1` reads secrets via `_GcpSecret.ps1`, generates
   `testnet/monitoring/alertmanager-gcp.yml` (gitignored; template in
   `alertmanager-gcp.yml.example`).
4. **GCP testnet (edge VM):** run `testnet/gcp/deploy-monitoring.ps1` to
   generate `testnet/monitoring/prometheus-gcp.yml`, sync to `creg-testnet-vm`,
   and start `testnet/monitoring/docker-compose.monitoring.yml`. Verify with
   `testnet/gcp/verify-monitoring.ps1`. Prometheus listens on `127.0.0.1:9090`
   on the edge VM (use IAP SSH port-forward to browse).

### R9.1 public metrics-history notes (2026-12-22)

- Public edge `/metrics` intentionally stays **404** (ADR-019 ECA-39); do not
  proxy raw node metrics through the edge. Public observation uses
  `GET /v1/public/metrics/history?range={5m,30m,1h,6h,24h,7d}`.
- The history handler reads Prometheus through `CREG_PROMETHEUS_URL`. On R9.1
  the public API node points it at an edge-internal `/prom-internal/*` query
  path allowlisted to that node's source address only (404 from every other
  client). The edge Prometheus scrapes the public API node's authenticated
  `/metrics` with a root-only token file and attaches labels `chain_id`,
  `network_genesis_hash` (the signed-spec commitment, lowercase, no `0x`), and
  `metrics_source="explorer-primary"`. Without those labels the history
  endpoint returns 503/empty even when Prometheus is reachable.
- Validator `CREG_P2P_SEEDS` entries must include `/p2p/<peer_id>`. Bare
  `/ip4/<ip>/tcp/9001` seeds cause the 10 s re-dial loop to redial connected
  peers and flood `P2P Outgoing connection error` logs (see the 2026-12-22 R9.1
  network audit, §11).

### Alerts (see `creg-alerts.yml`)
Node down, block production stalled (15m), PBFT quorum at risk
(`active_validators < 2`), L2 reorg observed, L1 sync degraded/errored/reorg-
churning, bridge L1 stalled (no finalized block in 1h), and **MAL-001 sandbox**
(`CregSandboxDevBypass`, `CregSandboxNotIsolated`).

### Faucet / relayer balances
These run as separate services and are **not** in the node metrics. Options:
- Run faucet/relayer with their own metrics and add the commented rules in
  `creg-alerts.yml`, or
- Add a blackbox balance probe (a small scheduled job calling `eth_getBalance`
  on the faucet/relayer/bridge hot wallets and exporting a gauge), then alert
  when a wallet drops below the gas/drip floor.

---

## 2. Disaster recovery (single-zone GCP)

Authoritative validator state lives in each independent operator's
`CREG_DATA_DIR`; GCP does not snapshot validator disks or keys. The GCP backup
script covers the public edge and optional Sepolia RPC disks:

| External-validator file | Produced by |
|------|-------------|
| `chain.rocksdb/` | block + package store (the chain) |
| `validator-set-sync.cursor.json` | L1 sync cursor |
| `bridge_anchors.json` | L2→L1 checkpoint journal |
| `validator-registrations.json` | gossiped validator identities |
| `validator-set-history.json` | height-indexed validator sets (ISSUE-050) |
| `pending_pool.json` | pre-consensus mempool |

Each validator operator must back up these files under their own custody. Losing
one operator's disk means rebuilding from the signed checkpoint and peers; it
does not require or permit restoring validator state into GCP.

### Backup
- On-demand / Windows operator: `testnet/gcp/backup-vm-disks.ps1`
  (snapshots the edge/Geth public-service disks; `-Prune -RetentionDays N` to
  age out old snapshots).
- Preferred for continuous protection: a GCP **resource snapshot schedule**
  attached to the disks (daily, 14-day retention, multi-region storage). The
  script covers on-demand and ad-hoc; the schedule covers unattended.

### Restore GCP public services
1. `gcloud compute snapshots list --filter labels.app=creg-testnet`.
2. Create a disk from the snapshot — **in the target zone** (can differ from
   the original for zonal-outage recovery):
   `gcloud compute disks create creg-edge-restore --source-snapshot <snap> --zone <zone>`.
3. Create/replace the VM using the restored disk (or detach the bad disk and
   attach the restored one), keeping the same `CREG_DATA_DIR` mount path.
4. Restore only edge/spec/IPFS or optional Geth service data. Rebuild observers
   from the approved image and signed checkpoint; do not restore validator keys.
5. Verify: `hosting-301-verify.ps1`, `verify-sepolia-rpc-endpoints.ps1`, and
   observer `/v1/health`. Independent operators verify validator continuity.

### Multi-zone
The deployment is single-zone (`us-central1-a`). Until true multi-zone HA
(independent validators in separate zones — see
`docs/L1_L2_HARDENING.md` validator-split runbook), the snapshot→restore-in-
another-zone path above is the zonal-outage recovery mechanism. RTO is bounded
by snapshot age + VM bring-up.

---

## 3. Hot-key management (KMS / Vault)

Vault support is **already implemented** in the `chain_registry_secrets` crate:
- `CREG_SECRETS_BACKEND=vault` switches bridge / faucet / relayer / validator
  hot keys from env vars to HashiCorp Vault KV v2 (`HotKeyRole`).
- `validate_production_secrets_policy` rejects the env backend off-testnet, and
  services log a warning when a hot key is sourced from env (`warn_hot_key_if_env`).

### Migration steps
1. Stand up Vault (or a Vault-compatible KMS) reachable from the VMs.
2. Store each hot key at its role path (see `HotKeyRole::default_vault_path` /
   the `*_VAULT_PATH` env overrides): bridge, faucet, relayer, validator Ed25519.
3. Set `CREG_SECRETS_BACKEND=vault` + Vault auth env (`VAULT_*`) on each
   service; remove the plaintext `*_PRIVATE_KEY` / `CREG_*_KEY` env vars.
4. Restart services; confirm no "hot key from env" warnings remain.

### Governance / deployer keys
These are **deploy-time** signers, not runtime node hot keys. Keep them off the
servers entirely: hardware wallet or an offline signer, and raise
`GOVERNANCE_THRESHOLD >= 2` with independent signers (the deploy script now
warns at threshold 1). See `docs/CONTRACT_FIXES_REDEPLOY_PLAN.md`.

---

## 4. Edge protection (Cloud Armor) & WAF

Scripts already exist:
- `testnet/gcp/request-cloud-armor-quota.ps1` — request the Cloud Armor quota.
- `testnet/gcp/setup-cloud-armor.ps1` — create the security policy + rules and
  attach it to the global HTTPS LB backend.

**Status:** blocked on the Cloud Armor quota grant (per
`docs/archive/L2_PUBLIC_ALPHA_GATE_STATUS.md`). Once granted: run the quota script, then the
setup script, then verify the policy is attached to the `api.*` LB backend.
Until then the public edge relies on Caddy/nginx rate limits and the node's own
P2P/REST rate limiting.

---

## 5. Zone 3 sandbox deployment hardening (P4-03 / P4-04)

The four-zone validator deployment, `docker-compose.validator-v2.yml`, runs
`creg-gateway` (Zone 1), `creg-consensusd` (Zone 2), `creg-sandboxd` (Zone 3)
and `creg-agent-runner` (Zone 4). Zone 3 is unprivileged and is the only service
that executes package code.

### Host prerequisites

| Check | Requirement | Why |
| --- | --- | --- |
| Kernel | >= 5.15 | user namespaces, cgroup v2, seccomp-bpf |
| cgroup | v2 unified hierarchy | per-run CPU/memory/PID backstops |
| User namespaces | enabled (`user.max_user_namespaces > 0`) | nsjail creates its own user/mount/PID/net namespaces |
| `apparmor_restrict_unprivileged_userns` | `0`, or the custom AppArmor profile loaded | Ubuntu >= 23.10 restricts unprivileged userns |
| AppArmor | optional on Docker Desktop; recommended on Ubuntu/Debian | `mount` + `userns` permissions for nsjail |
| Docker | Linux containers, seccomp enabled | seccomp profile + `no-new-privileges` |
| `/dev/kvm` | only with the Firecracker override | Tier 1 microVM backend; the default nsjail deployment does not use KVM |

Run the checks before deploying; they use no credentials and start nothing:

```bash
./scripts/sandbox/verify-host-matrix.sh            # Linux / WSL2 / GCP
./scripts/sandbox/verify-host-matrix.sh --json     # evidence report
powershell -File scripts/sandbox/verify-host-matrix.ps1  # Windows Docker Desktop
python scripts/sandbox/verify-zone3-profiles.py    # static profiles/compose/launch
```

### Load the AppArmor profile (Ubuntu/Debian hosts)

```bash
sudo apparmor_parser -r -W config/sandbox/zone3-apparmor.profile
aa-status | grep creg-zone3-sandbox
```

If the host has no AppArmor (Docker Desktop, some minimal clouds), set
`CREG_SANDBOX_APPARMOR_PROFILE=unconfined` for the compose invocation. The
seccomp profile, user namespace, read-only rootfs, dropped capabilities and
`network_mode: none` remain in force.

Ubuntu 22.04 ships AppArmor 3.x, whose parser rejects the `userns,` rule. Use
`CREG_SANDBOX_APPARMOR_PROFILE=unconfined` there (unprivileged user namespaces
are unrestricted by default on 22.04) or deploy on Ubuntu 24.04 / AppArmor 4.x.
`verify-host-matrix.sh` reports this as an `apparmor-parser` failure rather
than letting the container fail at start.

### Start the four-zone deployment

```bash
cd chain-registry
# Compose interpolates the seccomp path on the Docker client host; an absolute
# path avoids daemon-side cwd differences.
export CREG_SANDBOX_DOCKER_SECCOMP="$PWD/config/sandbox/zone3-docker-seccomp.json"
docker compose -f docker-compose.validator-v2.yml up -d --build
docker compose -f docker-compose.validator-v2.yml ps
```

Firecracker Tier 1 is opt-in because the base compose does not require
`/dev/kvm`. On a KVM-capable host add the override:

```bash
CREG_SANDBOX_ENGINE=firecracker \
  docker compose -f docker-compose.validator-v2.yml \
    -f docker-compose.validator-v2.firecracker.yml up -d
```

`sandboxd` runs as host UID/GID `200000:200000`, inside the dedicated
`200000..265535` range. nsjail maps the guest (`99999`) to that UID with its
default one-line map, so `cap_drop: ALL` and `no-new-privileges:true` stay in
place. The custom seccomp profile adds only the namespace/mount syscalls nsjail
needs; `bpf`, `keyctl`, `io_uring` and module syscalls remain blocked.

### UID mapping and rollback

`CREG_SANDBOX_UID_MAP` controls the policy:

| Value | Behaviour | Use |
| --- | --- | --- |
| `auto` (default) | Use 200000+ when the daemon is already in the range or `newuidmap` is usable; otherwise warn and fall back to the daemon UID | normal operators |
| `require` (`1`/`true`) | Fail startup if the dedicated mapping cannot be established | public validators |
| `off` (`0`/`false`) | Run the jail as the daemon UID (rollback) | incident rollback / incompatible host |

Rollback without changing files. The zones' Unix sockets live on the shared
`creg_zone_ipc` volume, whose directory is sticky (`3770 root:creg-ipc`), and
consensusd and the agent runner pin sandboxd's UID through
`CREG_ZONE_IPC_SERVER_UIDS=sandbox=${CREG_SANDBOX_UID}`. A UID change therefore
restarts all four zones on a fresh IPC volume. Recreating only `creg-sandboxd`
fails: sandboxd refuses to replace the old UID's socket, and the other zones
would still expect UID 200000.

```bash
docker compose -f docker-compose.validator-v2.yml down   # containers only; volumes are kept
docker volume rm <project>_creg_zone_ipc                  # the IPC socket volume only
# Disable newuidmap policy and return the daemon to UID 10003 (the image's
# original sandbox principal); the inbox group is retained in compose.
CREG_SANDBOX_UID_MAP=off CREG_SANDBOX_UID=10003 CREG_SANDBOX_GID=10003 \
  docker compose -f docker-compose.validator-v2.yml up -d
```

`<project>` is the compose project name (`docker compose ls`). Do not use
`down -v` here: it also deletes `creg_chain_data`, `creg_rootfs` and
`creg_sandbox_inbox`. Return to the default UID with the same three commands
without the variables. P4 run 5 checked the outcome on a disposable host:
sandboxd up as UID 10003, consensusd pinning `sandbox=10003`, and every socket
re-created (`sandbox-evidence/2026-12-05-p4-live/run5-committed-4a-4b/`).

To use the optional `newuidmap` path instead of the high-UID container, run
sandboxd as `10003`, add `cap_add: [SETUID, SETGID]`, set
`no-new-privileges:false` (setuid newuidmap cannot work with it), and set
`CREG_SANDBOX_UID_MAP=require`. The shipped default is safer and needs neither.

### Verify the running deployment (no keys, no package execution)

```bash
docker compose -f docker-compose.validator-v2.yml config >/tmp/creg-compose.yml
grep -A8 'creg-sandboxd:' /tmp/creg-compose.yml
SANDBOX_ID="$(docker compose -f docker-compose.validator-v2.yml ps -q creg-sandboxd)"
docker inspect "$SANDBOX_ID" --format \
  '{{.HostConfig.Privileged}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{.HostConfig.MaskedPaths}}'
docker logs "$SANDBOX_ID" --tail 50 | grep -E 'sandbox UID isolation|network'
```

Expected: `false true [ALL] [no-new-privileges:true seccomp=... apparmor=...] []`.
The empty `MaskedPaths` comes from `systempaths=unconfined`, which only
`creg-sandboxd` may set (P4 4b); every other service keeps Docker's masks. Also
expect a `sandbox UID isolation` line naming UID 200000, and no validator, Vault
or LLM keys in the sandboxd environment (`docker inspect --format '{{json .Config.Env}}'`
must not contain `CREG_VALIDATOR_KEY`, `VAULT_TOKEN` or LLM API keys; sandboxd
refuses to start if it does). sandboxd does receive the shared
`CREG_ZONE_IPC_TOKEN`, as every zone does today, which is why the kernel-attested
peer UID rather than the token separates the zones.

### Still requires a live host

Static checks cannot prove these; record evidence from each host type:

- nsjail actually starts inside the container under the custom seccomp/AppArmor
  profile and the per-run `--uid_mapping`/high-UID mode (kernel enforcement).
- The self-test and benign/malicious package corpora pass on Docker
  Desktop/WSL2, the GCP image and stock Ubuntu 24.04.
- The shared inbox volume ownership (`10002:200000`, mode `2770`) survives
  volume creation and upgrades from an older deployment.
- Zone IPC peer-UID authorization between the four containers. Each server
  admits only the caller UIDs in `CREG_ZONE_IPC_PEER_UIDS`, and each client pins
  the server's UID through `CREG_ZONE_IPC_SERVER_UIDS`. Verified once on a
  disposable Ubuntu 24.04 host
  (`sandbox-evidence/2026-12-05-p4-live/run5-committed-4a-4b/`); Docker
  Desktop/WSL2 and the GCP image still need a run, and the `#[cfg(unix)]` socket
  tests in `crates/zone-ipc` have not yet run on Linux.
- The jail cannot read sandboxd's environment (including `CREG_ZONE_IPC_TOKEN`)
  or see its processes. Not yet shown: the run-5 in-jail probe listed no PIDs
  at all, so its negative environment check is not conclusive.
- `/dev/kvm` access if Firecracker Tier 1 is enabled.

---

## 6. Assurance backlog (process, not code)

- **SEC-401 external audit:** outreach prepared; not yet executed. Must precede
  any mainnet-beta. Contracts are unaudited (incident runbook assumes this).
- **IPFS pin check vs. real packages:** the pin gate currently passes vacuously
  (`total_packages: 0`). Publish real packages on the testnet and re-run
  `run-ipfs-pin-check.ps1` so the pin pipeline is exercised against real CIDs.

---

## Quick verification checklist
- Prometheus scrapes `creg-node`; `creg-alerts.yml` loaded; a test alert fires.
- `backup-vm-disks.ps1` produces snapshots; a restore has been rehearsed once.
- No "hot key from env" warnings in production service logs.
- Cloud Armor policy attached (once quota granted).
- Zone 3 host matrix passes on each host type; `python scripts/sandbox/verify-zone3-profiles.py`
  and `python scripts/sandbox/test_verify_zone3_profiles.py` pass locally (no CI workflow runs them yet).
- SEC-401 scheduled; IPFS pin check run against real packages.
