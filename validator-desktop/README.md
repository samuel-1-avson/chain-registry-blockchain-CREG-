# CREG Validator Console (Desktop GUI)

Native Tauri v2 + React/TypeScript operator desktop application for the CREG four-zone validator node (`creg-gateway`, `creg-consensusd`, `creg-sandboxd`, `creg-agent-runner`).

## Features
- **R9.1 onboarding:** **Zones & Runtime → Run R9.1 candidate preflight** verifies the signed chain spec, compares the public API's self-reported stats to the expected network, and lists prerequisites. It does not start a validator, open a wallet, or request admission. Use a supported Linux host and follow the [R9.1 operator runbook](../docs/VALIDATOR_ONBOARDING_R9.md) for incumbent approval.
- **R9.1 candidate profile** — In Zones & Runtime, enter the name of an existing local profile under `~/.creg/validators` and an absolute path to its separate owner-only passphrase file. Choose **Manage** to verify the node, wallet, network and signing fingerprints through the bundled CLI. Only the verified name is remembered. **Export public enrollment** writes a new public JSON file in Downloads. Use the CLI to add agreed stake and endpoint fields. The panel does not create profiles, move keys or connect to remote Docker.
- **Local runtime** — Windows supports profile verification and export. A prepared Linux x86_64 signing host also offers **Start observer** or **Stop this container** after inspection. Refresh with **Manage** before acting. Stop targets the inspected ID. A restart requires explicit unlock and creates a fresh container over the same data. Follow the [operator setup and recovery steps](../docs/VALIDATOR_ONBOARDING_R9.md#run-the-encrypted-profile-on-one-linux-host). Coordinate stops with incumbents. Local role alone cannot establish admission or a finalized vote.
- **Legacy R7 operation:** **Zones & Runtime** lists older R7 containers separately. Use **Manage legacy R7 validator** to open the legacy wallet flow for a verified running R7 node, or **Logs** for that container's `docker logs`. This does not enroll a validator on R9.1.
- **Admission status with provenance:** each row shows one coherent snapshot from the local node or the public observer (whichever is at the later finalized height), with its source, chain height and age. A Sepolia transaction's hash, status and block always come from one record. Empty applicant lists, endpoints that do not expose admission status, unreachable sources, identity conflicts and stale snapshots each have their own state. Health refreshes every 15 s; admission every 60 s or on **Refresh admission**.
- **Node selection:** **Settings → Verified R7 node** remembers the selected endpoint for monitoring and evidence queries.
- **Advanced four-zone runtime:** select a target first. A Docker Compose target pins the Docker context, project and expected services; a native target must be `creg-node-supervisor`. Status (with per-service readiness), **Start**, **Stop** (keeps containers), **Tear down…** (`docker compose down`, after confirmation) and logs apply only to the selected target. The supervisor publishes `supervisor-status.json` next to the operator key bundle, so the console reattaches after a restart and can request a graceful stop.
- **Four-Zone Diagnostics (`zone-ipc`):** Reuses `zone_ipc::OperatorIpcKeyBundleV1` (`ZoneId::Operator`) to probe Gateway, Consensus, Sandbox, and Agent Runner capabilities without ever exposing signing or API keys.
- **AI Config & Probing (`ai-config`):** load `validator-ai.toml` before editing; saves require the loaded revision (concurrent changes are reported), a missing file is written only with **Create new file**, and drafts survive tab changes. **Check loaded revision** compares the file with the revision the running Zone 4 agent loaded at startup.
- **Logs & Live SSE v2 Feed:** per-target logs, and an SSE client with explicit connecting / connected / live / retrying / failed states, replay deduplication and a read watchdog.
- **Evidence & Quarantine Inspector (`registry-view`):** the quarantine queue names its source and clock. Time remaining counts down only from the indexer's clock and is marked stale after five minutes; the node fallback shows the expiry time with an explicitly labeled workstation estimate. Package v4 status, evidence history, witnesses (server-reported verification, with the local `creg evidence verify-witness` command) and committee diversity per epoch.
- **About:** **Settings → About this console** shows the release, source revision, toolchain and the bundled CLI version, and copies a redacted diagnostics snapshot.

## Development (Windows PowerShell)

The desktop management action looks for an existing key at
`%USERPROFILE%\.creg-validator-<node-id>\validator.key`. For a node with a
different key location, run `creg validator onboard --legacy-r7 --node-url <r7-node-origin> --manage-existing --node-id <node-id> --local-node-url <url> --key-file <path>`.

```powershell
cd validator-desktop
npm ci
npm run lint
npm test
npm run tauri:dev
```

`npm test` runs the display-model tests with Node's built-in runner (Node 22.18 or later).
Rust tests: `cargo test --locked --all-targets` in `src-tauri` after loading the Visual Studio C++ environment.

## Release (Windows)

`scripts/release-windows.mjs` is the single entry point for CI (`.github/workflows/release-desktop.yml`) and workstations. From a clean checkout of a tag:

```powershell
cd validator-desktop
node scripts/release-windows.mjs --version v0.4.12-testnet --require-signing
```

It checks the toolchain pinned in `release-toolchain.json` and `.node-version`, builds the CREG CLI from the same revision with the same version, stages it as the Tauri sidecar (installed next to the console as `creg.exe`), runs the checks, builds the NSIS and MSI installers and a portable zip, confirms that the built console reports the expected revision and a matching CLI (`creg-validator-desktop.exe --build-info <file>`), verifies Authenticode signatures, and writes `SHA256SUMS` and `DESKTOP-RELEASE-MANIFEST.json` to `release/<tag>/`.

`build.cmd` loads the Visual Studio C++ tools and runs the same script; without arguments it makes an unsigned trial build of the working tree.

Signing needs a code-signing certificate whose SHA-1 thumbprint is in `CREG_SIGN_CERT_THUMBPRINT` (see `scripts/sign-windows.cmd`). Without it the release is marked unsigned, and `--require-signing` fails.

`scripts/smoke-install.ps1` performs the clean-install and upgrade checks. It installs software, so run it only on a disposable runner, Windows Sandbox or VM.
