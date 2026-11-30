#!/usr/bin/env node
// Reproducible Windows release of the CREG Validator Console and its matching
// CREG CLI (Validator Desktop audit findings 1, 20 and 23).
//
// One entry point for CI and workstations:
//   node scripts/release-windows.mjs --version v0.4.12-testnet [options]
//
// It verifies the pinned toolchain and a clean checkout, builds the CLI from
// the same revision, stages it as the Tauri sidecar, runs the frontend and
// Rust checks, builds the NSIS and MSI installers plus a portable zip, checks
// that the built console reports the expected revision and CLI version,
// verifies Authenticode signatures, and writes SHA256SUMS and a manifest.
//
// Options:
//   --version <tag>       Release tag (required). Embedded in the console and CLI.
//   --out <dir>           Output directory (default: validator-desktop/release/<tag>).
//   --allow-dirty         Permit uncommitted changes (local trial builds only).
//   --allow-toolchain-drift  Warn instead of failing on Node/Rust version mismatch.
//   --require-signing     Fail unless every artifact has a valid Authenticode signature.
//   --skip-npm-ci         Reuse the existing node_modules instead of `npm ci`.
//   --skip-tests          Skip npm test and cargo test (not for publishing).
//   --cli-exe <path>      Use a prebuilt creg.exe instead of building it.
//
// Signing (optional; required with --require-signing):
//   CREG_SIGN_CERT_THUMBPRINT  SHA-1 thumbprint of a code-signing certificate in
//                              the CurrentUser\My or LocalMachine\My store.
//   CREG_SIGN_TIMESTAMP_URL    RFC 3161 timestamp server (default DigiCert).
//   CREG_SIGNTOOL              Path to signtool.exe (default: found via the SDK).

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const desktopDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(desktopDir, "..");
const tauriDir = join(desktopDir, "src-tauri");
const chainDir = join(repoRoot, "chain-registry");
const toolchain = JSON.parse(readFileSync(join(desktopDir, "release-toolchain.json"), "utf8"));

function parseArgs(argv) {
  const opts = { flags: new Set() };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (["--version", "--out", "--cli-exe"].includes(arg)) opts[arg.slice(2)] = argv[++i];
    else if (arg.startsWith("--")) opts.flags.add(arg.slice(2));
    else throw new Error(`unexpected argument ${arg}`);
  }
  return opts;
}

function log(step) {
  console.log(`\n== ${step}`);
}

function run(cmd, args, { cwd = desktopDir, env = {}, capture = false, shell = false } = {}) {
  const res = spawnSync(cmd, args, {
    cwd,
    env: { ...process.env, ...env },
    stdio: capture ? ["ignore", "pipe", "pipe"] : "inherit",
    encoding: "utf8",
    shell,
    windowsHide: true,
  });
  if (res.error) throw new Error(`${cmd} could not start: ${res.error.message}`);
  if (res.status !== 0) {
    const detail = capture ? `\n${(res.stderr || res.stdout || "").trim()}` : "";
    throw new Error(`${cmd} ${args.join(" ")} exited with ${res.status}${detail}`);
  }
  return capture ? res.stdout.trim() : "";
}

function cmdQuote(arg) {
  if (/^[\w.:\\\/=@+-]+$/.test(arg)) return arg;
  if (arg.includes('"')) throw new Error(`refusing to pass an argument containing a quote: ${arg}`);
  return `"${arg}"`;
}

function npm(args, env = {}) {
  if (process.platform !== "win32") return run("npm", args, { env });
  // npm is a .cmd shim on Windows, which Node only starts through a shell.
  // Pass one quoted command line rather than an argument list with shell: true.
  return run(["npm", ...args.map(cmdQuote)].join(" "), [], { shell: true, env });
}

function sha256(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function authenticode(path) {
  const script = `(Get-AuthenticodeSignature -LiteralPath '${path.replaceAll("'", "''")}').Status`;
  try {
    return run("powershell", ["-NoProfile", "-NonInteractive", "-Command", script], { capture: true });
  } catch (err) {
    return `unknown (${err.message.split("\n")[0]})`;
  }
}

function findSigntool() {
  if (process.env.CREG_SIGNTOOL) return process.env.CREG_SIGNTOOL;
  const kits = "C:\\Program Files (x86)\\Windows Kits\\10\\bin";
  if (!existsSync(kits)) return null;
  const versions = readdirSync(kits).filter((d) => /^10\./.test(d)).sort().reverse();
  for (const v of versions) {
    const candidate = join(kits, v, "x64", "signtool.exe");
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (process.platform !== "win32") throw new Error("the Windows release must run on Windows");
  const version = opts.version;
  if (!version || !/^v\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error("--version vMAJOR.MINOR.PATCH[-suffix] is required");
  }
  const bareVersion = version.slice(1);
  const strictToolchain = !opts.flags.has("allow-toolchain-drift");
  const outDir = resolve(opts.out ?? join(desktopDir, "release", version));

  log("Source revision");
  const revision = run("git", ["rev-parse", "HEAD"], { capture: true, cwd: repoRoot });
  const dirtyOutput = run("git", ["status", "--porcelain", "--untracked-files=no"], { capture: true, cwd: repoRoot });
  const dirty = dirtyOutput.length > 0;
  console.log(`revision ${revision}${dirty ? " (dirty)" : ""}`);
  if (dirty && !opts.flags.has("allow-dirty")) {
    throw new Error("the checkout has uncommitted changes; commit them or pass --allow-dirty for a trial build");
  }

  log("Toolchain");
  const nodeVersion = process.versions.node;
  const rustc = run("rustc", ["--version"], { capture: true });
  const host = run("rustc", ["-vV"], { capture: true }).match(/^host: (.+)$/m)?.[1];
  const drift = [];
  if (nodeVersion !== toolchain.node) drift.push(`Node ${nodeVersion} (pinned ${toolchain.node})`);
  if (!rustc.startsWith(`rustc ${toolchain.rust} `)) drift.push(`${rustc} (pinned ${toolchain.rust})`);
  if (host !== toolchain.target) drift.push(`host ${host} (pinned ${toolchain.target})`);
  console.log(`node ${nodeVersion}; ${rustc}; host ${host}`);
  if (drift.length > 0) {
    const message = `toolchain differs from release-toolchain.json: ${drift.join("; ")}`;
    if (strictToolchain) throw new Error(message);
    console.warn(`WARNING: ${message}`);
  }

  const sourceDateEpoch = run("git", ["log", "-1", "--pretty=%ct"], { capture: true, cwd: repoRoot });
  const buildEnv = {
    CREG_RELEASE_VERSION: version,
    CREG_BUILD_REVISION: revision,
    CREG_BUILD_DIRTY: String(dirty),
    SOURCE_DATE_EPOCH: sourceDateEpoch,
    CARGO_INCREMENTAL: "0",
  };

  log("CREG CLI");
  let cliExe = opts["cli-exe"] ? resolve(opts["cli-exe"]) : null;
  if (!cliExe) {
    run(
      "cargo",
      ["build", "--locked", "--release", "--package", "chain-registry-cli", "--bin", "creg", "--features", toolchain.cli_features],
      { cwd: chainDir, env: buildEnv },
    );
    const targetDir = process.env.CARGO_TARGET_DIR ?? join(chainDir, "target");
    cliExe = join(targetDir, "release", "creg.exe");
  }
  const cliVersion = run(cliExe, ["--version"], { capture: true });
  if (cliVersion !== `creg ${bareVersion}`) {
    throw new Error(`${cliExe} reports '${cliVersion}', expected 'creg ${bareVersion}'`);
  }
  console.log(`${cliExe}: ${cliVersion}`);

  const binariesDir = join(tauriDir, "binaries");
  mkdirSync(binariesDir, { recursive: true });
  const sidecar = join(binariesDir, `creg-${host}.exe`);
  copyFileSync(cliExe, sidecar);

  const thumbprint = process.env.CREG_SIGN_THUMBPRINT ?? process.env.CREG_SIGN_CERT_THUMBPRINT;
  const signing = Boolean(thumbprint);
  const requireSigning = opts.flags.has("require-signing");
  if (requireSigning && !signing) {
    throw new Error("--require-signing needs CREG_SIGN_CERT_THUMBPRINT (see scripts/sign-windows.cmd)");
  }
  // The installers carry the release version. MSI accepts only a numeric
  // MAJOR.MINOR.PATCH, so WiX gets the numeric core of the tag.
  const numericVersion = bareVersion.match(/^\d+\.\d+\.\d+/)[0];
  let overlay = {
    version: bareVersion,
    bundle: {
      targets: ["nsis", "msi"],
      externalBin: ["binaries/creg"],
      windows: { wix: { version: numericVersion } },
    },
  };
  if (signing) {
    const signtool = findSigntool();
    if (!signtool) throw new Error("signtool.exe not found; install the Windows SDK or set CREG_SIGNTOOL");
    const signScript = join(desktopDir, "scripts", "sign-windows.cmd");
    const signEnv = { CREG_SIGNTOOL: signtool, CREG_SIGN_CERT_THUMBPRINT: thumbprint };
    Object.assign(buildEnv, signEnv);
    log("Sign CLI sidecar");
    run("cmd", ["/D", "/C", signScript, sidecar], { env: signEnv });
    overlay.bundle.windows.signCommand = { cmd: "cmd", args: ["/D", "/C", signScript, "%1"] };
  }
  const overlayPath = join(tauriDir, "tauri.release.generated.json");
  writeFileSync(overlayPath, JSON.stringify(overlay, null, 2) + "\n");

  log("Frontend dependencies and checks");
  if (!opts.flags.has("skip-npm-ci")) npm(["ci"]);
  npm(["run", "lint"]);
  if (!opts.flags.has("skip-tests")) npm(["test"]);

  if (!opts.flags.has("skip-tests")) {
    log("Rust checks");
    run("cargo", ["fmt", "--check"], { cwd: tauriDir });
    run("cargo", ["test", "--locked", "--all-targets"], { cwd: tauriDir, env: buildEnv });
  }

  const tauriTarget = process.env.CARGO_TARGET_DIR ?? join(tauriDir, "target");
  const releaseBin = join(tauriTarget, "release");
  const bundleDir = join(releaseBin, "bundle");
  // Only this build's installers may be collected.
  rmSync(bundleDir, { recursive: true, force: true });

  log("Tauri bundle");
  // Arguments after the second `--` go to cargo: build exactly the lockfile.
  npm(["run", "tauri", "--", "build", "--config", overlayPath, "--", "--locked"], buildEnv);

  log("Collect artifacts");
  const consoleExe = join(releaseBin, "creg-validator-desktop.exe");
  if (!existsSync(consoleExe)) throw new Error(`missing ${consoleExe}`);
  const installers = [];
  for (const [kind, suffix] of [["nsis", "-setup.exe"], ["msi", ".msi"]]) {
    const dir = join(bundleDir, kind);
    if (!existsSync(dir)) throw new Error(`missing ${kind} bundle directory ${dir}`);
    const pick = readdirSync(dir).filter((f) => f.endsWith(suffix));
    if (pick.length !== 1) throw new Error(`expected one ${kind} installer in ${dir}, found ${pick.join(", ") || "none"}`);
    installers.push(join(dir, pick[0]));
  }

  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });
  const portableDir = join(outDir, "portable");
  mkdirSync(portableDir);
  copyFileSync(consoleExe, join(portableDir, "creg-validator-desktop.exe"));
  copyFileSync(sidecar, join(portableDir, "creg.exe"));

  log("Verify the built console identifies itself");
  const infoPath = join(outDir, "BUILD-INFO.json");
  run(join(portableDir, "creg-validator-desktop.exe"), ["--build-info", infoPath]);
  const info = JSON.parse(readFileSync(infoPath, "utf8"));
  const problems = [];
  if (info.git_revision !== revision) problems.push(`revision ${info.git_revision}`);
  if (info.release_version !== version.replace(/^v/, "")) problems.push(`release ${info.release_version}`);
  if (info.cli?.version !== bareVersion) problems.push(`cli ${info.cli?.version}`);
  if (info.cli?.bundled !== true || info.cli?.matches_app !== true) problems.push("cli not bundled or mismatched");
  if (problems.length > 0) throw new Error(`built console reports unexpected identity: ${problems.join(", ")}`);
  console.log(`console ${info.release_version} @ ${info.git_revision} with creg ${info.cli.version}`);

  const portableZip = join(outDir, `creg-validator-console-${version}-windows-x64-portable.zip`);
  run("tar", ["-a", "-c", "-f", portableZip, "-C", portableDir, "creg-validator-desktop.exe", "creg.exe"], { cwd: outDir });

  const artifacts = [];
  for (const src of installers) {
    const dest = join(outDir, basename(src));
    copyFileSync(src, dest);
    artifacts.push(dest);
  }
  artifacts.push(portableZip);

  log("Signatures");
  const signed = {
    [basename(consoleExe)]: authenticode(join(portableDir, "creg-validator-desktop.exe")),
    "creg.exe": authenticode(join(portableDir, "creg.exe")),
  };
  for (const a of artifacts.filter((p) => !p.endsWith(".zip"))) signed[basename(a)] = authenticode(a);
  for (const [name, status] of Object.entries(signed)) console.log(`${name}: ${status}`);
  const unsigned = Object.entries(signed).filter(([, s]) => s !== "Valid");
  if (requireSigning && unsigned.length > 0) {
    throw new Error(`unsigned or invalid: ${unsigned.map(([n, s]) => `${n} (${s})`).join(", ")}`);
  }

  log("Checksums and manifest");
  const sums = artifacts.map((p) => `${sha256(p)}  ${basename(p)}`).join("\n") + "\n";
  writeFileSync(join(outDir, "SHA256SUMS"), sums);
  const manifest = {
    schema_version: 1,
    kind: "creg-validator-console-release",
    version,
    git_commit: revision,
    dirty,
    source_date_epoch: Number(sourceDateEpoch),
    toolchain: { node: nodeVersion, rustc, target: host, pinned: toolchain },
    cli: { version: bareVersion, features: toolchain.cli_features, sha256: sha256(sidecar) },
    console_exe_sha256: sha256(consoleExe),
    artifacts: Object.fromEntries(
      artifacts.map((p) => [basename(p), { sha256: sha256(p), bytes: statSync(p).size }]),
    ),
    authenticode: signed,
    signed: unsigned.length === 0,
  };
  writeFileSync(join(outDir, "DESKTOP-RELEASE-MANIFEST.json"), JSON.stringify(manifest, null, 2) + "\n");
  rmSync(overlayPath, { force: true });
  console.log(`\nRelease written to ${outDir}${manifest.signed ? "" : " (UNSIGNED: not for publication)"}`);
}

try {
  main();
} catch (err) {
  console.error(`\nRELEASE FAILED: ${err.message}`);
  process.exit(1);
}
