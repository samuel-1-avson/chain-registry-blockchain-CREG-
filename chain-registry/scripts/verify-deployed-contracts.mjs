#!/usr/bin/env node
// Read-only verification that the contracts deployed at the addresses in the
// chain spec are the ones this source tree builds (WP-4.2, R-09/AUD-05).
//
// For every `contracts` entry in the spec:
//   1. eth_getCode at the address (read-only; nothing is signed or sent);
//   2. drop the Solidity CBOR metadata tail from both the deployed code and the
//      build artifact's `deployedBytecode`;
//   3. zero the ranges named by `immutableReferences` (constructor-filled
//      immutables differ per deployment on purpose);
//   4. SHA-256 both buffers and compare; report the runtime size.
//
// Usage:
//   node scripts/verify-deployed-contracts.mjs --rpc <url> [--spec <path>]
//        [--out <artifacts dir>] [--json]
//
// Exit code: 0 when every deployed contract matches (zero addresses are
// reported as "not deployed" and skipped), 1 otherwise.

import { readdir, readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { dirname, join, resolve, basename } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_SPEC = join(repoRoot, "testnet", "phase-c", "r7", "chain-spec.json");
const DEFAULT_OUT = join(repoRoot, "contracts", "out");
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

function usage(message) {
  if (message) console.error(`error: ${message}`);
  console.error(
    "usage: node scripts/verify-deployed-contracts.mjs --rpc <url> " +
      "[--spec <path>] [--out <contracts/out>] [--json]"
  );
  process.exit(2);
}

function parseArgs(argv) {
  const args = { spec: DEFAULT_SPEC, out: DEFAULT_OUT, json: false, rpc: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case "--rpc":
        args.rpc = argv[++i] ?? null;
        break;
      case "--spec":
        args.spec = resolve(argv[++i] ?? "");
        break;
      case "--out":
        args.out = resolve(argv[++i] ?? "");
        break;
      case "--json":
        args.json = true;
        break;
      case "-h":
      case "--help":
        usage();
        break;
      default:
        usage(`unknown argument ${arg}`);
    }
  }
  if (!args.rpc) usage("--rpc is required (there is no default endpoint)");
  return args;
}

/** Lower-case and drop separators so `validator_rewards` matches `ValidatorRewards`. */
function normalize(name) {
  return name.toLowerCase().replace(/[^a-z0-9]/g, "");
}

async function rpc(url, method, params) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) throw new Error(`${method}: HTTP ${response.status}`);
  const payload = await response.json();
  if (payload.error) throw new Error(`${method}: ${payload.error.message}`);
  return payload.result;
}

/** Remove the trailing CBOR metadata that solc appends (length word included). */
function stripMetadata(hex) {
  const code = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (code.length < 4) return code;
  const length = Number.parseInt(code.slice(-4), 16);
  if (!Number.isFinite(length) || length <= 0 || length * 2 + 4 > code.length) {
    return code;
  }
  return code.slice(0, code.length - 4 - length * 2);
}

/** Zero constructor-filled immutable slots so two deployments of one source compare equal. */
function maskImmutables(hex, references) {
  if (!references) return hex;
  const bytes = Buffer.from(hex, "hex");
  for (const slots of Object.values(references)) {
    for (const slot of slots) {
      for (let i = 0; i < slot.length; i += 1) {
        const offset = slot.start + i;
        if (offset < bytes.length) bytes[offset] = 0;
      }
    }
  }
  return bytes.toString("hex");
}

async function loadArtifacts(outDir) {
  const byName = new Map();
  const bySource = new Map();
  const entries = await readdir(outDir, { withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name === "build-info") continue;
    const dir = join(outDir, entry.name);
    let files;
    try {
      files = await readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const file of files) {
      if (!file.isFile() || !file.name.endsWith(".json")) continue;
      const artifact = JSON.parse(await readFile(join(dir, file.name), "utf8"));
      const deployed = artifact.deployedBytecode?.object;
      if (!deployed) continue;
      const name = artifact.contractName ?? basename(file.name, ".json");
      let source = artifact.sourceName;
      if (!source) {
        const target = artifact.metadata?.settings?.compilationTarget;
        if (target && typeof target === "object") source = Object.keys(target)[0];
      }
      const record = {
        name,
        source: source ?? entry.name,
        deployed,
        immutables: artifact.deployedBytecode.immutableReferences,
        artifactPath: join(dir, file.name),
      };
      byName.set(normalize(record.name), record);
      const sourceKey = basename(record.source, ".sol").toLowerCase();
      if (!bySource.has(sourceKey)) bySource.set(sourceKey, []);
      bySource.get(sourceKey).push(record);
    }
  }
  return { byName, bySource };
}

/** Resolve a spec key to one artifact: exact contract name first, then source file. */
function resolveArtifact(key, index) {
  const normalized = normalize(key);
  const direct = index.byName.get(normalized);
  if (direct) return direct;

  const candidates = index.bySource.get(key.toLowerCase()) ?? [];
  if (candidates.length === 1) return candidates[0];
  const suffix = candidates.find((candidate) =>
    normalize(candidate.name).endsWith(normalized)
  );
  if (suffix) return suffix;
  if (candidates.length > 1) {
    throw new Error(
      `ambiguous artifact for ${key}: ${candidates.map((c) => c.name).join(", ")}`
    );
  }
  return null;
}

function rowFor(key, address, artifact, deployedCode) {
  const deployed = stripMetadata(deployedCode);
  const expected = maskImmutables(stripMetadata(artifact.deployed), artifact.immutables);
  const actual = maskImmutables(deployed, artifact.immutables);
  const size = deployed.length / 2;
  if (actual.length === 0) {
    return { contract: key, address, match: "no code", size };
  }
  const actualHash = createHash("sha256").update(Buffer.from(actual, "hex")).digest("hex");
  const expectedHash = createHash("sha256").update(Buffer.from(expected, "hex")).digest("hex");
  return {
    contract: key,
    address,
    match: actualHash === expectedHash ? "yes" : "no",
    size,
  };
}

function printTable(rows) {
  const columns = [
    ["CONTRACT", (r) => r.contract],
    ["ADDRESS", (r) => r.address],
    ["MATCHES CURRENT SOURCE", (r) => r.match],
    ["RUNTIME BYTES", (r) => String(r.size)],
  ];
  const widths = columns.map(([title, get]) =>
    Math.max(title.length, ...rows.map((row) => get(row).length))
  );
  const line = (cells) =>
    cells.map((cell, i) => cell.padEnd(widths[i])).join("  ").trimEnd();
  console.log(line(columns.map(([title]) => title)));
  console.log(line(widths.map((width) => "-".repeat(width))));
  for (const row of rows) console.log(line(columns.map(([, get]) => get(row))));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const spec = JSON.parse(await readFile(args.spec, "utf8"));
  const contracts = spec.contracts ?? {};
  const keys = Object.keys(contracts);
  if (keys.length === 0) usage(`no contracts in ${args.spec}`);

  const index = await loadArtifacts(args.out);
  const rows = [];
  const problems = [];

  for (const key of keys) {
    const address = contracts[key];
    const normalizedAddress = typeof address === "string" ? address.trim() : "";
    if (!/^0x[0-9a-fA-F]{40}$/.test(normalizedAddress)) {
      problems.push(`${key}: spec address is not a 20-byte hex address`);
      rows.push({ contract: key, address: String(address), match: "bad address", size: 0 });
      continue;
    }
    if (normalizedAddress.toLowerCase() === ZERO_ADDRESS) {
      rows.push({ contract: key, address: normalizedAddress, match: "not deployed", size: 0 });
      continue;
    }

    let artifact;
    try {
      artifact = resolveArtifact(key, index);
    } catch (error) {
      problems.push(error.message);
      rows.push({ contract: key, address: normalizedAddress, match: "no artifact", size: 0 });
      continue;
    }
    if (!artifact) {
      problems.push(`${key}: no artifact under ${args.out}`);
      rows.push({ contract: key, address: normalizedAddress, match: "no artifact", size: 0 });
      continue;
    }

    try {
      const code = await rpc(args.rpc, "eth_getCode", [normalizedAddress, "latest"]);
      const row = rowFor(key, normalizedAddress, artifact, code);
      rows.push(row);
      if (row.match !== "yes") problems.push(`${key}: deployed code does not match ${artifact.artifactPath}`);
    } catch (error) {
      problems.push(`${key}: ${error.message}`);
      rows.push({ contract: key, address: normalizedAddress, match: "rpc error", size: 0 });
    }
  }

  if (args.json) {
    console.log(JSON.stringify({ rpc: args.rpc, spec: args.spec, out: args.out, rows }, null, 2));
  } else {
    console.log(`spec: ${args.spec}`);
    console.log(`artifacts: ${args.out}`);
    console.log(`rpc: ${args.rpc}`);
    console.log("");
    printTable(rows);
    console.log("");
    console.log(
      problems.length === 0
        ? `verified ${rows.filter((row) => row.match === "yes").length} contract(s) against current source`
        : `${problems.length} problem(s):\n  ${problems.join("\n  ")}`
    );
  }
  process.exit(problems.length === 0 ? 0 : 1);
}

main().catch((error) => {
  console.error(`error: ${error.message}`);
  process.exit(1);
});
