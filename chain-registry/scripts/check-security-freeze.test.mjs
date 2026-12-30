import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = join(
  dirname(fileURLToPath(import.meta.url)),
  "check-security-freeze.sh",
);

// On Windows a bare `bash` can resolve to WSL, so use Git for Windows.
const BASH =
  process.platform === "win32"
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
const skip =
  process.platform === "win32" && !existsSync(BASH)
    ? "Git for Windows bash is not installed"
    : false;

const REQUIRED_SPECS = [
  "testnet/chain-spec.local.json",
  "testnet/chain-spec.sepolia.json",
  "testnet/spec-server/chain-spec.json",
  "testnet/spec-server/chain-spec.sepolia.json",
  "testnet/genesis.json",
];

const spec = (zk) => JSON.stringify({ features: { zk_validation: zk } });

/** Run the guard in a throwaway tree; `files` maps a path to its content. */
function runGuard(files) {
  const root = mkdtempSync(join(tmpdir(), "creg-freeze-"));
  try {
    const tree = {
      "contracts/Registry.sol":
        "error ZKQualificationRetired();\nrevert ZKQualificationRetired();\n",
      ...Object.fromEntries(REQUIRED_SPECS.map((path) => [path, spec(false)])),
      ...files,
    };
    for (const [path, content] of Object.entries(tree)) {
      if (content === null) continue;
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), content);
    }
    mkdirSync(join(root, "scripts"));
    copyFileSync(SCRIPT, join(root, "scripts/check-security-freeze.sh"));
    const run = spawnSync(BASH, ["scripts/check-security-freeze.sh"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(run.error, undefined);
    return run;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("passes when every spec keeps ZK qualification disabled", { skip }, () => {
  const run = runGuard({ "testnet/phase-c/r7/chain-spec.json": spec(false) });
  assert.equal(run.status, 0, run.stderr);
});

for (const path of [
  ...REQUIRED_SPECS,
  "testnet/chain-spec.genesis2.draft.json",
  "testnet/phase-c/chain-spec.json",
  "testnet/phase-c/r7/chain-spec.json",
  "testnet/a new network/chain-spec.canary.json",
]) {
  test(`rejects ZK qualification enabled in ${path}`, { skip }, () => {
    const run = runGuard({ [path]: spec(true) });
    assert.equal(run.status, 1, run.stdout);
    assert.ok(run.stderr.includes(path), run.stderr);
  });
}

test("rejects a missing required spec", { skip }, () => {
  const run = runGuard({ "testnet/genesis.json": null });
  assert.equal(run.status, 1, run.stdout);
  assert.match(run.stderr, /missing required chain specification/);
});
