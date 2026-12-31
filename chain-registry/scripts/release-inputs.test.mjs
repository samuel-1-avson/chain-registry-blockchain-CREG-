// What the release workflows and the installers must agree on. A release that
// breaks one of these rules cannot be installed, or is installed unverified.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const CHAIN_REGISTRY = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => readFileSync(join(CHAIN_REGISTRY, path), "utf8");
const release = read("../.github/workflows/release-binaries.yml");
const desktop = read("../.github/workflows/release-desktop.yml");
const installers = ["scripts/install-creg.sh", "scripts/install-creg.ps1"];

const ISSUER = "https://token.actions.githubusercontent.com";
const IDENTITY =
  "https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-/.github/workflows/release-binaries.yml@refs/tags/";

test("the committed R9.1 spec is the published one", () => {
  const bytes = readFileSync(
    join(CHAIN_REGISTRY, "testnet/phase-c/r9/chain-spec.json"),
  );
  assert.equal(
    createHash("sha256").update(bytes).digest("hex"),
    "7cea199cb6fa86aa49d1ff07c339ab990fbe1e8510cc43a0986d429498d9d72e",
  );
  const spec = JSON.parse(bytes);
  assert.equal(spec.chain_id, "creg-r9-testnet-2026-12-21");
  for (const path of installers) {
    assert.ok(read(path).includes(spec.genesis_hash), `${path} pins genesis`);
  }
});

test("releases ship the R9.1 spec and build with the pinned toolchain", () => {
  assert.doesNotMatch(release, /phase-c[/\\]r7/);
  assert.match(release, /testnet\/phase-c\/r9\/chain-spec\.json/);
  assert.match(release, /testnet\\phase-c\\r9\\chain-spec\.json/);
  assert.doesNotMatch(release, /rust-toolchain@stable/);
  const uses = release.match(/dtolnay\/rust-toolchain@/g).length;
  assert.equal(release.match(/toolchain: "1\.98\.1"/g)?.length, uses);
});

test("releases are signed from their own tag, as a bundle", () => {
  // The verifiers pin `@refs/tags/<version>`; a branch run would not match.
  assert.match(release, /"\$GITHUB_REF" != "refs\/tags\/\$RELEASE_VERSION"/);
  assert.match(release, /--bundle release\/SHA256SUMS\.bundle/);
  // cosign 3 ignores --output-signature, so that file would never exist.
  assert.doesNotMatch(release, /--output-signature|SHA256SUMS\.sig/);
});

test("all three verifiers pin the same release identity", () => {
  for (const path of [...installers, "crates/cli/src/update.rs"]) {
    const source = read(path);
    assert.ok(source.includes(ISSUER), `${path} pins the issuer`);
    assert.ok(source.includes(IDENTITY), `${path} pins the identity`);
  }
});

test("the Windows console release requires a code-signing certificate", () => {
  assert.match(desktop, /release-windows\.mjs .*--require-signing/);
});

test("testnet compose files do not use a floating Kubo image", () => {
  const dir = join(CHAIN_REGISTRY, "testnet");
  for (const name of readdirSync(dir)) {
    if (!/^docker-compose.*\.yml$/.test(name)) continue;
    const text = readFileSync(join(dir, name), "utf8");
    assert.doesNotMatch(text, /ipfs\/kubo:latest/, name);
  }
});
