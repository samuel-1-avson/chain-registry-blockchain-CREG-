import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";

const cwd = fileURLToPath(new URL("../testnet/", import.meta.url));
const helper = "register-validator-identity";
const windows = process.platform === "win32";
const bash = windows ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";

function assertRetired(command, args) {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", timeout: 10000 });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /retired/i);
  assert.match(result.stderr, /R9\.1/);
  assert.match(result.stderr, /docs\/VALIDATOR_ONBOARDING_R9\.md/);
  assert.doesNotMatch(result.stderr, /--key|registration complete|successfully registered/i);
}

test("registration redirects an empty invocation to the R9.1 guide", () => {
  assertRetired(process.execPath, [helper + ".js"]);
});

test("legacy help no longer invites credential arguments or exits successfully", () => {
  assertRetired(process.execPath, [helper + ".js", "--help"]);
});

test("retirement requires no arguments, environment, filesystem, signer or network", () => {
  // Provide only the output channel and exit status. Even reading a default
  // credential path or loading a signing dependency must fail this test.
  const source = readFileSync(new URL("../testnet/register-validator-identity.js", import.meta.url), "utf8");
  const proc = {};
  const errors = [];
  runInNewContext(source, { process: proc, console: { error: (s) => errors.push(s) } });
  assert.equal(proc.exitCode, 1);
  assert.match(errors.join("\n"), /retired/i);
});

test("Bash wrapper refuses legacy registration", () => {
  assertRetired(bash, [helper + ".sh", "--help"]);
});

if (windows) {
  test("Windows wrapper refuses legacy registration", () => {
    assertRetired("cmd.exe", ["/d", "/c", helper + ".cmd", "--help"]);
  });
}
