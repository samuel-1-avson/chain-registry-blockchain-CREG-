import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import assert from "node:assert/strict";

const cwd = fileURLToPath(new URL("../testnet/", import.meta.url));
const bash = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
// Source only in a child shell. Both commands are intercepted before legacy
// key generation, container inventory or any possible network operation.
const env = { ...process.env, CREG_ONBOARDING_KEY_FILE: "never-open", CREG_ONBOARDING_PUBLIC_KEY: "fixture" };
function launch(shell, args) {
  const result = spawnSync(shell, args, { cwd, env, encoding: "utf8", timeout: 15000 });
  assert.ifError(result.error);
  return result;
}

for (const action of ["start", "inspect", "stop"]) {
  const expected = "validator candidate " + action + " --profile example --passphrase-file file with spaces";
  test("Bash delegates profile " + action + " before Docker and preserves failure", () => {
    const result = launch(bash, ["--noprofile", "--norc", "-c", `
      function docker { exit 91; }
      function creg { [ "$#" = 7 ] || exit 92; echo "$*"; return 23; }
      source ./start-external-validator.sh --profile example --action ${action} --passphrase-file 'file with spaces'
    `]);
    assert.equal(result.status, 23);
    assert.equal(result.stdout.trim(), expected);
  });
  test("PowerShell delegates profile " + action + " before Docker and preserves failure", () => {
    const result = launch("pwsh", ["-NoProfile", "-NonInteractive", "-Command", `
      function docker { throw 'unexpected docker call' }
      function creg { if ($args.Count -ne 7) { throw 'argument count' }; Write-Output ($args -join ' '); $global:LASTEXITCODE = 23 }
      & ./start-external-validator.ps1 -Profile example -Action ${action} -PassphraseFile 'file with spaces'
      exit $LASTEXITCODE
    `]);
    assert.equal(result.status, 23);
    assert.equal(result.stdout.trim(), expected);
  });
}
