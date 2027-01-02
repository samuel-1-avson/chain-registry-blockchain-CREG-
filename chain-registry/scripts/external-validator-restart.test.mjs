import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const source = fileURLToPath(new URL("../testnet/start-external-validator.sh", import.meta.url));
const bash = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
const existing = "a".repeat(64);
const reference = "b".repeat(64);

function run(t, drift) {
  const fixture = mkdtempSync(join(tmpdir(), "creg-legacy-restart-"));
  t.after(() => rmSync(fixture, { recursive: true, force: true }));

  const script = join(fixture, "chain-registry", "testnet", "start-external-validator.sh");
  mkdirSync(dirname(script), { recursive: true });
  copyFileSync(source, script);

  const data = join(fixture, "home", ".creg-validator", "onboarding-observer-r7");
  mkdirSync(data, { recursive: true });
  const scanner = join(fixture, "docs", "testnet-heal-evidence",
    "2026-09-27-production-pipeline-cutover", "scanner-r14-ansi-regex-bundle");
  for (const path of [
    join(dirname(script), "phase-c", "r7", "observer.docker-env"),
    join(scanner, "rules", "supply_chain.yar"),
    join(scanner, "known_malicious_hashes.json"),
    join(scanner, "osv_snapshot.json"),
  ]) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, "inert-fixture\n");
  }

  const result = spawnSync(bash, ["--noprofile", "--norc", "-c", String.raw`
    export HOME="$PWD/home"
    export NODE_ID=ext-val-primary
    export CREG_ONBOARDING_KEY_FILE="$PWD/inert-key"
    export CREG_ONBOARDING_PUBLIC_KEY=fixture
    unset CREG_OBSERVER_IMAGE CREG_ADMISSION_AUTO_ACTIVATE
    function docker {
      case "$1 $2" in
        'container ls')
          printf '%s\n' creg-validator-ext-val-primary
          ;;
        'image inspect')
          return 0
          ;;
        'container inspect')
          local target="$5" format="$4" part
          if [[ "$target" == "$REFERENCE_ID" ]]; then
            part=reference
          else
            part=existing
          fi
          case "$format" in
            '{{.Id}}')
              printf '%s\n' "$EXISTING_ID"
              ;;
            '{{.Image}}')
              if [[ "$part/$DRIFT" == existing/image ]]; then
                printf 'sha256:%064d\n' 2
              else
                printf 'sha256:%064d\n' 1
              fi
              ;;
            '{{json .Config.Env}}')
              if [[ "$part/$DRIFT" == existing/environment ]]; then
                printf '["MODE=inert-drift-marker"]\n'
              else
                printf '["MODE=fixture"]\n'
              fi
              ;;
            *)
              if [[ "$part/$DRIFT" == existing/config ]]; then
                printf 'inert-drift-marker\n'
              elif [[ "$format" == *'.Mounts'* && "$DRIFT" == reordered-mounts ]]; then
                if [[ "$part" == existing ]]; then
                  printf '{"Destination":"/scanner"}\n{"Destination":"/data"}\n'
                else
                  printf '{"Destination":"/data"}\n{"Destination":"/scanner"}\n'
                fi
              elif [[ "$format" == *'.HostConfig'* && "$part/$DRIFT" == existing/normalized ]]; then
                printf 'fixture-config {"Dns":[],"OomKillDisable":false}\n'
              elif [[ "$format" == *'.HostConfig'* && "$part/$DRIFT" == reference/normalized ]]; then
                printf 'fixture-config {"Dns":null,"OomKillDisable":null}\n'
              else
                printf 'fixture-config\n'
              fi
              ;;
          esac
          ;;
        'create --pull=never')
          printf '%s\n' "$REFERENCE_ID"
          ;;
        'container rm')
          test "$3" = "--volumes" && test "$4" = "$REFERENCE_ID" || return 91
          printf 'cleaned-reference\n' >> "$PWD/events"
          ;;
        start\ *)
          printf 'start %s\n' "$2" >> "$PWD/events"
          ;;
        *)
          return 92
          ;;
      esac
    }
    export -f docker
    bash --noprofile --norc ./chain-registry/testnet/start-external-validator.sh
    result=$?
    if test -f events; then cat events; fi
    exit "$result"
  `], {
    cwd: fixture,
    env: { ...process.env, DRIFT: drift, EXISTING_ID: existing, REFERENCE_ID: reference },
    encoding: "utf8",
    timeout: 15000,
  });
  assert.ifError(result.error);
  return result;
}

for (const drift of ["image", "config", "environment"]) {
  test("a legacy validator restart refuses " + drift + " drift", (t) => {
    const result = run(t, drift);
    assert.equal(result.status, 1);
    assert.doesNotMatch(result.stdout, /^start /m);
    assert.match(result.stdout, /^cleaned-reference$/m);
    assert.doesNotMatch(result.stdout + result.stderr, /inert-drift-marker/);
  });
}

test("a legacy validator restart uses the verified container ID", (t) => {
  const result = run(t, "none");
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, new RegExp("^cleaned-reference\\r?\\nstart " + existing + "$", "m"));
});

test("Docker defaults match before and after the container has run", (t) => {
  const result = run(t, "normalized");
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, new RegExp("^start " + existing + "$", "m"));
});

test("Docker mount inventory is compared independently of order", (t) => {
  const result = run(t, "reordered-mounts");
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, new RegExp("^start " + existing + "$", "m"));
});
