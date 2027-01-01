// Runs the real installers against a local copy of the download sites. `cosign`
// is a stand-in that checks what the real one is asked to check: the digest of
// the manifest, the certificate identity and the issuer.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import test, { after } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPTS = dirname(fileURLToPath(import.meta.url));
const WINDOWS = process.platform === "win32";
// On Windows a bare `bash` can resolve to WSL, so use Git for Windows.
const BASH = WINDOWS ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";

const VERSION = "v9.9.9-test";
const REPO = "samuel-1-avson/chain-registry-blockchain-CREG-";
const WORKFLOW = `https://github.com/${REPO}/.github/workflows/release-binaries.yml`;
const SIGNER = {
  identity: `${WORKFLOW}@refs/tags/${VERSION}`,
  issuer: "https://token.actions.githubusercontent.com",
};
const CDN = "spec.testnet.cregnet.dev/dist";
const GITHUB = `github.com/${REPO}/releases/download/${VERSION}`;
const SPEC = readFileSync(
  join(SCRIPTS, "../testnet/phase-c/r9/chain-spec.json"),
);
const OTHER_NETWORK_SPEC = readFileSync(
  join(SCRIPTS, "../testnet/phase-c/r7/chain-spec.json"),
);

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const root = mkdtempSync(join(tmpdir(), "creg-install-test-"));
after(() => rmSync(root, { recursive: true, force: true }));

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", ...options });
  assert.equal(result.error, undefined);
  return result;
}

const COSIGN = join(root, "cosign-stand-in.mjs");
writeFileSync(
  COSIGN,
  `import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
const [command, ...rest] = process.argv.slice(2);
const flags = {};
while (rest.length > 1) flags[rest.shift()] = rest.shift();
const known = ["--bundle", "--certificate-identity", "--certificate-oidc-issuer"];
if (command !== "verify-blob" || Object.keys(flags).sort().join() !== known.join()) {
  console.error("unexpected cosign call: " + process.argv.slice(2).join(" "));
  process.exit(2);
}
const bundle = JSON.parse(readFileSync(flags["--bundle"], "utf8"));
const digest = createHash("sha256").update(readFileSync(rest[0])).digest("hex");
const valid =
  bundle.sha256 === digest &&
  bundle.identity === flags["--certificate-identity"] &&
  bundle.issuer === flags["--certificate-oidc-issuer"];
console.error(valid ? "Verified OK" : "Error: no matching signature");
process.exit(valid ? 0 : 1);
`,
);

/** A folder of executables that shadow the real ones. */
function commands(name, scripts) {
  const dir = join(root, name);
  mkdirSync(dir);
  for (const [file, text] of Object.entries(scripts)) {
    writeFileSync(join(dir, file), text);
    chmodSync(join(dir, file), 0o755);
  }
  return dir;
}

const shell = {
  name: "install-creg.sh",
  skip: WINDOWS && !existsSync(BASH) ? "Git for Windows bash is missing" : false,
  asset: `chain-registry-${VERSION}-linux-amd64.tar.gz`,
  binary: "creg",
  build(dir, note) {
    writeFileSync(
      join(dir, "creg"),
      `#!/usr/bin/env bash
# ${note}
echo run >> "$CREG_TEST_RAN"
case "$1" in
  --version) echo "creg ${VERSION.slice(1)}" ;;
  chain-spec) grep -o '"genesis_hash": *"[^"]*"' "$3" ;;
esac
`,
    );
    chmodSync(join(dir, "creg"), 0o755);
    run("tar", ["-czf", "archive", "creg"], { cwd: dir });
    return readFileSync(join(dir, "archive"));
  },
  prepare() {
    this.base = commands("sh-base", {
      uname: `#!/usr/bin/env bash
[[ "$1" == -m ]] && echo x86_64 || echo Linux
`,
      curl: `#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
[[ -f "$CREG_TEST_SITE/\${url#https://}" ]] || exit 22
cat "$CREG_TEST_SITE/\${url#https://}" > "$out"
`,
    });
    this.cosign = commands("sh-cosign", {
      cosign: `#!/usr/bin/env bash
exec "${process.execPath.replaceAll("\\", "/")}" "${COSIGN.replaceAll("\\", "/")}" "$@"
`,
    });
  },
  install(box, withCosign) {
    const stubs = [this.base, ...(withCosign ? [this.cosign] : [])];
    const posix = `for dir in "$@"; do
  command -v cygpath >/dev/null && dir="$(cygpath "$dir")"; prefix="$prefix$dir:"
done
PATH="$prefix/usr/bin:/bin" exec bash "$INSTALLER" --version ${VERSION} --no-modify-path`;
    return run(BASH, ["-c", posix, "bash", ...stubs], {
      env: {
        ...box.env,
        prefix: "",
        INSTALLER: join(SCRIPTS, "install-creg.sh"),
        INSTALL_DIR: box.bin.replaceAll("\\", "/"),
        CONFIG_DIR: box.config.replaceAll("\\", "/"),
      },
    });
  },
};

const powershell = {
  name: "install-creg.ps1",
  skip: WINDOWS ? false : "Windows only",
  asset: `chain-registry-${VERSION}-windows-amd64.zip`,
  binary: "creg.exe",
  build(dir, note) {
    writeFileSync(
      join(dir, "creg.cs"),
      `using System; using System.IO; using System.Text.RegularExpressions;
// ${note}
public class Creg { public static void Main(string[] args) {
  File.AppendAllText(Environment.GetEnvironmentVariable("CREG_TEST_RAN"), "run");
  if (args[0] == "--version") Console.WriteLine("creg ${VERSION.slice(1)}");
  else Console.WriteLine(Regex.Match(File.ReadAllText(args[2]), "\\"genesis_hash\\": *\\"[^\\"]*\\"").Value);
} }`,
    );
    const built = run(
      "powershell.exe",
      [
        "-NoProfile",
        "-Command",
        "$ErrorActionPreference='Stop'; Add-Type -TypeDefinition (Get-Content creg.cs -Raw) -OutputAssembly creg.exe -OutputType ConsoleApplication; Compress-Archive creg.exe archive.zip",
      ],
      { cwd: dir },
    );
    assert.equal(built.status, 0, built.stderr);
    return readFileSync(join(dir, "archive.zip"));
  },
  prepare() {
    this.wrapper = join(root, "wrapper.ps1");
    writeFileSync(
      this.wrapper,
      `param([string]$Installer, [string]$Bin, [string]$Config)
function Invoke-WebRequest {
  param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing, $Headers)
  $source = Join-Path $env:CREG_TEST_SITE ($Uri -replace '^https://', '')
  if (-not (Test-Path $source)) { throw "404 $Uri" }
  Copy-Item $source $OutFile -Force
}
& $Installer -Version ${VERSION} -InstallDir $Bin -ConfigDir $Config -NoModifyEnvironment
`,
    );
    this.cosign = commands("ps-cosign", {
      "cosign.cmd": `@"${process.execPath}" "${COSIGN}" %*\r\n`,
    });
  },
  install(box, withCosign) {
    const system = join(process.env.SystemRoot, "System32");
    const path = [system, join(system, "WindowsPowerShell", "v1.0")];
    if (withCosign) path.unshift(this.cosign);
    return run(
      "powershell.exe",
      [
        ...["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", this.wrapper],
        ...[join(SCRIPTS, "install-creg.ps1"), box.bin, box.config],
      ],
      { env: { ...box.env, Path: path.join(delimiter) } },
    );
  },
};

for (const installer of [shell, powershell]) {
  const { name, skip, asset } = installer;
  if (!skip) {
    installer.prepare();
    for (const kind of ["genuine", "tampered"]) {
      const dir = join(root, `${name}-${kind}`);
      mkdirSync(dir);
      installer[kind] = installer.build(dir, kind);
    }
  }
  const sums = (archive) => `${sha256(archive)}  ${asset}\n`;
  const bundle = (manifest, signer = SIGNER) =>
    JSON.stringify({ ...signer, sha256: sha256(manifest) });

  /** Install from \`origin\`; return what happened and what was left behind. */
  function attempt({ origin = GITHUB, files, spec = SPEC, cosign = true }) {
    const dir = mkdtempSync(join(root, "run-"));
    const box = {
      bin: join(dir, "bin"),
      config: join(dir, "config"),
      ran: join(dir, "ran"),
      temp: join(dir, "temp"),
    };
    const site = {
      ...Object.fromEntries(
        Object.entries(files).map(([file, body]) => [`${origin}/${file}`, body]),
      ),
      "spec.testnet.cregnet.dev/r9/chain-spec.json": spec,
      "spec.testnet.cregnet.dev/r9/chain-spec.json.sig": "aa",
      // The retired network stays online, with a signature by the same key.
      "spec.testnet.cregnet.dev/phase-c/r7/chain-spec.json": OTHER_NETWORK_SPEC,
      "spec.testnet.cregnet.dev/phase-c/r7/chain-spec.json.sig": "aa",
    };
    for (const [path, body] of Object.entries(site)) {
      mkdirSync(dirname(join(dir, "site", path)), { recursive: true });
      writeFileSync(join(dir, "site", path), body);
    }
    mkdirSync(box.temp);
    const env = Object.fromEntries(
      Object.entries(process.env).filter(
        ([key]) => !/^(path|creg_.*|install_dir|config_dir)$/i.test(key),
      ),
    );
    box.env = {
      ...env,
      HOME: dir,
      USERPROFILE: dir,
      TEMP: box.temp,
      TMP: box.temp,
      TMPDIR: box.temp,
      CREG_TEST_SITE: join(dir, "site").replaceAll("\\", "/"),
      CREG_TEST_RAN: box.ran,
    };
    const result = installer.install(box, cosign);
    return {
      status: result.status,
      output: result.stdout + result.stderr,
      installed: existsSync(join(box.bin, installer.binary)),
      ran: existsSync(box.ran),
      unpacked: readdirSync(box.temp).some((x) => x.startsWith("creg-install-")),
      config: box.config,
    };
  }

  function refused(result, reason) {
    assert.notEqual(result.status, 0, result.output);
    assert.match(result.output.replace(/\s+/g, " "), reason);
    assert.equal(result.installed, false, "nothing is installed");
  }

  function refusedBeforeUnpacking(result, reason) {
    refused(result, reason);
    assert.equal(result.ran, false, "the downloaded binary never ran");
    assert.equal(result.unpacked, false, "the archive was not unpacked");
  }

  for (const origin of [GITHUB, CDN]) {
    test(`${name} installs a signed release from ${origin}`, { skip }, () => {
      const SHA256SUMS = sums(installer.genuine);
      const files = {
        [asset]: installer.genuine,
        SHA256SUMS,
        "SHA256SUMS.bundle": bundle(SHA256SUMS),
      };
      const result = attempt({ origin, files });
      assert.equal(result.status, 0, result.output);
      assert.equal(result.installed, true, result.output);
      const installedSpec = join(result.config, "chain-spec.sepolia.json");
      assert.deepEqual(readFileSync(installedSpec), SPEC);
    });

    test(`${name} refuses a forged SHA256SUMS from ${origin}`, { skip }, () => {
      const files = {
        [asset]: installer.tampered,
        SHA256SUMS: sums(installer.tampered),
        "SHA256SUMS.bundle": bundle(sums(installer.genuine)),
      };
      refusedBeforeUnpacking(attempt({ origin, files }), /signature/i);
    });
  }

  for (const [what, signer] of [
    ["another tag", { identity: `${WORKFLOW}@refs/tags/v0.4.8-testnet` }],
    ["a branch", { identity: `${WORKFLOW}@refs/heads/main` }],
    [
      "another repository",
      { identity: SIGNER.identity.replace(REPO, "someone/creg") },
    ],
    ["another issuer", { issuer: "https://accounts.example.com" }],
  ]) {
    test(`${name} refuses a manifest signed by ${what}`, { skip }, () => {
      const SHA256SUMS = sums(installer.tampered);
      const files = {
        [asset]: installer.tampered,
        SHA256SUMS,
        "SHA256SUMS.bundle": bundle(SHA256SUMS, { ...SIGNER, ...signer }),
      };
      refusedBeforeUnpacking(attempt({ files }), /signature/i);
    });
  }

  test(`${name} refuses a release without a signature`, { skip }, () => {
    const files = {
      [asset]: installer.genuine,
      SHA256SUMS: sums(installer.genuine),
    };
    refusedBeforeUnpacking(attempt({ files }), /not signed/i);
  });

  test(`${name} refuses to install without cosign`, { skip }, () => {
    const SHA256SUMS = sums(installer.genuine);
    const files = {
      [asset]: installer.genuine,
      SHA256SUMS,
      "SHA256SUMS.bundle": bundle(SHA256SUMS),
    };
    refusedBeforeUnpacking(
      attempt({ files, cosign: false }),
      /cosign .*required/i,
    );
  });

  test(`${name} refuses the spec of another network`, { skip }, () => {
    const SHA256SUMS = sums(installer.genuine);
    const files = {
      [asset]: installer.genuine,
      SHA256SUMS,
      "SHA256SUMS.bundle": bundle(SHA256SUMS),
    };
    refused(attempt({ files, spec: OTHER_NETWORK_SPEC }), /R9\.1/);
  });
}
