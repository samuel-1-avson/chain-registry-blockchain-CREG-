<#
.SYNOPSIS
  Clean-install and upgrade smoke check for the CREG Validator Console
  installers (Validator Desktop audit finding 1).

.DESCRIPTION
  Run only in a disposable Windows environment (a CI runner, Windows Sandbox
  or a throwaway VM): it installs and uninstalls software for the current
  user. It does not need a source checkout.

  Clean install:  installs -Installer silently, checks that the console and
                  the bundled creg.exe are installed side by side, and that
                  `--build-info` reports -ExpectedRevision, -ExpectedVersion
                  and a matching CLI.
  Upgrade:        with -PreviousInstaller, installs that first, seeds a marker
                  in the console's app-data directory, upgrades in place, and
                  checks the marker (the saved profile location) survives.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File smoke-install.ps1 `
    -Installer .\CREG.Validator.Console_0.4.12-testnet_x64-setup.exe `
    -ExpectedVersion 0.4.12-testnet -ExpectedRevision <sha>
#>
param(
  [Parameter(Mandatory = $true)][string]$Installer,
  [Parameter(Mandatory = $true)][string]$ExpectedVersion,
  [Parameter(Mandatory = $true)][string]$ExpectedRevision,
  [string]$PreviousInstaller,
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'CREG Validator Console'),
  [switch]$KeepInstalled
)
$ErrorActionPreference = 'Stop'
$identifier = 'dev.cregnet.validator-desktop'
$appData = Join-Path $env:LOCALAPPDATA $identifier
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("creg-smoke-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null

function Install-Nsis([string]$Path) {
  $p = Start-Process -FilePath $Path -ArgumentList '/S' -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "installer $Path exited with $($p.ExitCode)" }
}

function Get-ConsoleExe {
  $candidates = Get-ChildItem -LiteralPath $InstallDir -Filter '*.exe' -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notmatch '^(creg|uninstall)\.exe$' }
  if (@($candidates).Count -ne 1) { throw "expected one console executable in $InstallDir, found $(@($candidates).Count)" }
  return $candidates[0].FullName
}

function Assert-BuildInfo([string]$Exe) {
  $out = Join-Path $work 'build-info.json'
  $p = Start-Process -FilePath $Exe -ArgumentList @('--build-info', "`"$out`"") -Wait -PassThru -WindowStyle Hidden
  if ($p.ExitCode -ne 0 -or -not (Test-Path $out)) { throw "--build-info failed (exit $($p.ExitCode))" }
  $info = Get-Content -Raw $out | ConvertFrom-Json
  $problems = @()
  if ($info.release_version -ne $ExpectedVersion) { $problems += "release_version=$($info.release_version)" }
  if ($info.git_revision -ne $ExpectedRevision) { $problems += "git_revision=$($info.git_revision)" }
  if (-not $info.cli.bundled) { $problems += 'creg.exe is not installed beside the console' }
  if ($info.cli.version -ne $ExpectedVersion) { $problems += "cli.version=$($info.cli.version)" }
  if ($info.cli.matches_app -ne $true) { $problems += 'CLI does not match the console release' }
  if ($problems.Count -gt 0) { throw "build identity mismatch: $($problems -join '; ')" }
  Write-Host "ok: console $($info.release_version) @ $($info.git_revision), creg $($info.cli.version)"
}

function Assert-Signature([string]$Path) {
  $status = (Get-AuthenticodeSignature -LiteralPath $Path).Status
  Write-Host "signature $([System.IO.Path]::GetFileName($Path)): $status"
  return $status
}

try {
  if ($PreviousInstaller) {
    Write-Host "== install previous release"
    Install-Nsis $PreviousInstaller
    New-Item -ItemType Directory -Force -Path $appData | Out-Null
    $marker = Join-Path $appData 'smoke-upgrade-marker.txt'
    Set-Content -LiteralPath $marker -Value $ExpectedRevision -Encoding ascii
  }

  Write-Host "== install $Installer"
  Install-Nsis $Installer
  $exe = Get-ConsoleExe
  $cli = Join-Path $InstallDir 'creg.exe'
  if (-not (Test-Path $cli)) { throw "creg.exe missing from $InstallDir" }
  $cliVersion = (& $cli --version)
  if ($cliVersion -ne "creg $ExpectedVersion") { throw "creg --version reported '$cliVersion'" }
  Assert-BuildInfo $exe
  $unsigned = @($Installer, $exe, $cli) | Where-Object { (Assert-Signature $_) -ne 'Valid' }
  if ($unsigned) { Write-Warning "unsigned artifacts: $($unsigned -join ', ')" }

  if ($PreviousInstaller) {
    if (-not (Test-Path (Join-Path $appData 'smoke-upgrade-marker.txt'))) {
      throw 'upgrade removed the console app-data directory (saved profiles would be lost)'
    }
    Write-Host 'ok: app-data directory survived the upgrade'
  }
  Write-Host "SMOKE PASSED"
}
finally {
  if (-not $KeepInstalled) {
    $uninstaller = Join-Path $InstallDir 'uninstall.exe'
    if (Test-Path $uninstaller) { Start-Process -FilePath $uninstaller -ArgumentList '/S' -Wait | Out-Null }
  }
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
