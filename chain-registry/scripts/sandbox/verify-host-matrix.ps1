<#
.SYNOPSIS
P4-03/P4-04 host-matrix verification for Windows / Docker Desktop.

.DESCRIPTION
Verifies the Windows Docker Desktop leg of the Zone 3 deployment without
credentials or network access: Linux containers, seccomp availability, the
static profile/compose invariants, and the launch-script hardening. WSL2 hosts
should additionally run:
    bash scripts/sandbox/verify-host-matrix.sh
which checks kernel, cgroup v2, AppArmor and user-namespace prerequisites.

Exit code 0 means every required check passed (warnings allowed).
#>
param(
    [switch]$Json
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$results = New-Object System.Collections.Generic.List[object]
$script:failed = 0
$script:warned = 0

function Record-Check {
    param([string]$Name, [string]$Status, [string]$Detail)
    $script:results.Add([pscustomobject]@{ name = $Name; status = $Status; detail = $Detail })
    if ($Status -eq "fail") { $script:failed++ }
    if ($Status -eq "warn") { $script:warned++ }
}

function Test-Command($Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

# ── Static profiles and compose invariants ─────────────────────────────────
$python = $null
if (Test-Command "python") { $python = "python" }
elseif (Test-Command "py") { $python = "py" }
if ($python) {
    & $python (Join-Path $PSScriptRoot "verify-zone3-profiles.py") --quiet *> $null
    if ($LASTEXITCODE -eq 0) {
        Record-Check "static-profiles" "pass" "seccomp/AppArmor/compose/launch invariants hold"
    } else {
        Record-Check "static-profiles" "fail" "static profile/compose checks failed"
    }
} else {
    Record-Check "static-profiles" "fail" "Python is required for the static checks"
}

# ── Docker Desktop ─────────────────────────────────────────────────────────
function Invoke-DockerBounded {
    param([string[]]$Arguments, [int]$TimeoutSeconds = 15)
    $stdout = [System.IO.Path]::GetTempFileName()
    $stderr = [System.IO.Path]::GetTempFileName()
    try {
        $process = Start-Process -FilePath "docker" -ArgumentList $Arguments -NoNewWindow -PassThru `
            -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            return $null
        }
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            StdOut   = (Get-Content -LiteralPath $stdout -Raw -ErrorAction SilentlyContinue)
            StdErr   = (Get-Content -LiteralPath $stderr -Raw -ErrorAction SilentlyContinue)
        }
    } finally {
        Remove-Item -LiteralPath $stdout, $stderr -ErrorAction SilentlyContinue
    }
}

if (Test-Command "docker") {
    # Docker Desktop can leave the named pipe present while the Linux VM is
    # stopped; never let the pre-deploy check hang.
    $probe = Invoke-DockerBounded @("info", "--format", "{{.ServerVersion}}")
    if ($null -ne $probe -and $probe.ExitCode -eq 0) {
        $server = docker info --format "{{.ServerVersion}}" 2>$null
        $osType = docker info --format "{{.OSType}}" 2>$null
        $kernel = docker info --format "{{.KernelVersion}}" 2>$null
        $security = docker info --format "{{json .SecurityOptions}}" 2>$null
        Record-Check "docker" "pass" "server $server, OSType=$osType, kernel=$kernel"
        if ($osType -eq "linux") {
            Record-Check "docker-linux-containers" "pass" "Linux containers enabled"
        } else {
            Record-Check "docker-linux-containers" "fail" "OSType=$osType; enable Linux containers in Docker Desktop"
        }
        if ($security -match "seccomp") {
            Record-Check "docker-seccomp" "pass" "Docker seccomp support present"
        } else {
            Record-Check "docker-seccomp" "warn" "Docker does not report seccomp support"
        }
        # AppArmor is a Linux-host facility; Docker Desktop does not expose it.
        Record-Check "docker-apparmor" "warn" "Docker Desktop has no AppArmor; set CREG_SANDBOX_APPARMOR_PROFILE=unconfined"
    } else {
        Record-Check "docker" "fail" "docker CLI present but the daemon did not respond within 15s (start Docker Desktop and retry)"
    }
} else {
    Record-Check "docker" "fail" "docker CLI not found"
}

# ── WSL2 note (the Linux host matrix must run inside the distro) ───────────
$wslAvailable = Test-Command "wsl.exe"
if ($wslAvailable) {
    $distros = & wsl.exe -l -q 2>$null
    $hasDistro = ($distros | Where-Object { $_.Trim() } | Measure-Object).Count -gt 0
    if ($hasDistro) {
        Record-Check "wsl2" "warn" "WSL2 detected; run 'bash scripts/sandbox/verify-host-matrix.sh' inside the distro for kernel/cgroup/AppArmor checks"
    } else {
        Record-Check "wsl2" "warn" "wsl.exe present but no distro is installed"
    }
} else {
    Record-Check "wsl2" "warn" "WSL2 not installed; Docker Desktop must use a Linux VM backend"
}

# ── Output ─────────────────────────────────────────────────────────────────
$ok = ($script:failed -eq 0)
if ($Json) {
    [pscustomobject]@{
        host = @{ name = "Windows Docker Desktop"; kernel = $env:OS; wsl2 = $wslAvailable }
        ok = $ok
        failed = $script:failed
        warnings = $script:warned
        checks = $script:results
    } | ConvertTo-Json -Depth 5
} else {
    Write-Host "Zone 3 host matrix: Windows / Docker Desktop"
    Write-Host "--------------------------------------------------------------------"
    foreach ($item in $script:results) {
        $line = "{0,-6}{1,-28}{2}" -f $item.status.ToUpper(), $item.name, $item.detail
        Write-Host $line
    }
    Write-Host "--------------------------------------------------------------------"
    if ($ok) { Write-Host "RESULT: PASS ($($script:warned) warning(s))" }
    else { Write-Host "RESULT: FAIL ($($script:failed) failure(s), $($script:warned) warning(s))" }
}
if (-not $ok) { exit 1 }
