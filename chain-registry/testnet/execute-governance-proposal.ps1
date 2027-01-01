# Execute a queued Governance.sol proposal once its delay has passed, or vote to cancel it.
#
# Usage:
#   .\testnet\execute-governance-proposal.ps1 -ProposalId 7
#   .\testnet\execute-governance-proposal.ps1 -ProposalId 7 -CheckOnly
#   .\testnet\execute-governance-proposal.ps1 -ProposalId 7 -Cancel
#
# Cancelling needs as many signers as approving does; run it once per signer key.
# Requires a governance signer key: GOVERNANCE_SIGNER_KEY in testnet/.env.sepolia, or -SignerKey.

param(
    [Parameter(Mandatory = $true)]
    [uint64]$ProposalId,
    [string]$Governance = "",
    [string]$SignerKey = "",
    [string]$RpcUrl = "",
    [switch]$Cancel,
    [switch]$CheckOnly
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
. (Join-Path $scriptDir "governance-proposal.ps1")

$envFile = Join-Path $scriptDir ".env.sepolia"
if (Test-Path $envFile) {
    Get-Content $envFile | ForEach-Object {
        if ($_ -match '^\s*([^#\s][^=]*)\s*=\s*(.*)\s*$') {
            $k = $matches[1].Trim()
            $v = $matches[2].Trim().Trim('"')
            if ($v -and $v -notmatch 'YOUR_') { Set-Item -Path "Env:$k" -Value $v }
        }
    }
}

$env:FOUNDRY_DISABLE_NIGHTLY_WARNING = "1"
$toolsCast = Join-Path $scriptDir ".tools\foundry\cast.exe"
$castCmd = Get-Command cast -ErrorAction SilentlyContinue
$cast = if (Test-Path $toolsCast) { $toolsCast } elseif ($castCmd) { $castCmd.Source } else { $null }
if (-not $cast) { throw "cast not found" }

if (-not $RpcUrl) { $RpcUrl = $env:SEPOLIA_RPC_URL }
if (-not $RpcUrl) { throw "Set SEPOLIA_RPC_URL or pass -RpcUrl" }
if (-not $Governance) { $Governance = $env:CREG_GOVERNANCE_ADDR }
if (-not $Governance) {
    $manifestPath = Join-Path $repoRoot "contracts\deployments\sepolia-latest.json"
    if (-not (Test-Path $manifestPath)) { throw "Set CREG_GOVERNANCE_ADDR or pass -Governance" }
    $Governance = (Get-Content $manifestPath -Raw | ConvertFrom-Json).governance
}

$proposal = Get-GovernanceProposal -Cast $cast -Governance $Governance -ProposalId $ProposalId -RpcUrl $RpcUrl
Write-Host "Governance:  $Governance"
Write-Host "Proposal:    #$ProposalId ($($proposal.Status))"
Write-Host "Target:      $($proposal.Target)"
Write-Host "Description: $($proposal.Description)"

if ($proposal.Status -ne "Queued") {
    if ($CheckOnly -or $proposal.Status -eq "Executed") { exit 0 }
    throw "Proposal #$ProposalId is $($proposal.Status.ToLowerInvariant()), not queued. No transaction was sent."
}

# The contract compares with the block time, not with this computer's clock.
$chainTime = [int64](& $cast block latest --field timestamp --rpc-url $RpcUrl | Out-String).Trim()
$when = [DateTimeOffset]::FromUnixTimeSeconds($proposal.ExecuteAfter).UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss")
$due = $chainTime -ge $proposal.ExecuteAfter
Write-Host "Executable:  $(if ($due) { 'now' } else { "from $when UTC" })"
if ($CheckOnly) { exit 0 }
if (-not $Cancel -and -not $due) { throw "The delay has not passed yet. No transaction was sent." }

if (-not $SignerKey) { $SignerKey = $env:GOVERNANCE_SIGNER_KEY }
if (-not $SignerKey) { throw "Set GOVERNANCE_SIGNER_KEY in testnet/.env.sepolia or pass -SignerKey" }

$method = if ($Cancel) { "voteCancel(uint256)" } else { "execute(uint256)" }
& $cast send $Governance $method $ProposalId --private-key $SignerKey.Trim() --rpc-url $RpcUrl | Out-Null
if ($LASTEXITCODE -ne 0) { throw "$method failed for proposal #$ProposalId" }

$after = Get-GovernanceProposal -Cast $cast -Governance $Governance -ProposalId $ProposalId -RpcUrl $RpcUrl
if ($Cancel -and $after.Status -eq "Queued") {
    Write-Host "Cancel vote recorded. Proposal #$ProposalId stays queued until enough signers vote to cancel." -ForegroundColor Yellow
} else {
    Write-Host "Proposal #$ProposalId is now $($after.Status.ToLowerInvariant())." -ForegroundColor Green
}
