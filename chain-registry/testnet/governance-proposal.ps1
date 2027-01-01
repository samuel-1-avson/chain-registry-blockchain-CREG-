# Shared by the scripts that vote on Governance.sol proposals. Dot-source it:
#   . (Join-Path $scriptDir "governance-proposal.ps1")
#
# A vote that reaches the threshold queues the proposal; it does not execute it.
# Governance contracts deployed before the execution delay (R7, R9.1) still
# execute at once, so scripts must read the result instead of assuming one.

function Get-GovernanceProposal {
    param(
        [Parameter(Mandatory = $true)][string]$Cast,
        [Parameter(Mandatory = $true)][string]$Governance,
        [Parameter(Mandatory = $true)][string]$ProposalId,
        [Parameter(Mandatory = $true)][string]$RpcUrl
    )
    $raw = & $Cast call $Governance "getProposal(uint256)(address,string,uint256,uint8,uint256,uint256)" $ProposalId `
        --rpc-url $RpcUrl --json | Out-String
    if ($LASTEXITCODE -ne 0) { throw "Could not read proposal $ProposalId from $Governance" }
    $fields = $raw | ConvertFrom-Json
    $names = @{ 0 = "Pending"; 1 = "Executed"; 2 = "Cancelled"; 3 = "Queued" }
    $status = $names[[int]$fields[3]]
    if (-not $status) { throw "Proposal $ProposalId has unknown status $($fields[3])" }

    $executeAfter = 0
    if ($status -eq "Queued") {
        $queue = & $Cast call $Governance "getQueue(uint256)(uint256,uint256,uint256)" $ProposalId `
            --rpc-url $RpcUrl --json | Out-String
        if ($LASTEXITCODE -ne 0) { throw "Could not read the queue entry of proposal $ProposalId" }
        $executeAfter = [int64]($queue | ConvertFrom-Json)[0]
    }
    return [pscustomobject]@{
        Id           = $ProposalId
        Status       = $status
        Target       = $fields[0]
        Description  = $fields[1]
        ExecuteAfter = $executeAfter
    }
}

# Print what the votes achieved. Returns $true only if the proposal was executed.
function Write-GovernanceOutcome {
    param(
        [Parameter(Mandatory = $true)][string]$Cast,
        [Parameter(Mandatory = $true)][string]$Governance,
        [Parameter(Mandatory = $true)][string]$ProposalId,
        [Parameter(Mandatory = $true)][string]$RpcUrl
    )
    $proposal = Get-GovernanceProposal -Cast $Cast -Governance $Governance -ProposalId $ProposalId -RpcUrl $RpcUrl
    switch ($proposal.Status) {
        "Executed" {
            Write-Host "Proposal #$ProposalId was executed." -ForegroundColor Green
            return $true
        }
        "Queued" {
            $when = [DateTimeOffset]::FromUnixTimeSeconds($proposal.ExecuteAfter).UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss")
            Write-Host "Proposal #$ProposalId is approved and queued. It has NOT been executed." -ForegroundColor Yellow
            Write-Host "A signer can execute it from $when UTC:" -ForegroundColor Yellow
            Write-Host "  .\testnet\execute-governance-proposal.ps1 -ProposalId $ProposalId -Governance $Governance"
        }
        default {
            Write-Host "Proposal #$ProposalId is $($proposal.Status.ToLowerInvariant()). It has NOT been executed." -ForegroundColor Yellow
        }
    }
    return $false
}
