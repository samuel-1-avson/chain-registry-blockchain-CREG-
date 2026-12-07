param(
    [switch]$Broadcast,
    [string]$RpcUrl,
    [string]$Manifest,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'r9-ceremony.json')
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
if (-not $Manifest) { $Manifest = [string]$cfg.manifest }
if (-not $RpcUrl)   { $RpcUrl   = [string]$cfg.rpcUrl }
$project = $env:CREG_GCP_PROJECT   # never committed: G-26 forbids project identifiers in the repo
$keyName = [string]$cfg.keyNames.deployer
$expectedDeployer = [string]$cfg.deployer
$signers = @($cfg.signers | Where-Object { $_ })
$threshold = [string]$cfg.threshold
$signerCount = $signers.Count

$placeholders = @()
if (-not $RpcUrl)           { $placeholders += 'rpcUrl' }
if (-not $project)          { $placeholders += 'CREG_GCP_PROJECT (env)' }
if (-not $expectedDeployer) { $placeholders += 'deployer' }
if ($signerCount -eq 0)     { $placeholders += 'signers' }
if ($Manifest -match 'TBD') { $placeholders += 'manifest' }

if (-not $Broadcast) {
    Write-Output 'R9 fresh-Sepolia ceremony plan (prepared, nothing broadcast)'
    Write-Output "  chain id        : $($cfg.chainId) (Ethereum Sepolia)"
    Write-Output "  manifest        : $Manifest"
    Write-Output "  deployer        : $(if ($expectedDeployer) { $expectedDeployer } else { '<unset>' })"
    Write-Output "  signers         : $(if ($signerCount) { $signers -join ', ' } else { '<unset>' })"
    Write-Output "  governance      : $threshold-of-$signerCount"
    Write-Output "  rpc             : $(if ($RpcUrl) { $RpcUrl } else { '<unset>' })"
    Write-Output "  verify via      : $(@($cfg.verifyRpcUrls) -join ', ')"
    Write-Output "  rpc note        : $($cfg.rpcNote)"
    Write-Output "  key name        : $keyName"
    Write-Output "  contracts       : $($cfg.contracts -join ', ')"
    Write-Output "  not deployed    : $($cfg.omitted -join ', ')"
    Write-Output "  validator roster: $($cfg.validatorRoster.count) validators, quorum $($cfg.validatorRoster.quorum) ($($cfg.validatorRoster.hosts -join ', '))"
    Write-Output "  placeholders    : $(if ($placeholders.Count) { $placeholders -join ', ' } else { 'none' })"
    if ($placeholders.Count) {
        Write-Output 'Blocked until the placeholders above are filled. CREG_GCP_PROJECT is set in the shell at run time and is never written to the repo.'
    }
    exit 0
}

if ($placeholders.Count) {
    throw "Refusing to broadcast: unset $($placeholders -join ', ')."
}



$forge = Join-Path $repoRoot 'testnet/.tools/foundry/forge.exe'
if (-not (Test-Path -LiteralPath $forge)) { throw 'Foundry forge.exe is missing.' }
if (Test-Path -LiteralPath (Join-Path $repoRoot $manifest)) {
    throw 'Phase C deployment manifest already exists; inspect the previous broadcast before retrying.'
}

$key = (& gcloud secrets versions access latest --secret $keyName --project $project)
if ($LASTEXITCODE -ne 0) {
    throw 'Could not read the new Phase C treasury/deployer key from Secret Manager.'
}
$key = ([string]$key).Trim()
if ($key -notmatch '^0x[0-9a-fA-F]{64}$') { throw 'New Phase C treasury/deployer key has invalid format.' }
$env:DEPLOYER_KEY = $key
$key = $null
try {
    Push-Location $repoRoot
    $actualDeployer = (& node -e 'const {ethers}=require("./scripts/evm-tool/node_modules/ethers");try{console.log(new ethers.Wallet((process.env.DEPLOYER_KEY||"").trim()).address)}catch{console.error("Invalid deployer key");process.exitCode=1}').Trim()
    if ($LASTEXITCODE -ne 0 -or $actualDeployer.ToLowerInvariant() -ne $expectedDeployer.ToLowerInvariant()) {
        throw 'Secret Manager deployer key does not match the approved Phase C address.'
    }
    $env:SEPOLIA_RPC_URL = $RpcUrl
    $env:GOVERNANCE_THRESHOLD = $threshold
    $env:EXPECT_SIGNERS = [string]$signerCount
    $env:EXPECT_THRESHOLD = $threshold
    $env:GENESIS_SIGNERS = ConvertTo-Json -InputObject $signers -Compress
    $env:DEPLOYMENT_MANIFEST_PATH = $manifest
    [Environment]::SetEnvironmentVariable('CREG_BRIDGE_KEY', $null, 'Process')
    [Environment]::SetEnvironmentVariable('FAUCET_ADDRESS', $null, 'Process')
    [Environment]::SetEnvironmentVariable('FINALIZE_RELAY_ADDRESS', $null, 'Process')

    $chainId = (& node -e 'const {ethers}=require("./scripts/evm-tool/node_modules/ethers");const p=new ethers.JsonRpcProvider(process.env.SEPOLIA_RPC_URL);p.getNetwork().then(n=>console.log(String(n.chainId))).catch(e=>{console.error(e.message);process.exitCode=1})').Trim()
    if ($LASTEXITCODE -ne 0 -or $chainId -ne '11155111') { throw 'RPC is not live Ethereum Sepolia.' }
    $balance = (& node -e 'const {ethers}=require("./scripts/evm-tool/node_modules/ethers");try{const p=new ethers.JsonRpcProvider(process.env.SEPOLIA_RPC_URL);p.getBalance(new ethers.Wallet((process.env.DEPLOYER_KEY||"").trim()).address).then(x=>console.log(String(x))).catch(()=>{console.error("Balance query failed");process.exitCode=1})}catch{console.error("Invalid deployer key");process.exitCode=1}').Trim()
    if ($LASTEXITCODE -ne 0 -or [System.Numerics.BigInteger]::Parse($balance) -le 0) {
        throw "Fresh deployer $expectedDeployer needs real Sepolia ETH before broadcast."
    }

    Write-Output "Broadcasting fresh real Sepolia contracts from $actualDeployer with 2-of-3 governance."
    & $forge script contracts/script/DeploySepolia.s.sol:DeploySepolia `
        --rpc-url $RpcUrl --broadcast --skip-simulation --slow --chain-id 11155111 -vv
    if ($LASTEXITCODE -ne 0) { throw 'Phase C Sepolia deployment failed; inspect Foundry broadcast records before retrying.' }
    if (-not (Test-Path -LiteralPath (Join-Path $repoRoot $manifest))) {
        throw 'Broadcast completed but the Phase C deployment manifest is missing.'
    }
    Copy-Item -LiteralPath (Join-Path $repoRoot $manifest) -Destination (Join-Path $PSScriptRoot 'deployment-manifest.json') -Force
    Write-Output "Phase C Sepolia manifest: $manifest"
} finally {
    [Environment]::SetEnvironmentVariable('DEPLOYER_KEY', $null, 'Process')
    Pop-Location
}
