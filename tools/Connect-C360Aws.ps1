#requires -Version 7.0
<#
.SYNOPSIS
  Connects c360 to AWS, read-only: one IAM user, one inline read-only policy, one access key kept in the local vault.
  Dry run by default; -Apply makes the changes; -Check prints PASS/FAIL lines only.
.DESCRIPTION
  Run it yourself on the c360 Docker host, in PowerShell 7, from the c360 folder. Nothing to paste: you sign in to
  AWS once in the browser (aws login), and the access key goes straight from AWS into the SecretManagement vault.
  With -Apply it:
    1. Installs or updates the AWS CLI v2 (winget) if it is missing or older than 2.32 (needed for "aws login").
    2. Signs you in (browser) as the account owner or an administrator, profile c360-setup.
    3. Creates IAM user c360-collector (path /c360/, no console password) and sets its only policy, c360-read-only:
       allow  acm:ListCertificates, acm:DescribeCertificate, acm:GetCertificate (public certificate only),
              secretsmanager:ListSecrets, kms:ListKeys, kms:ListAliases, kms:DescribeKey, kms:GetKeyRotationStatus,
              cloudtrail:LookupEvents
       deny   secretsmanager:GetSecretValue, secretsmanager:BatchGetSecretValue, acm:ExportCertificate, kms:Decrypt,
              kms:GenerateDataKey* (so the key can never read a secret value or a private key, even if a broader
              policy is attached later)
    4. Makes an access key when the vault has none (or with -NewKey), stores it in vault secret aws-c360-collector
       (never printed), proves it can list, then deletes the user's older keys. A service the account's organization
       turns off with a service control policy (the AWS Free plan does this to Secrets Manager) is skipped with a
       note, and c360 skips it too. A rerun reuses the user and the key the vault already holds.
    5. Writes C360_AWS_REGIONS to .env, writes the Docker secret file (scripts\Initialize-C360Host.ps1 -Apply) and
       restarts c360 (docker compose up -d --build --force-recreate).
    6. Waits for the first AWS read (up to 3 minutes) and prints PASS/FAIL.
  Cost: $0. ACM and CloudTrail event history calls are free, KMS calls stay inside the KMS free tier, and Secrets
  Manager list calls (billed at $0.05 per 10,000) happen about 120 times a month per region: well under one cent.
  The IAM user, policy and key are free.
.EXAMPLE
  pwsh -File .\tools\Connect-C360Aws.ps1                      # what it would do
  pwsh -File .\tools\Connect-C360Aws.ps1 -Apply               # connect (or repair) AWS
  pwsh -File .\tools\Connect-C360Aws.ps1 -Apply -NewKey       # rotate the access key
  pwsh -File .\tools\Connect-C360Aws.ps1 -Check               # PASS/FAIL lines only
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Check,
    [switch]$NewKey,
    [string[]]$Regions = @('us-east-1', 'us-west-2'),
    [string]$AwsProfile = 'c360-setup',
    [string]$Vault,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot)
)
$ErrorActionPreference = 'Stop'
$UserName = 'c360-collector'
$PolicyName = 'c360-read-only'
$SecretName = 'aws-c360-collector'
function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
function Pass($m) { Say "PASS  $m" Green }
function Fail($m) { Say "FAIL  $m" Red; $script:failed = $true }

$envFile = Join-Path $Repo '.env'
$dotenv = @{}
if (Test-Path $envFile) { foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ?? 'c360')
$HostName = $dotenv.C360_HOST ?? 'c360-host'
$Inbox = Join-Path $Repo 'data\inbox'
$Regions = @($Regions | ForEach-Object { $_ -split '[,; ]+' } | Where-Object { $_ -match '^[a-z]{2}(-gov)?-[a-z]+-\d{1,2}$' } | Select-Object -Unique)
if (-not $Regions) { throw '-Regions needs at least one AWS region, for example us-east-1' }

function Read-Envelope($name) {
    $f = Join-Path $Inbox "$name-$HostName.json"
    if (Test-Path $f) { try { return Get-Content $f -Raw | ConvertFrom-Json } catch { } }
    return $null
}
function Show-Checks {
    $script:failed = $false
    $info = try { Get-SecretInfo -Vault $Vault -Name $SecretName -ErrorAction Stop } catch { $null }
    if ($info) { Pass "vault $Vault holds $SecretName (value not shown)" } else { Fail "vault $Vault has no $SecretName. Fix: pwsh -File .\tools\Connect-C360Aws.ps1 -Apply" }
    if ($dotenv.C360_AWS_REGIONS) { Pass ".env C360_AWS_REGIONS=$($dotenv.C360_AWS_REGIONS)" } else { Fail '.env has no C360_AWS_REGIONS. Fix: pwsh -File .\tools\Connect-C360Aws.ps1 -Apply' }
    $e = Read-Envelope 'awscloud'
    if (-not $e) { Fail "no AWS read yet ($Inbox\awscloud-$HostName.json). Press Run collectors now on the Collectors page, then run this check again." }
    elseif (@($e.errors).Count) { Fail "AWS read $($e.collectedAt) had problems: $(@($e.errors) -join ' | ')" }
    else { Pass "AWS read $($e.collectedAt): $(@($e.certificates).Count) certificates, $(@($e.secrets).Count) secret and key names in $(@($e.aws.regions) -join ', ')" }
    if ($e -and @($e.aws.blocked).Count) { Say "NOTE  skipped, turned off for this AWS account by an organization service control policy (AWS Free plan): $(@($e.aws.blocked) -join ', ')" Yellow }
    $d = Read-Envelope 'detections'
    $runs = @($d.detections.runs | Where-Object { $_.ruleId -like 'A*' })
    $scp = @($runs | Where-Object { $_.state -eq 'off' -and "$($_.message)" -match 'service control policy' })
    if ($runs.Count -and $scp.Count -eq $runs.Count) { Say 'NOTE  Detections: AWS rules A1-A5 are off because CloudTrail is turned off for this account by an organization service control policy (AWS Free plan)' Yellow }
    elseif ($runs.Count -and -not @($runs | Where-Object state -ne 'ok').Count) { Pass "Detections: AWS rules A1-A5 running (last run $($d.collectedAt))" }
    elseif ($runs.Count) { Fail "Detections: AWS rules not all running: $(@($runs | Where-Object state -ne 'ok' | ForEach-Object { "$($_.ruleId) $($_.state)" }) -join ', '). $(@($runs.message | Where-Object { $_ }) | Select-Object -First 1)" }
    else { Fail 'Detections: no AWS rule run yet. Press Run collectors now on the Collectors page, then run this check again.' }
    return -not $script:failed
}

if ($Check) { if (Show-Checks) { exit 0 } else { exit 1 } }

# ---- 1. AWS CLI v2 (2.32 or later, for aws login) ----
function Get-AwsVersion { try { $v = (& aws --version 2>&1 | Out-String); if ($v -match 'aws-cli/(\d+)\.(\d+)\.(\d+)') { return [version]"$($Matches[1]).$($Matches[2]).$($Matches[3])" } } catch { }; return $null }
$ver = Get-AwsVersion
Say "[$($Apply ? 'APPLY' : 'DRYRUN')] AWS CLI: $($ver ? $ver : 'not installed')$($ver -and $ver -lt [version]'2.32.0' ? ' (too old for aws login)' : '')"
if (-not $Apply) {
    Say "Would: $(if (-not $ver -or $ver -lt [version]'2.32.0') { 'install/update the AWS CLI with winget, ' })sign in (browser, profile $AwsProfile), create or repair IAM user $UserName with policy $PolicyName (read-only), $($NewKey ? 'make a new access key' : 'make an access key if the vault has none'), store it in vault $Vault as $SecretName, set C360_AWS_REGIONS=$($Regions -join ','), restart c360 and check the first read." Yellow
    Say 'Dry run only. Re-run with -Apply.' Yellow
    return
}
if (-not (Get-Command Set-Secret -ErrorAction SilentlyContinue)) { throw 'Microsoft.PowerShell.SecretManagement is not installed.' }
if (-not $ver -or $ver -lt [version]'2.32.0') {
    Say '[1/6] Installing/updating the AWS CLI (winget)' Cyan
    winget install --id Amazon.AWSCLI -e --silent --accept-source-agreements --accept-package-agreements | Out-Host
    $env:PATH = "$env:ProgramFiles\Amazon\AWSCLIV2;$env:PATH"
    $ver = Get-AwsVersion
    if (-not $ver -or $ver -lt [version]'2.32.0') { throw "AWS CLI 2.32 or later is needed and winget could not install it. Close this window, open a new PowerShell 7 window and run this script again (a fresh window picks up the new PATH)." }
}
Say "[1/6] AWS CLI $ver" Cyan

# Runs the AWS CLI with JSON output; returns the parsed result, or throws with AWS's own error line.
function Invoke-Aws([string[]]$Arguments, [switch]$AllowFail, [switch]$NoProfile) {
    $a = @($Arguments) + @('--output', 'json') + $(if ($NoProfile) { @() } else { @('--profile', $AwsProfile) })
    $out = & aws @a 2>&1
    $code = $LASTEXITCODE
    $text = ($out | ForEach-Object { "$_" }) -join "`n"
    if ($code) { if ($AllowFail) { return [pscustomobject]@{ failed = $true; error = $text } }; throw "aws $($Arguments[0..1] -join ' '): $text" }
    if ($text.Trim()) { return $text | ConvertFrom-Json } else { return [pscustomobject]@{} }
}

# ---- 2. Sign in ----
$me = Invoke-Aws @('sts', 'get-caller-identity') -AllowFail
if ($me.failed) {
    Say "[2/6] Sign in to AWS in the browser that opens (account owner or an administrator). Profile $AwsProfile." Cyan
    & aws login --profile $AwsProfile --region $Regions[0]
    if ($LASTEXITCODE) { throw 'aws login did not finish. Run this script again and finish the sign-in in the browser.' }
    $me = Invoke-Aws @('sts', 'get-caller-identity')
}
Say "[2/6] Signed in to AWS account $($me.Account) as $($me.Arn)" Cyan

# ---- 3. IAM user and its read-only policy ----
Say "[3/6] IAM user $UserName and policy $PolicyName" Cyan
$user = Invoke-Aws @('iam', 'get-user', '--user-name', $UserName) -AllowFail
if ($user.failed) {
    if ($user.error -notmatch 'NoSuchEntity') { throw "aws iam get-user: $($user.error)" }
    Invoke-Aws @('iam', 'create-user', '--user-name', $UserName, '--path', '/c360/', '--tags', 'Key=purpose,Value=c360 read-only collector') | Out-Null
    Say '        created'
} else { Say '        exists' }
$policy = [ordered]@{
    Version   = '2012-10-17'
    Statement = @(
        [ordered]@{ Sid = 'C360ReadOnly'; Effect = 'Allow'; Resource = '*'; Action = @(
            'acm:ListCertificates', 'acm:DescribeCertificate', 'acm:GetCertificate', 'secretsmanager:ListSecrets',
            'kms:ListKeys', 'kms:ListAliases', 'kms:DescribeKey', 'kms:GetKeyRotationStatus', 'cloudtrail:LookupEvents') },
        [ordered]@{ Sid = 'C360NeverValues'; Effect = 'Deny'; Resource = '*'; Action = @(
            'secretsmanager:GetSecretValue', 'secretsmanager:BatchGetSecretValue', 'acm:ExportCertificate', 'kms:Decrypt', 'kms:GenerateDataKey*') }
    )
}
$policyFile = Join-Path ([IO.Path]::GetTempPath()) "c360-aws-policy-$PID.json"
try {
    Set-Content -LiteralPath $policyFile -Value ($policy | ConvertTo-Json -Depth 6) -Encoding utf8NoBOM
    Invoke-Aws @('iam', 'put-user-policy', '--user-name', $UserName, '--policy-name', $PolicyName, '--policy-document', "file://$policyFile") | Out-Null
} finally { Remove-Item -LiteralPath $policyFile -ErrorAction SilentlyContinue }
Say '        policy set (read-only; secret values and private keys denied)'

# ---- 4. Access key ----
$keys = @((Invoke-Aws @('iam', 'list-access-keys', '--user-name', $UserName)).AccessKeyMetadata)
$stored = try { Get-SecretInfo -Vault $Vault -Name $SecretName -ErrorAction Stop } catch { $null }
$storedId = $stored ? $stored.Metadata["accessKeyId"] : $null
$needKey = $NewKey -or -not $stored -or -not ($keys | Where-Object AccessKeyId -eq $storedId)
if ($needKey) {
    Say "[4/6] New access key for $UserName into vault $Vault as $SecretName (value not shown)" Cyan
    # IAM allows two keys per user: make room by deleting the oldest key the vault does not hold.
    if ($keys.Count -ge 2) {
        $drop = $keys | Where-Object AccessKeyId -ne $storedId | Sort-Object CreateDate | Select-Object -First 1
        Invoke-Aws @('iam', 'delete-access-key', '--user-name', $UserName, '--access-key-id', $drop.AccessKeyId) | Out-Null
        Say "        deleted unused older key $($drop.AccessKeyId)"
    }
    $k = (Invoke-Aws @('iam', 'create-access-key', '--user-name', $UserName)).AccessKey
    $json = [ordered]@{ accessKeyId = $k.AccessKeyId; secretAccessKey = $k.SecretAccessKey } | ConvertTo-Json -Compress
    Set-Secret -Vault $Vault -Name $SecretName -Secret $json -Metadata @{ accessKeyId = $k.AccessKeyId; user = $UserName; created = (Get-Date -Format 'yyyy-MM-dd') }
    $json = $null
    # Prove it: new IAM keys take a few seconds to work everywhere.
    $env:AWS_ACCESS_KEY_ID = $k.AccessKeyId; $env:AWS_SECRET_ACCESS_KEY = $k.SecretAccessKey; $k = $null
    try {
        $ok = $false
        foreach ($try in 1..9) {
            $r = Invoke-Aws @('acm', 'list-certificates', '--region', $Regions[0], '--max-items', '1') -AllowFail -NoProfile
            if (-not $r.failed) { $ok = $true; break }
            Start-Sleep -Seconds 10
        }
        if (-not $ok) { throw "The new key does not work yet: $($r.error)" }
        $blocked = @()
        foreach ($t in @(@('secretsmanager', 'list-secrets', '--max-results', '1'), @('kms', 'list-keys', '--limit', '1'), @('cloudtrail', 'lookup-events', '--max-results', '1'))) {
            $r = Invoke-Aws (@($t) + @('--region', $Regions[0])) -AllowFail -NoProfile
            # An explicit deny in the organization's service control policy (the AWS Free plan turns some services
            # off): no IAM policy can allow it, so c360 skips that service. Anything else is a real problem.
            if ($r.failed -and $r.error -match 'service control policy') { $blocked += $t[0]; continue }
            if ($r.failed) { throw "The new key cannot run aws $($t[0]) $($t[1]): $($r.error)" }
        }
        if ($blocked) { Say "        skipped (turned off for this account by an organization service control policy, for example the AWS Free plan): $($blocked -join ', ')" Yellow }
        $probe = 'c360-deny-probe'   # a secret name that need not exist: the explicit Deny answers first
        $r = Invoke-Aws @('secretsmanager', 'get-secret-value', '--secret-id', $probe, '--region', $Regions[0]) -AllowFail -NoProfile
        if ($blocked -notcontains 'secretsmanager' -and (-not $r.failed -or $r.error -notmatch 'AccessDenied')) { Say "        note: expected AccessDenied for get-secret-value, got: $($r.error)" Yellow }
        Say "        key works: lists $((@('ACM') + @(@{ secretsmanager = 'Secrets Manager'; kms = 'KMS'; cloudtrail = 'CloudTrail' }.GetEnumerator() | Where-Object { $_.Key -notin $blocked } | ForEach-Object Value | Sort-Object)) -join ', '); reading a secret value is denied" Green
    } finally { Remove-Item Env:AWS_ACCESS_KEY_ID, Env:AWS_SECRET_ACCESS_KEY -ErrorAction SilentlyContinue }
    $newId = (Get-SecretInfo -Vault $Vault -Name $SecretName).Metadata["accessKeyId"]
    foreach ($old in $keys | Where-Object { $_.AccessKeyId -ne $newId }) {
        Invoke-Aws @('iam', 'delete-access-key', '--user-name', $UserName, '--access-key-id', $old.AccessKeyId) -AllowFail | Out-Null
        Say "        deleted old key $($old.AccessKeyId)"
    }
} else { Say "[4/6] Access key $storedId is in vault $Vault and still active on $UserName (rotate with -NewKey)" Cyan }

# ---- 5. .env, Docker secret file, restart ----
Say "[5/6] .env C360_AWS_REGIONS=$($Regions -join ','), Docker secret file, restart c360" Cyan
$want = [ordered]@{ C360_AWS_REGIONS = ($Regions -join ',') }
$lines = @(if (Test-Path $envFile) { Copy-Item $envFile "$envFile.bak-$(Get-Date -Format yyyyMMddHHmmss)"; Get-Content $envFile | Where-Object { -not ($_ -match '^\s*([A-Z0-9_]+)\s*=' -and $Matches[1] -in $want.Keys) } })
$lines += $want.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }
Set-Content -LiteralPath $envFile -Value $lines -Encoding utf8NoBOM
$dotenv.C360_AWS_REGIONS = $want.C360_AWS_REGIONS
& pwsh -NoProfile -File (Join-Path $Repo 'scripts\Initialize-C360Host.ps1') -Apply
if ($LASTEXITCODE) { throw 'scripts\Initialize-C360Host.ps1 failed (see above).' }
$started = (Get-Date).ToUniversalTime()
Push-Location $Repo
try { docker compose up -d --build --force-recreate; if ($LASTEXITCODE) { throw 'docker compose failed.' } } finally { Pop-Location }

# ---- 6. First read ----
Say '[6/6] Waiting for the first AWS read (up to 3 minutes)' Cyan
$deadline = (Get-Date).AddMinutes(3)
do {
    Start-Sleep -Seconds 10
    $e = Read-Envelope 'awscloud'
    $d = Read-Envelope 'detections'
    $fresh = $e -and ([datetime]$e.collectedAt).ToUniversalTime() -ge $started.AddSeconds(-5) -and $d -and ([datetime]$d.collectedAt).ToUniversalTime() -ge $started.AddSeconds(-5)
} until ($fresh -or (Get-Date) -gt $deadline)
$ok = Show-Checks
Say ''
if ($ok) { Say 'AWS is connected. Open Inventory > Secrets (AWS rows), the certificate pages (ACM certificates) and Detections (rules A1-A5).' Green }
else { Say 'Not all checks passed (see FAIL lines above).' Yellow }
Say 'Check: pwsh -File .\tools\Connect-C360Aws.ps1 -Check' Cyan
if (-not $ok) { exit 1 }
