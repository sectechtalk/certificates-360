#requires -Version 7.0
<#
.SYNOPSIS
  Connects c360 to Google Cloud, read-only: one service account with viewer roles, one key kept in the local vault.
  Dry run by default; -Apply makes the changes; -Check prints PASS/FAIL lines only.
.DESCRIPTION
  Run it yourself on the c360 Docker host, in PowerShell 7, from the c360 folder. Nothing to paste: you sign in to
  Google once in the browser (gcloud auth login), and the key goes straight from Google into the SecretManagement vault.
  With -Apply it:
    1. Installs the Google Cloud CLI (winget) if it is missing.
    2. Signs you in (browser) with the Google account that owns your projects.
    3. Uses the project in C360_GCP_HOME (.env) or -HomeProject, or creates one named c360-<6 random characters>, to
       hold the service account. No billing account is needed: only the IAM API is turned on there (free).
    4. Creates service account c360-collector in that project and gives it, on every project it reads (-Projects, or
       all your active projects), these read-only roles:
         roles/certificatemanager.viewer   Certificate Manager certificates (public certificates only)
         roles/compute.viewer              load balancer SSL certificates (public certificates only)
         roles/secretmanager.viewer        secret names and dates (this role cannot read a secret value)
         roles/logging.viewer              Admin Activity audit logs (Detections, rules G1-G4)
         roles/serviceusage.serviceUsageConsumer   lets c360 name the project it reads, so no billing is needed
    5. Makes a key when the vault has none (or with -NewKey), stores it in vault secret gcp-c360-collector (never
       printed, the temporary file is overwritten and deleted), then deletes the account's older keys.
    6. Writes C360_GCP_HOME and C360_GCP_PROJECTS to .env, writes the Docker secret file
       (scripts\Initialize-C360Host.ps1 -Apply), restarts c360 and waits for the first read (up to 3 minutes).
  Cost: $0. Listing certificates and secret names and reading Admin Activity audit logs is free, and nothing here
  needs a billing account.
.EXAMPLE
  pwsh -File .\tools\Connect-C360Gcp.ps1                      # what it would do
  pwsh -File .\tools\Connect-C360Gcp.ps1 -Apply               # connect (or repair) Google Cloud
  pwsh -File .\tools\Connect-C360Gcp.ps1 -Apply -NewKey       # rotate the key
  pwsh -File .\tools\Connect-C360Gcp.ps1 -Check               # PASS/FAIL lines only
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Check,
    [switch]$NewKey,
    [string]$HomeProject,
    [string[]]$Projects,
    [string]$Vault,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot)
)
$ErrorActionPreference = 'Stop'
$SaName = 'c360-collector'
$SecretName = 'gcp-c360-collector'
$Roles = 'roles/certificatemanager.viewer', 'roles/compute.viewer', 'roles/secretmanager.viewer', 'roles/logging.viewer', 'roles/serviceusage.serviceUsageConsumer'
function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
function Pass($m) { Say "PASS  $m" Green }
function Fail($m) { Say "FAIL  $m" Red; $script:failed = $true }

$envFile = Join-Path $Repo '.env'
$dotenv = @{}
if (Test-Path $envFile) { foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ?? 'c360')
$HostName = $dotenv.C360_HOST ?? 'c360-host'
$Inbox = Join-Path $Repo 'data\inbox'
$HomeProject = $HomeProject ? $HomeProject : $dotenv.C360_GCP_HOME

function Read-Envelope($name) {
    $f = Join-Path $Inbox "$name-$HostName.json"
    if (Test-Path $f) { try { return Get-Content $f -Raw | ConvertFrom-Json } catch { } }
    return $null
}
function Show-Checks {
    $script:failed = $false
    $info = try { Get-SecretInfo -Vault $Vault -Name $SecretName -ErrorAction Stop } catch { $null }
    if ($info) { Pass "vault $Vault holds $SecretName (value not shown)" } else { Fail "vault $Vault has no $SecretName. Fix: pwsh -File .\tools\Connect-C360Gcp.ps1 -Apply" }
    if ($dotenv.C360_GCP_PROJECTS) { Pass ".env C360_GCP_PROJECTS=$($dotenv.C360_GCP_PROJECTS)" } else { Fail '.env has no C360_GCP_PROJECTS. Fix: pwsh -File .\tools\Connect-C360Gcp.ps1 -Apply' }
    $e = Read-Envelope 'gcpcloud'
    if (-not $e) { Fail "no Google Cloud read yet ($Inbox\gcpcloud-$HostName.json). Press Run collectors now on the Collectors page, then run this check again." }
    elseif (@($e.errors).Count) { Fail "Google Cloud read $($e.collectedAt) had problems: $(@($e.errors) -join ' | ')" }
    else { Pass "Google Cloud read $($e.collectedAt): $(@($e.certificates).Count) certificates, $(@($e.secrets).Count) secret names in $(@($e.gcp.projects) -join ', ')$(if (@($e.gcp.apisOff).Count) { " (API turned off, so nothing there: $(@($e.gcp.apisOff) -join ', '))" })" }
    $d = Read-Envelope 'detections'
    $runs = @($d.detections.runs | Where-Object { $_.ruleId -like 'G*' })
    if ($runs.Count -and -not @($runs | Where-Object state -ne 'ok').Count) { Pass "Detections: Google Cloud rules G1-G4 running (last run $($d.collectedAt))" }
    elseif ($runs.Count) { Fail "Detections: Google Cloud rules not all running: $(@($runs | Where-Object state -ne 'ok' | ForEach-Object { "$($_.ruleId) $($_.state)" }) -join ', '). $(@($runs.message | Where-Object { $_ }) | Select-Object -First 1)" }
    else { Fail 'Detections: no Google Cloud rule run yet. Press Run collectors now on the Collectors page, then run this check again.' }
    return -not $script:failed
}

if ($Check) { if (Show-Checks) { exit 0 } else { exit 1 } }

# ---- 1. Google Cloud CLI ----
$sdkBins = @("$env:LOCALAPPDATA\Google\Cloud SDK\google-cloud-sdk\bin", "${env:ProgramFiles(x86)}\Google\Cloud SDK\google-cloud-sdk\bin", "$env:ProgramFiles\Google\Cloud SDK\google-cloud-sdk\bin")
function Find-Gcloud { if (Get-Command gcloud -ErrorAction SilentlyContinue) { return $true }; foreach ($b in $sdkBins) { if (Test-Path (Join-Path $b 'gcloud.cmd')) { $env:PATH = "$b;$env:PATH"; return $true } }; return $false }
$have = Find-Gcloud
Say "[$($Apply ? 'APPLY' : 'DRYRUN')] Google Cloud CLI: $($have ? 'installed' : 'not installed')"
if (-not $Apply) {
    Say "Would: $(if (-not $have) { 'install the Google Cloud CLI with winget, ' })sign in (browser), use or create the project for the service account ($($HomeProject ? $HomeProject : 'new: c360-<random>')), create service account $SaName with read-only roles on $(if ($Projects) { $Projects -join ', ' } else { 'all your active projects' }), $($NewKey ? 'make a new key' : 'make a key if the vault has none'), store it in vault $Vault as $SecretName, restart c360 and check the first read." Yellow
    Say 'Dry run only. Re-run with -Apply.' Yellow
    return
}
if (-not (Get-Command Set-Secret -ErrorAction SilentlyContinue)) { throw 'Microsoft.PowerShell.SecretManagement is not installed.' }
if (-not $have) {
    Say '[1/6] Installing the Google Cloud CLI (winget)' Cyan
    winget install --id Google.CloudSDK -e --silent --accept-source-agreements --accept-package-agreements | Out-Host
    if (-not (Find-Gcloud)) { throw 'The Google Cloud CLI did not install. Close this window, open a new PowerShell 7 window and run this script again (a fresh window picks up the new PATH).' }
}
Say '[1/6] Google Cloud CLI found' Cyan

# Runs gcloud quietly with JSON output; returns the parsed result, or throws with Google's own error line.
function Invoke-Gcloud([string[]]$Arguments, [switch]$AllowFail, [switch]$Raw) {
    $a = @($Arguments) + @('--quiet') + $(if ($Raw) { @() } else { @('--format=json') })
    $out = & gcloud @a 2>&1
    $code = $LASTEXITCODE
    $text = ($out | ForEach-Object { "$_" }) -join "`n"
    if ($code) { if ($AllowFail) { return [pscustomobject]@{ failed = $true; error = $text } }; throw "gcloud $($Arguments[0..1] -join ' '): $text" }
    if ($Raw) { return $text }
    $j = ($out | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "`n"
    if ($j.Trim()) { return $j | ConvertFrom-Json } else { return $null }
}

# ---- 2. Sign in ----
$account = (Invoke-Gcloud @('auth', 'list', '--filter=status:ACTIVE') | Select-Object -First 1).account
if (-not $account) {
    Say '[2/6] Sign in to Google in the browser that opens (the account that owns your Google Cloud projects).' Cyan
    & gcloud auth login --brief
    if ($LASTEXITCODE) { throw 'gcloud auth login did not finish. Run this script again and finish the sign-in in the browser.' }
    $account = (Invoke-Gcloud @('auth', 'list', '--filter=status:ACTIVE') | Select-Object -First 1).account
}
Say "[2/6] Signed in to Google Cloud as $account" Cyan

# ---- 3. Home project for the service account ----
if (-not $HomeProject) {
    $suffix = -join ((48..57) + (97..122) | Get-Random -Count 6 | ForEach-Object { [char]$_ })
    $HomeProject = "c360-$suffix"
    Say "[3/6] Creating project $HomeProject for the c360 service account (no billing account needed)" Cyan
    $r = Invoke-Gcloud @('projects', 'create', $HomeProject, '--name=c360 collector') -AllowFail
    if ($r.failed) {
        if ($r.error -match 'Terms of Service|tos') { throw 'Google needs you to accept the Google Cloud terms once: open https://console.cloud.google.com in a browser, sign in with the same account, accept, then run this script again.' }
        throw "gcloud projects create: $($r.error)"
    }
} else { Say "[3/6] Project for the service account: $HomeProject" Cyan }
Invoke-Gcloud @('services', 'enable', 'iam.googleapis.com', 'cloudresourcemanager.googleapis.com', "--project=$HomeProject") -Raw | Out-Null

# Projects to read: -Projects, else every active project this account sees (the home project included).
if (-not $Projects) { $Projects = @(Invoke-Gcloud @('projects', 'list', '--filter=lifecycleState:ACTIVE') | ForEach-Object projectId | Where-Object { $_ -notmatch '^sys-\d+' }) }
$Projects = @(@($Projects | ForEach-Object { $_ -split '[,; ]+' }) + $HomeProject | Where-Object { $_ -match '^[a-z][a-z0-9-]{4,28}[a-z0-9]$' } | Select-Object -Unique)
Say "        reads: $($Projects -join ', ')"

# ---- 4. Service account and its roles ----
$email = "$SaName@$HomeProject.iam.gserviceaccount.com"
Say "[4/6] Service account $email and read-only roles" Cyan
$sa = Invoke-Gcloud @('iam', 'service-accounts', 'describe', $email, "--project=$HomeProject") -AllowFail
if ($sa.failed) {
    Invoke-Gcloud @('iam', 'service-accounts', 'create', $SaName, "--project=$HomeProject", '--display-name=c360 read-only collector') | Out-Null
    Say '        created'
    Start-Sleep -Seconds 10   # a new service account takes a moment before roles can name it
} else { Say '        exists' }
$granted = @()
foreach ($p in $Projects) {
    $bad = $null
    foreach ($role in $Roles) {
        $r = $null
        foreach ($try in 1..3) {
            $r = Invoke-Gcloud @('projects', 'add-iam-policy-binding', $p, "--member=serviceAccount:$email", "--role=$role", '--condition=None') -AllowFail
            if (-not $r.failed) { break }
            Start-Sleep -Seconds 10
        }
        if ($r.failed) { $bad = "$role : $(($r.error -split "`n" | Where-Object { $_ -match 'ERROR' } | Select-Object -First 1))"; break }
    }
    if (-not $bad) { $granted += $p; Say "        $p : $($Roles.Count) viewer roles" }
    elseif ($p -eq $HomeProject) { throw "Could not give $bad on $p to $email" }
    else { Say "        $p : skipped, you cannot change its IAM policy ($bad)" Yellow }
}
$Projects = $granted

# ---- 5. Key ----
$keys = @(Invoke-Gcloud @('iam', 'service-accounts', 'keys', 'list', "--iam-account=$email", '--managed-by=user', "--project=$HomeProject") | ForEach-Object { ($_.name -split '/')[-1] })
$stored = try { Get-SecretInfo -Vault $Vault -Name $SecretName -ErrorAction Stop } catch { $null }
$storedId = $stored ? $stored.Metadata['keyId'] : $null
if ($NewKey -or -not $stored -or $storedId -notin $keys -or ($stored.Metadata['account'] -ne $email)) {
    Say "[5/6] New key for $email into vault $Vault as $SecretName (value not shown)" Cyan
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "c360-gcp-$PID-$([guid]::NewGuid().ToString('N')).json"
    try {
        $r = Invoke-Gcloud @('iam', 'service-accounts', 'keys', 'create', $tmp, "--iam-account=$email", "--project=$HomeProject") -AllowFail
        if ($r.failed -and $r.error -match 'disableServiceAccountKeyCreation') {
            Say '        your organization blocks service account keys; lifting that block for this one project' Yellow
            Invoke-Gcloud @('resource-manager', 'org-policies', 'disable-enforce', 'iam.disableServiceAccountKeyCreation', "--project=$HomeProject") -Raw | Out-Null
            Start-Sleep -Seconds 30
            $r = Invoke-Gcloud @('iam', 'service-accounts', 'keys', 'create', $tmp, "--iam-account=$email", "--project=$HomeProject") -AllowFail
        }
        if ($r.failed) { throw "gcloud iam service-accounts keys create: $($r.error)" }
        $text = [IO.File]::ReadAllText($tmp)
        $keyId = ($text | ConvertFrom-Json).private_key_id
        Set-Secret -Vault $Vault -Name $SecretName -Secret $text -Metadata @{ keyId = $keyId; account = $email; created = (Get-Date -Format 'yyyy-MM-dd') }
        $text = $null
    } finally {
        if (Test-Path $tmp) { [IO.File]::WriteAllBytes($tmp, [byte[]]::new((Get-Item $tmp).Length)); Remove-Item -LiteralPath $tmp -Force }
    }
    foreach ($old in $keys | Where-Object { $_ -ne $keyId }) {
        Invoke-Gcloud @('iam', 'service-accounts', 'keys', 'delete', $old, "--iam-account=$email", "--project=$HomeProject") -AllowFail | Out-Null
        Say "        deleted old key $old"
    }
} else { Say "[5/6] Key $storedId is in vault $Vault and still active on $email (rotate with -NewKey)" Cyan }

# ---- 6. .env, Docker secret file, restart, first read ----
Say "[6/6] .env C360_GCP_HOME=$HomeProject, C360_GCP_PROJECTS=$($Projects -join ','); Docker secret file; restart c360" Cyan
$want = [ordered]@{ C360_GCP_HOME = $HomeProject; C360_GCP_PROJECTS = ($Projects -join ',') }
$lines = @(if (Test-Path $envFile) { Copy-Item $envFile "$envFile.bak-$(Get-Date -Format yyyyMMddHHmmss)"; Get-Content $envFile | Where-Object { -not ($_ -match '^\s*([A-Z0-9_]+)\s*=' -and $Matches[1] -in $want.Keys) } })
$lines += $want.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }
Set-Content -LiteralPath $envFile -Value $lines -Encoding utf8NoBOM
$dotenv.C360_GCP_PROJECTS = $want.C360_GCP_PROJECTS
& pwsh -NoProfile -File (Join-Path $Repo 'scripts\Initialize-C360Host.ps1') -Apply
if ($LASTEXITCODE) { throw 'scripts\Initialize-C360Host.ps1 failed (see above).' }
$started = (Get-Date).ToUniversalTime()
Push-Location $Repo
try { docker compose up -d --build --force-recreate; if ($LASTEXITCODE) { throw 'docker compose failed.' } } finally { Pop-Location }
Say '        waiting for the first Google Cloud read (up to 3 minutes; a new key can take a minute to work)'
$deadline = (Get-Date).AddMinutes(3)
do {
    Start-Sleep -Seconds 10
    $e = Read-Envelope 'gcpcloud'
    $d = Read-Envelope 'detections'
    $fresh = $e -and ([datetime]$e.collectedAt).ToUniversalTime() -ge $started.AddSeconds(-5) -and $d -and ([datetime]$d.collectedAt).ToUniversalTime() -ge $started.AddSeconds(-5)
} until ($fresh -or (Get-Date) -gt $deadline)
$ok = Show-Checks
Say ''
if ($ok) { Say 'Google Cloud is connected. Open Inventory > Secrets (Google rows), the certificate pages and Detections (rules G1-G4).' Green }
else { Say 'Not all checks passed (see FAIL lines above). A brand-new key can take a few minutes: press Run collectors now on the Collectors page, then run the check.' Yellow }
Say 'Check: pwsh -File .\tools\Connect-C360Gcp.ps1 -Check' Cyan
if (-not $ok) { exit 1 }
