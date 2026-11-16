#requires -Version 7.0
<#
.SYNOPSIS
  One-time setup for Defender Live Response renewals: checks the tenant's Defender licence, creates the app
  registration tools/Invoke-C360Defender.ps1 signs in with, and stores its secret in the vault. Dry run by default.
.DESCRIPTION
  Run it yourself on the c360 Docker host, in PowerShell 7 (you sign in to Microsoft Graph as a Global Administrator
  or Privileged Role Administrator; it changes the tenant only with -Apply).
  1. Licence: lists the tenant's subscriptions and the Defender for Endpoint service plans in them.
     WINDEFATP = Defender for Endpoint Plan 2 (Live Response; unsigned scripts can be allowed),
     MDE_SMB = Defender for Business (Live Response; only SIGNED scripts, so publish with -SigningThumbprint),
     MDE_LITE = Plan 1 only (no Live Response: use the scheduled-task agent alone).
  2. -Apply: app registration "C360-Defender-LiveResponse" with WindowsDefenderATP application permissions
     Machine.Read.All, Machine.LiveResponse and Library.Manage, admin consent granted, and a 12-month client secret
     written straight into the SecretManagement vault (C360_SECRET_VAULT) as c360-defender-secret. Never printed.
     A second -Apply reuses the app and only adds a secret when the vault has none (or -NewSecret).
  3. Writes C360_DEFENDER_CLIENT_ID and C360_DEFENDER_TENANT_ID to .env (backup first; other lines kept).
  Not possible by API, so it prints them: turn on Live Response (and, Plan 2 only, unsigned script execution) in
  security.microsoft.com > Settings > Endpoints > Advanced features.
.EXAMPLE
  pwsh -File .\tools\Register-C360DefenderApp.ps1            # licence check + what it would do
  pwsh -File .\tools\Register-C360DefenderApp.ps1 -Apply
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$NewSecret,
    [string]$TenantId,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [string]$Vault,
    [string]$AppName = 'C360-Defender-LiveResponse'
)
$ErrorActionPreference = 'Stop'
$DefenderAppId = 'fc780465-2017-40d4-a0c5-307022471b92'   # WindowsDefenderATP (Microsoft first-party app)
$Roles = 'Machine.Read.All', 'Machine.LiveResponse', 'Library.Manage'
$SecretName = 'c360-defender-secret'
function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
function G($method, $uri, $body) { $p = @{ Method = $method; Uri = "https://graph.microsoft.com/v1.0$uri"; OutputType = 'PSObject' }; if ($body) { $p.Body = ($body | ConvertTo-Json -Depth 8); $p.ContentType = 'application/json' }; Invoke-MgGraphRequest @p }

$envFile = Join-Path $Repo '.env'
$dotenv = @{}
if (Test-Path $envFile) { foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$TenantId = $TenantId ? $TenantId : ($dotenv.C360_DEFENDER_TENANT_ID ? $dotenv.C360_DEFENDER_TENANT_ID : $dotenv.F360_TENANT_ID)
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ?? 'c360')
if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) { throw 'Install the Graph sign-in module first: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' }
if (-not (Get-Command Set-Secret -ErrorAction SilentlyContinue)) { throw 'Microsoft.PowerShell.SecretManagement is not installed.' }

$scopes = @('Organization.Read.All') + ($Apply ? @('Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All') : @('Application.Read.All'))
$connect = @{ Scopes = $scopes; NoWelcome = $true }
if ($TenantId) { $connect.TenantId = $TenantId }
Connect-MgGraph @connect
$ctx = Get-MgContext
$TenantId = $ctx.TenantId
Say "[$($Apply ? 'APPLY' : 'DRYRUN')] tenant $TenantId as $($ctx.Account)"

# ---- 1. Licence ----
$plans = @{ WINDEFATP = 'Defender for Endpoint Plan 2'; MDE_SMB = 'Defender for Business'; MDE_LITE = 'Defender for Endpoint Plan 1' }
$found = @{}
foreach ($sku in (G GET '/subscribedSkus').value) {
    foreach ($sp in $sku.servicePlans | Where-Object { $plans.ContainsKey($_.servicePlanName) }) {
        if ($sp.provisioningStatus -eq 'Success') { $found[$sp.servicePlanName] = "$($sku.skuPartNumber) ($($sku.prepaidUnits.enabled) licences, $($sku.consumedUnits) assigned)" }
    }
}
foreach ($k in $plans.Keys) { Say ("  {0,-30} {1}" -f $plans[$k], ($found[$k] ?? 'not in this tenant')) ($found[$k] ? 'Green' : 'DarkGray') }
$signedOnly = $false
if ($found.WINDEFATP) { Say 'PASS  Licence: Plan 2, Live Response available. Unsigned scripts can be allowed in Advanced features, or sign them.' Green }
elseif ($found.MDE_SMB) { Say 'PASS  Licence: Defender for Business, Live Response available for SIGNED scripts only: publish with -SigningThumbprint.' Green; $signedOnly = $true }
else {
    Say 'FAIL  Licence: no Defender for Endpoint Plan 2 or Defender for Business, so no Live Response. The scheduled-task agent works without it.' Red
    Say "      Fix: a Microsoft 365 Business Premium or Defender for Endpoint Plan 2 trial (security.microsoft.com > trials), assigned to your account, then run this again." Red
    exit 1
}
$res = (G GET "/servicePrincipals?`$filter=appId eq '$DefenderAppId'").value | Select-Object -First 1
if (-not $res) { Say 'FAIL  WindowsDefenderATP is not in the tenant yet: open security.microsoft.com once as an admin (it provisions the service), wait 15 minutes, run again.' Red; exit 1 }
$roleIds = @{}
foreach ($r in $Roles) { $ar = $res.appRoles | Where-Object { $_.value -eq $r -and $_.allowedMemberTypes -contains 'Application' }; if (-not $ar) { throw "WindowsDefenderATP has no application permission $r" }; $roleIds[$r] = $ar.id }

# ---- 2. App registration, consent, secret ----
$app = (G GET "/applications?`$filter=displayName eq '$AppName'").value | Select-Object -First 1
$vaultHas = [bool](Get-SecretInfo -Vault $Vault -Name $SecretName -ErrorAction SilentlyContinue)
Say "App '$AppName': $($app ? "exists ($($app.appId))" : 'will be created'). Permissions: $($Roles -join ', ') + admin consent. Secret in vault ${Vault}: $($vaultHas -and -not $NewSecret ? 'kept' : 'new, 12 months')."
if (-not $Apply) { Say "Dry run only. Apply with: pwsh -File `"$PSCommandPath`" -Apply" Yellow; return }

$rra = @(@{ resourceAppId = $DefenderAppId; resourceAccess = @($Roles | ForEach-Object { @{ id = $roleIds[$_]; type = 'Role' } }) })
if (-not $app) {
    $app = G POST '/applications' @{ displayName = $AppName; signInAudience = 'AzureADMyOrg'; requiredResourceAccess = $rra
        notes = 'c360: runs the renewal script on onboarded devices through Defender Live Response (tools/Invoke-C360Defender.ps1). Secret in the c360 host vault.' }
    Say "Created app $($app.appId)" Green
} else { G PATCH "/applications/$($app.id)" @{ requiredResourceAccess = $rra } | Out-Null }
$sp = (G GET "/servicePrincipals?`$filter=appId eq '$($app.appId)'").value | Select-Object -First 1
if (-not $sp) { $sp = G POST '/servicePrincipals' @{ appId = $app.appId } }
$have = @((G GET "/servicePrincipals/$($sp.id)/appRoleAssignments").value | Where-Object resourceId -eq $res.id | ForEach-Object appRoleId)
foreach ($r in $Roles) {
    if ($roleIds[$r] -in $have) { Say "  consent $r : already granted"; continue }
    G POST "/servicePrincipals/$($res.id)/appRoleAssignedTo" @{ principalId = $sp.id; resourceId = $res.id; appRoleId = $roleIds[$r] } | Out-Null
    Say "  consent $r : granted" Green
}
if ($NewSecret -or -not $vaultHas) {
    $end = (Get-Date).AddMonths(12)
    $pw = G POST "/applications/$($app.id)/addPassword" @{ passwordCredential = @{ displayName = "c360 $(Get-Date -Format yyyy-MM-dd)"; endDateTime = $end.ToUniversalTime().ToString('o') } }
    $sec = ConvertTo-SecureString $pw.secretText -AsPlainText -Force
    $pw = $null
    try { Set-Secret -Vault $Vault -Name $SecretName -Secret $sec -Metadata @{ appId = $app.appId; expires = $end.ToString('yyyy-MM-dd') } }
    catch { Set-Secret -Vault $Vault -Name $SecretName -Secret $sec }
    Say "Secret stored in vault $Vault as $SecretName (expires $($end.ToString('yyyy-MM-dd')); the c360 Secrets page lists it)." Green
}

# ---- 3. .env ----
$want = [ordered]@{ C360_DEFENDER_TENANT_ID = $TenantId; C360_DEFENDER_CLIENT_ID = $app.appId }
$lines = @(if (Test-Path $envFile) { Copy-Item $envFile "$envFile.bak-$(Get-Date -Format yyyyMMddHHmmss)"; Get-Content $envFile | Where-Object { -not ($_ -match '^\s*([A-Z0-9_]+)\s*=' -and $Matches[1] -in $want.Keys) } })
$lines += $want.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }
Set-Content -LiteralPath $envFile -Value $lines -Encoding utf8NoBOM
Say "Wrote C360_DEFENDER_TENANT_ID and C360_DEFENDER_CLIENT_ID to $envFile." Green

Say ''
Say 'In the Defender portal (no API for these), security.microsoft.com > Settings > Endpoints > Advanced features:' Yellow
Say '  - Live Response: On' Yellow
if ($signedOnly) { Say '  - Defender for Business has no unsigned-script switch: publish signed (Invoke-C360Defender.ps1 -Publish -SigningThumbprint <code-signing cert>).' Yellow }
else { Say "  - Live Response unsigned script execution: On (or publish signed with -SigningThumbprint and leave it Off)" Yellow }
Say "Then, after about 5 minutes for consent to apply: pwsh -File `"$(Join-Path $Repo 'tools\Invoke-C360Defender.ps1')`" -Check" Cyan
