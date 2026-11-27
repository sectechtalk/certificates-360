#requires -Version 7.0
<#
.SYNOPSIS
  Gives the c360 collector app the two read-only Microsoft Graph permissions the Detections page needs. Dry run by
  default; -Check prints PASS/FAIL lines only.
.DESCRIPTION
  Run it yourself on the c360 Docker host, in PowerShell 7, from the c360 folder. You sign in to Microsoft Graph as a
  Global Administrator or Privileged Role Administrator; the tenant changes only with -Apply.
  The collector app is the one the entra collector already uses (F360_CLIENT_ID in .env). This script adds, with
  admin consent:
    ThreatHunting.Read.All   run advanced hunting queries in Microsoft Defender (rules D1-D5). Read-only. Included
                             with Defender for Endpoint P2 / Microsoft 365 Defender; no Sentinel, no extra cost.
    AuditLog.Read.All        read the Entra audit log (rules E1-E2). Read-only.
  It also lists both on the app registration (API permissions) so the portal shows them. Nothing else changes: no
  new app, no new secret, no change to the container. The next collection (hourly, or "Run collectors now" on the
  Collectors page) picks the permissions up, because every run asks Entra for a fresh token.
.EXAMPLE
  pwsh -File .\tools\Grant-C360DetectionsAccess.ps1             # what it would do
  pwsh -File .\tools\Grant-C360DetectionsAccess.ps1 -Apply      # grant both permissions with admin consent
  pwsh -File .\tools\Grant-C360DetectionsAccess.ps1 -Check      # PASS/FAIL lines only
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Check,
    [string]$ClientId,
    [string]$TenantId,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot)
)
$ErrorActionPreference = 'Stop'
$GraphAppId = '00000003-0000-0000-c000-000000000000'   # Microsoft Graph (first-party)
$Roles = 'ThreatHunting.Read.All', 'AuditLog.Read.All'
function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
function G($method, $uri, $body) { $p = @{ Method = $method; Uri = "https://graph.microsoft.com/v1.0$uri"; OutputType = 'PSObject' }; if ($body) { $p.Body = ($body | ConvertTo-Json -Depth 8); $p.ContentType = 'application/json' }; Invoke-MgGraphRequest @p }

$envFile = Join-Path $Repo '.env'
$dotenv = @{}
if (Test-Path $envFile) { foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$ClientId = $ClientId ? $ClientId : $dotenv.F360_CLIENT_ID
$TenantId = $TenantId ? $TenantId : $dotenv.F360_TENANT_ID
if (-not $ClientId) { throw "No collector app: F360_CLIENT_ID is not in $envFile. Pass -ClientId <app id> or set up the entra collector first." }
if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) { throw 'Install the Graph sign-in module first: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' }

$scopes = $Apply ? @('Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All') : @('Application.Read.All')
$connect = @{ Scopes = $scopes; NoWelcome = $true }
if ($TenantId) { $connect.TenantId = $TenantId }
Connect-MgGraph @connect
$ctx = Get-MgContext
if (-not $Check) { Say "[$($Apply ? 'APPLY' : 'DRYRUN')] tenant $($ctx.TenantId) as $($ctx.Account)" }

$graph = (G GET "/servicePrincipals?`$filter=appId eq '$GraphAppId'").value | Select-Object -First 1
if (-not $graph) { throw 'Microsoft Graph service principal not found in this tenant.' }
$roleIds = @{}
foreach ($r in $Roles) {
    $ar = $graph.appRoles | Where-Object { $_.value -eq $r -and $_.allowedMemberTypes -contains 'Application' }
    if (-not $ar) { throw "Microsoft Graph has no application permission $r" }
    $roleIds[$r] = $ar.id
}
$app = (G GET "/applications?`$filter=appId eq '$ClientId'").value | Select-Object -First 1
$sp = (G GET "/servicePrincipals?`$filter=appId eq '$ClientId'").value | Select-Object -First 1
if (-not $app -or -not $sp) { Say "FAIL  Collector app $ClientId not found in tenant $($ctx.TenantId) (app registration or its enterprise app is missing)." Red; exit 1 }
$have = @((G GET "/servicePrincipals/$($sp.id)/appRoleAssignments").value | Where-Object resourceId -eq $graph.id | ForEach-Object appRoleId)
$missing = @($Roles | Where-Object { $roleIds[$_] -notin $have })

if ($Check -or -not $Apply) {
    foreach ($r in $Roles) {
        if ($roleIds[$r] -in $have) { Say "PASS  $($app.displayName): $r granted (admin consent)" Green }
        else { Say "FAIL  $($app.displayName): $r not granted. Fix: pwsh -File .\tools\Grant-C360DetectionsAccess.ps1 -Apply" Red }
    }
    if ($Check) { exit ($missing.Count ? 1 : 0) }
    if ($missing.Count) { Say "Dry run only. -Apply grants $($missing -join ' and ') to $($app.displayName) ($ClientId) with admin consent." Yellow }
    else { Say 'Nothing to do: both permissions are granted.' Green }
    return
}

# Keep every permission the app registration already lists; add the two Graph roles to its Graph entry.
$rra = @($app.requiredResourceAccess | ForEach-Object { @{ resourceAppId = $_.resourceAppId; resourceAccess = @($_.resourceAccess | ForEach-Object { @{ id = $_.id; type = $_.type } }) } })
$entry = $rra | Where-Object { $_.resourceAppId -eq $GraphAppId } | Select-Object -First 1
if (-not $entry) { $entry = @{ resourceAppId = $GraphAppId; resourceAccess = @() }; $rra += $entry }
foreach ($r in $Roles) { if (-not ($entry.resourceAccess | Where-Object { $_.id -eq $roleIds[$r] })) { $entry.resourceAccess += @{ id = $roleIds[$r]; type = 'Role' } } }
G PATCH "/applications/$($app.id)" @{ requiredResourceAccess = $rra } | Out-Null
foreach ($r in $Roles) {
    if ($roleIds[$r] -in $have) { Say "  consent $r : already granted"; continue }
    G POST "/servicePrincipals/$($graph.id)/appRoleAssignedTo" @{ principalId = $sp.id; resourceId = $graph.id; appRoleId = $roleIds[$r] } | Out-Null
    Say "  consent $r : granted" Green
}
Say 'Done. The next collection uses them: press "Run collectors now" on the Collectors page, then open Detections.' Green
Say 'Check: pwsh -File .\tools\Grant-C360DetectionsAccess.ps1 -Check' Cyan
