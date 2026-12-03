#requires -Version 7.0
<#
.SYNOPSIS
  Points a host name at the c360 public demo on GitHub Pages: one GoDaddy CNAME record, then live checks.
  Dry run by default (checks only); -Apply adds the record.
.DESCRIPTION
  The public demo is static files on GitHub Pages (.github/workflows/pages.yml). GitHub serves a custom name once:
    1. the repo's Pages settings name it (Settings > Pages > Custom domain), and
    2. DNS has CNAME <name> -> <owner>.github.io.
  This script does step 2 at GoDaddy and checks both. It never overwrites or deletes a record: if the name already has
  an A record or a CNAME pointing somewhere else, it stops and says so (move whatever uses that name first).
  GitHub issues the Let's Encrypt certificate for the name itself, usually within an hour of the record appearing.
  GoDaddy credential: the same one tools/Invoke-C360PublicTls.ps1 stores (vault secrets godaddy-pat, or
  godaddy-api-key + godaddy-api-secret), read from the SecretManagement vault (C360_SECRET_VAULT in .env, else c360)
  or, if not there, from the Key Vault saved in config/public-tls.json. Nothing secret is printed.
.EXAMPLE
  pwsh -File .\tools\Set-C360PagesDns.ps1 -HostName demo.example.com -PagesHost owner.github.io
  pwsh -File .\tools\Set-C360PagesDns.ps1 -HostName demo.example.com -PagesHost owner.github.io -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$HostName,
    [Parameter(Mandatory)][string]$PagesHost,     # <owner>.github.io
    [switch]$Apply,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [string]$Vault,
    [string]$KeyVault
)
$ErrorActionPreference = 'Stop'
$script:fails = 0
function Pass($m) { Write-Host "PASS  $m" -ForegroundColor Green }
function Fail($m, $fix) { $script:fails++; Write-Host "FAIL  $m" -ForegroundColor Red; if ($fix) { Write-Host "      Fix: $fix" -ForegroundColor Red } }
function Warn($m) { Write-Host "WARN  $m" -ForegroundColor Yellow }
function Did($m) { Write-Host "DONE  $m" -ForegroundColor Green }
function Plan($m) { Write-Host "WOULD $m" -ForegroundColor Cyan }
function Plain($s) { if ($s -is [securestring]) { ConvertFrom-SecureString $s -AsPlainText } else { [string]$s } }

$HostName = $HostName.Trim().ToLower().TrimEnd('.')
$PagesHost = $PagesHost.Trim().ToLower().TrimEnd('.')
if ($HostName -notmatch '^[a-z0-9-]+(\.[a-z0-9-]+){2,}$') { throw "Use a sub-domain such as demo.example.com (the zone apex cannot be a CNAME)." }
if ($PagesHost -notmatch '^[a-z0-9-]+\.github\.io$') { throw "-PagesHost must be <owner>.github.io" }
$labels = $HostName.Split('.')
$zone = $labels[-2..-1] -join '.'
$record = $labels[0..($labels.Count - 3)] -join '.'
Write-Host "== c360 public demo DNS on $env:COMPUTERNAME ($(if ($Apply) { 'APPLY' } else { 'DRYRUN' })): $HostName -> $PagesHost" -ForegroundColor Cyan

# ---- GoDaddy credential (vault first, then the Key Vault the public TLS script uses) ----
$dotenv = @{}
$envFile = Join-Path $Repo '.env'
if (Test-Path $envFile) { foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ?? 'c360')
function VaultGet($name) { try { Get-Secret -Vault $Vault -Name $name -ErrorAction Stop } catch { $null } }
$cred = @{}
if (Get-Command Get-Secret -ErrorAction SilentlyContinue) { foreach ($n in 'godaddy-pat', 'godaddy-api-key', 'godaddy-api-secret') { $v = VaultGet $n; if ($v) { $cred[$n] = $v } } }
if (-not ($cred['godaddy-pat'] -or ($cred['godaddy-api-key'] -and $cred['godaddy-api-secret']))) {
    if (-not $KeyVault) { $tls = Join-Path $Repo 'config/public-tls.json'; if (Test-Path $tls) { $KeyVault = (Get-Content $tls -Raw | ConvertFrom-Json).keyVault } }
    if ($KeyVault) {
        Import-Module Az.Accounts -ErrorAction Stop
        if (-not (Get-AzContext)) { Connect-AzAccount -WarningAction SilentlyContinue | Out-Null }
        $tok = Plain (Get-AzAccessToken -ResourceUrl 'https://vault.azure.net' -WarningAction SilentlyContinue).Token
        foreach ($n in 'godaddy-pat', 'godaddy-api-key', 'godaddy-api-secret') {
            $r = Invoke-RestMethod -Uri "https://$KeyVault.vault.azure.net/secrets/$($n)?api-version=7.4" -Headers @{ Authorization = "Bearer $tok" } -SkipHttpErrorCheck -StatusCodeVariable sc
            if ($sc -eq 200 -and $r.value) { $cred[$n] = $r.value }
        }
    }
}
$headers = if ($cred['godaddy-pat']) { @{ Authorization = "Bearer $(Plain $cred['godaddy-pat'])"; Accept = 'application/json' } }
           elseif ($cred['godaddy-api-key'] -and $cred['godaddy-api-secret']) { @{ Authorization = "sso-key $(Plain $cred['godaddy-api-key']):$(Plain $cred['godaddy-api-secret'])"; Accept = 'application/json' } }
if (-not $headers) { Fail "no GoDaddy credential in vault '$Vault'$(if ($KeyVault) { " or Key Vault $KeyVault" })" 'store it once with tools/Invoke-C360PublicTls.ps1 (it prompts), or pass -Vault / -KeyVault'; exit 1 }
Pass "GoDaddy credential found ($(if ($cred['godaddy-pat']) { 'token' } else { 'Classic key' }))"
function Gd($method, $path, $body) {
    $p = @{ Method = $method; Uri = "https://api.godaddy.com$path"; Headers = $headers }
    if ($null -ne $body) { $p.Body = (ConvertTo-Json -InputObject @($body) -Depth 5); $p.ContentType = 'application/json' }
    Invoke-RestMethod @p
}
# Only real records: GoDaddy answers [] for a name with none, which must count as zero records (not one empty one).
function GdRecords($type) { try { @(@(Gd GET "/v1/domains/$zone/records/$type/$record") | Where-Object { $_ -and $_.data }) } catch { @() } }

# ---- DNS record ----
$cname = GdRecords 'CNAME'
$others = @(foreach ($t in 'A', 'AAAA', 'TXT', 'MX') { GdRecords $t })
$current = @($cname | ForEach-Object { ([string]$_.data).TrimEnd('.').ToLower() })
if ($current -contains $PagesHost) { Pass "CNAME $HostName -> $PagesHost" }
elseif ($cname.Count) { Fail "CNAME $HostName points to $($current -join ', '), not GitHub Pages; not touching it" "change or delete that record yourself at GoDaddy, then run this again" }
elseif ($others.Count) { Fail "$HostName already has DNS records ($(@($others | ForEach-Object { "$($_.type) $($_.data)" }) -join ', ')); not touching them" "move whatever uses this name first (for a c360 LAN name: tools/Invoke-C360LanTls.ps1 -HostName <new name> -Apply removes the old A record), then run this again" }
elseif ($Apply) { Gd PUT "/v1/domains/$zone/records/CNAME/$record" @(@{ data = $PagesHost; ttl = 600 }) | Out-Null; Did "CNAME $HostName -> $PagesHost (GoDaddy)" }
else { Plan "add CNAME $HostName -> $PagesHost at GoDaddy" }

# ---- live checks (public DNS and the site itself) ----
try {
    $ans = Resolve-DnsName -Name $HostName -Server 1.1.1.1 -DnsOnly -ErrorAction Stop
    $cn = @($ans | Where-Object { $_.QueryType -eq 'CNAME' -and $_.NameHost } | ForEach-Object { ([string]$_.NameHost).TrimEnd('.').ToLower() })
    if ($cn -contains $PagesHost) { Pass "public DNS (1.1.1.1): $HostName -> $PagesHost" }
    else { Warn "public DNS does not show the CNAME yet ($(@($ans | ForEach-Object { "$($_.QueryType) $($_.NameHost ?? $_.IPAddress)" }) -join ', ')); GoDaddy changes usually show within 10 minutes" }
} catch { Warn "public DNS has no answer for $HostName yet ($($_.Exception.Message.Split([Environment]::NewLine)[0]))" }
try {
    $r = Invoke-WebRequest -Uri "https://$HostName/" -TimeoutSec 20 -SkipHttpErrorCheck
    if ($r.StatusCode -eq 200 -and $r.Content -match 'Certificates 360') { Pass "https://$HostName/ serves the c360 demo (trusted certificate)" }
    else { Warn "https://$HostName/ answered HTTP $($r.StatusCode) without the c360 page: check the repo's Settings > Pages (Source: GitHub Actions, custom domain $HostName) and the last 'pages' workflow run" }
    $h = Invoke-RestMethod -Uri "https://$HostName/api/health" -TimeoutSec 20
    if ($h.readOnly -eq $true) { Pass "the site is the read-only demo (api/health readOnly = true)" } else { Fail 'api/health does not say readOnly' 'redeploy from the public repo (Actions > pages > Run workflow)' }
} catch {
    Warn "https://$HostName/ not reachable with a trusted certificate yet ($($_.Exception.Message.Split([Environment]::NewLine)[0])). GitHub issues it within about an hour after DNS points to $PagesHost; then tick 'Enforce HTTPS' in Settings > Pages and run this again."
}
if ($script:fails) { Write-Host "RESULT: $($script:fails) FAIL" -ForegroundColor Red; exit 1 }
Write-Host 'RESULT: no FAIL' -ForegroundColor Green
